use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::mux::{
    SubstreamFrameReader, YamuxFrame, YamuxParser, YAMUX_FLAG_FIN, YAMUX_FLAG_SYN, YAMUX_TYPE_DATA,
};
use hermes_flux_relay_sidecar::tunnel::{start_sidecar, SidecarConfig, SidecarEvent};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::noise::InitiatorHandshake;
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    encode_length_prefixed, substream_frame::Payload, tunnel_frame::Body, AuthAck, ConnectReq,
    HttpBodyChunk, HttpHeader, HttpReqHead, NoiseData, PopEndpoint, PopManifest, SessionCredit,
    SubstreamFrame, TunnelFrame, WsFrame, WsOpen,
};
use hermes_relay_protocol::{DOMAIN_POP_MANIFEST, PROTOCOL_VERSION};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn start_mock_loopback_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let blob: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
    let blob_arc = Arc::new(blob);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let blob = Arc::clone(&blob_arc);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 32_768 {
                                return;
                            }
                        }
                    }
                };

                let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let uri = parts.next().unwrap_or("/");
                let path = uri.split('?').next().unwrap_or("/");

                let mut headers: HashMap<String, String> = HashMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                if headers.get("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                    && path == "/api/ws"
                {
                    let ws_key = headers.get("sec-websocket-key").cloned().unwrap_or_default();
                    let ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
                    // Lightweight SHA-1 via ring isn't exposed directly; accept via tokio-tungstenite wasn't run on consumed buffer,
                    // so only handle WS by checking no consumed bytes? Wait: reconstruct HTTP+WS isn't needed if we read request?
                    // Instead, keep mock gateway using peek() before branching to accept_async vs HTTP parser!
                    let _ = (ws_key, ws_guid);
                    return;
                }

                let content_len = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let body_bytes = &buf[header_end..(header_end + content_len).min(buf.len())];

                let (status_line, extra_hdrs, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) =
                    match (method, path) {
                        ("GET", "/api/status") => (
                            "200 OK",
                            vec![("Content-Type", "application/json".into())],
                            br#"{"status":"ok","auth_required":true,"version":"0.1.7"}"#.to_vec(),
                        ),
                        ("POST", "/auth/password-login") => {
                            let body_text = String::from_utf8_lossy(body_bytes);
                            let user = if body_text.contains("alice") {
                                "alice"
                            } else if body_text.contains("bob") {
                                "bob"
                            } else {
                                "anon"
                            };
                            (
                                "200 OK",
                                vec![
                                    ("Content-Type", "application/json".into()),
                                    (
                                        "Set-Cookie",
                                        format!("hermes_sess={user}; HttpOnly; Path=/"),
                                    ),
                                ],
                                format!("{{\"logged_in\":\"{user}\"}}").into_bytes(),
                            )
                        }
                        ("GET", "/api/whoami") => {
                            let cookie = headers.get("cookie").cloned().unwrap_or_default();
                            let xff = headers.get("x-forwarded-for").cloned().unwrap_or_default();
                            (
                                "200 OK",
                                vec![("Content-Type", "application/json".into())],
                                serde_json::json!({ "cookie": cookie, "xff": xff })
                                    .to_string()
                                    .into_bytes(),
                            )
                        }
                        ("GET", "/api/redirect") => (
                            "302 Found",
                            vec![("Location", "http://169.254.169.254/latest/meta-data".into())],
                            Vec::new(),
                        ),
                        ("GET", "/api/fs/download") => {
                            let range_hdr = headers.get("range").cloned().unwrap_or_default();
                            if range_hdr == "bytes=0-15" {
                                (
                                    "206 Partial Content",
                                    vec![("Content-Range", format!("bytes 0-15/{}", blob.len()))],
                                    blob[0..16].to_vec(),
                                )
                            } else {
                                ("200 OK", vec![], blob.as_ref().clone())
                            }
                        }
                        ("GET", "/auth/other") => (
                            "200 OK",
                            vec![],
                            b"SHOULD_NEVER_BE_REACHED".to_vec(),
                        ),
                        _ => ("404 Not Found", vec![], b"not found".to_vec()),
                    };

                let mut raw_resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_hdrs {
                    raw_resp.push_str(&format!("{k}: {v}\r\n"));
                }
                raw_resp.push_str("\r\n");
                let _ = stream.write_all(raw_resp.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Note: above handler checks Upgrade header; replace raw accept loop below with peek() for WS upgrades!
    addr
}

async fn start_mock_loopback_gateway_with_ws() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let blob: Arc<Vec<u8>> = Arc::new((0..1024u32).map(|i| (i % 251) as u8).collect());

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let blob = Arc::clone(&blob);
            tokio::spawn(async move {
                let mut peek_buf = [0u8; 2048];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let peek_head = String::from_utf8_lossy(&peek_buf[..n]).to_ascii_lowercase();
                if peek_head.contains("upgrade: websocket") && peek_head.contains(" /api/ws") {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while let Some(Ok(msg)) = ws.next().await {
                            if msg.is_text() || msg.is_binary() {
                                if ws.send(msg).await.is_err() {
                                    break;
                                }
                            } else if msg.is_close() {
                                break;
                            }
                        }
                    }
                    return;
                }

                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(nr) => {
                            buf.extend_from_slice(&tmp[..nr]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 32_768 {
                                return;
                            }
                        }
                    }
                };
                let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let uri = parts.next().unwrap_or("/");
                let path = uri.split('?').next().unwrap_or("/");
                let mut headers: HashMap<String, String> = HashMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_len = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(nr) => buf.extend_from_slice(&tmp[..nr]),
                    }
                }
                let body_bytes = &buf[header_end..(header_end + content_len).min(buf.len())];

                let (status_line, extra_hdrs, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) =
                    match (method, path) {
                        ("GET", "/api/status") => (
                            "200 OK",
                            vec![("Content-Type", "application/json".into())],
                            br#"{"status":"ok","auth_required":true,"version":"0.1.7"}"#.to_vec(),
                        ),
                        ("POST", "/auth/password-login") => {
                            let body_text = String::from_utf8_lossy(body_bytes);
                            let user = if body_text.contains("alice") {
                                "alice"
                            } else if body_text.contains("bob") {
                                "bob"
                            } else {
                                "anon"
                            };
                            (
                                "200 OK",
                                vec![
                                    ("Content-Type", "application/json".into()),
                                    ("Set-Cookie", format!("hermes_sess={user}; HttpOnly; Path=/")),
                                ],
                                format!("{{\"logged_in\":\"{user}\"}}").into_bytes(),
                            )
                        }
                        ("GET", "/api/whoami") => {
                            let cookie = headers.get("cookie").cloned().unwrap_or_default();
                            let xff = headers.get("x-forwarded-for").cloned().unwrap_or_default();
                            (
                                "200 OK",
                                vec![("Content-Type", "application/json".into())],
                                serde_json::json!({ "cookie": cookie, "xff": xff })
                                    .to_string()
                                    .into_bytes(),
                            )
                        }
                        ("GET", "/api/redirect") => (
                            "302 Found",
                            vec![("Location", "http://169.254.169.254/latest/meta-data".into())],
                            Vec::new(),
                        ),
                        ("GET", "/api/fs/download") => {
                            let range_hdr = headers.get("range").cloned().unwrap_or_default();
                            if range_hdr == "bytes=0-15" {
                                (
                                    "206 Partial Content",
                                    vec![("Content-Range", format!("bytes 0-15/{}", blob.len()))],
                                    blob[0..16].to_vec(),
                                )
                            } else {
                                ("200 OK", vec![], blob.as_ref().clone())
                            }
                        }
                        _ => ("404 Not Found", vec![], b"not found".to_vec()),
                    };

                let mut raw_resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_hdrs {
                    raw_resp.push_str(&format!("{k}: {v}\r\n"));
                }
                raw_resp.push_str("\r\n");
                let _ = stream.write_all(raw_resp.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    addr
}

async fn start_mock_pop_bridge() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw_tx_slot: Arc<RwLock<Option<mpsc::Sender<TunnelFrame>>>> = Arc::new(RwLock::new(None));
    let client_txs: Arc<RwLock<HashMap<String, mpsc::Sender<TunnelFrame>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let gw_tx_slot = Arc::clone(&gw_tx_slot);
            let client_txs = Arc::clone(&client_txs);
            let seq = Arc::clone(&seq);

            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut ws_tx, mut ws_rx) = ws.split();
                let first = match ws_rx.next().await {
                    Some(Ok(WsMessage::Binary(b))) => TunnelFrame::decode(b.as_slice()).unwrap(),
                    _ => return,
                };
                let ticket = match first.body {
                    Some(Body::AuthHello(h)) => h.pop_ticket,
                    _ => return,
                };
                let is_gw = ticket.starts_with(b"gw");
                let (out_tx, mut out_rx) = mpsc::channel::<TunnelFrame>(256);

                let writer = tokio::spawn(async move {
                    while let Some(f) = out_rx.recv().await {
                        if ws_tx.send(WsMessage::Binary(f.encode_to_vec())).await.is_err() {
                            break;
                        }
                    }
                });

                let cid = if is_gw {
                    *gw_tx_slot.write().await = Some(out_tx.clone());
                    String::new()
                } else {
                    let id = format!("cli#{}", seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
                    client_txs.write().await.insert(id.clone(), out_tx.clone());
                    id
                };

                let _ = out_tx
                    .send(TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: "pop-mock-l3".into(),
                            error_code: String::new(),
                        })),
                    })
                    .await;

                while let Some(Ok(msg)) = ws_rx.next().await {
                    let WsMessage::Binary(b) = msg else {
                        if msg.is_close() {
                            break;
                        }
                        continue;
                    };
                    let mut tf = TunnelFrame::decode(b.as_slice()).unwrap();
                    if is_gw {
                        if !tf.client_id.is_empty() {
                            if let Some(tx) = client_txs.read().await.get(&tf.client_id).cloned() {
                                let _ = tx.send(tf).await;
                            }
                        }
                    } else {
                        let is_connect_req = matches!(tf.body, Some(Body::ConnectReq(_)));
                        tf.client_id = cid.clone();
                        if let Some(gw_tx) = gw_tx_slot.read().await.clone() {
                            let _ = gw_tx.send(tf).await;
                            if is_connect_req {
                                let _ = gw_tx
                                    .send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::SessionCredit(SessionCredit {
                                            credit_bytes: 1_048_576,
                                        })),
                                    })
                                    .await;
                            }
                        }
                    }
                }
                if !is_gw {
                    client_txs.write().await.remove(&cid);
                }
                writer.abort();
            });
        }
    });

    addr
}

struct MockRelayClient {
    ws_tx: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        WsMessage,
    >,
    ws_rx: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    >,
    tx_state: hermes_relay_protocol::noise::TransportState,
    parser: YamuxParser,
    stream_readers: HashMap<u32, SubstreamFrameReader>,
    next_stream_id: u32,
}

impl MockRelayClient {
    async fn connect(
        pop_ws_url: &str,
        instance_id: &str,
        client_priv: [u8; 32],
        gw_pub: [u8; 32],
    ) -> Result<Self, String> {
        let (ws, _) = tokio_tungstenite::connect_async(pop_ws_url)
            .await
            .map_err(|e| e.to_string())?;
        let (mut ws_tx, mut ws_rx) = ws.split();
        let client_pub = X25519Pub::from(&StaticSecret::from(client_priv)).to_bytes();

        ws_tx
            .send(WsMessage::Binary(
                TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::AuthHello(hermes_relay_protocol::wire::AuthHello {
                        pop_ticket: b"cli-ticket".to_vec(),
                    })),
                }
                .encode_to_vec(),
            ))
            .await
            .map_err(|e| e.to_string())?;

        loop {
            let msg = ws_rx.next().await.ok_or("eof")?.map_err(|e| e.to_string())?;
            if let WsMessage::Binary(b) = msg {
                let tf = TunnelFrame::decode(b.as_slice()).map_err(|e| e.to_string())?;
                if let Some(Body::AuthAck(a)) = tf.body {
                    if !a.ok {
                        return Err(a.error_code);
                    }
                    break;
                }
            }
        }

        ws_tx
            .send(WsMessage::Binary(
                TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::ConnectReq(ConnectReq {
                        instance_id: instance_id.into(),
                        client_pub_key: client_pub.to_vec(),
                        tunnel_kind: "client_admin".into(),
                    })),
                }
                .encode_to_vec(),
            ))
            .await
            .map_err(|e| e.to_string())?;

        let prologue = encode_prologue(&PrologueFields {
            version: PROTOCOL_VERSION,
            instance_id,
            client_pub_key: client_pub,
            gw_pub_key: gw_pub,
            tunnel_kind: "client_admin",
        })
        .unwrap();
        let mut hs = InitiatorHandshake::new(client_priv, gw_pub, &prologue, None);
        let msg1 = hs.write_msg1(b"").unwrap();
        ws_tx
            .send(WsMessage::Binary(
                TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::NoiseData(NoiseData { ciphertext: msg1 })),
                }
                .encode_to_vec(),
            ))
            .await
            .map_err(|e| e.to_string())?;

        let mut msg2_opt = None;
        while msg2_opt.is_none() {
            let msg = tokio::time::timeout(Duration::from_secs(3), ws_rx.next())
                .await
                .map_err(|_| "timeout".to_string())?
                .ok_or("eof")?
                .map_err(|e| e.to_string())?;
            if let WsMessage::Binary(b) = msg {
                let tf = TunnelFrame::decode(b.as_slice()).map_err(|e| e.to_string())?;
                match tf.body {
                    Some(Body::ConnectAck(ack)) if !ack.ok => return Err(ack.error_code),
                    Some(Body::NoiseData(nd)) => msg2_opt = Some(nd.ciphertext),
                    _ => {}
                }
            }
        }
        let tx_state = hs.read_msg2(&msg2_opt.unwrap()).map_err(|e| e.to_string())?;
        Ok(Self {
            ws_tx,
            ws_rx,
            tx_state,
            parser: YamuxParser::new(),
            stream_readers: HashMap::new(),
            next_stream_id: 1,
        })
    }

    async fn send_substream(&mut self, stream_id: u32, flags: u16, frame: &SubstreamFrame) {
        let payload = encode_length_prefixed(frame).unwrap();
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags,
            stream_id,
            length: payload.len() as u32,
            data: Bytes::from(payload),
        };
        let encoded = yf.encode();
        for piece in encoded.chunks(16_384) {
            let ct = self.tx_state.send.encrypt_with_ad(b"", piece).unwrap();
            self.ws_tx
                .send(WsMessage::Binary(
                    TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::NoiseData(NoiseData { ciphertext: ct })),
                    }
                    .encode_to_vec(),
                ))
                .await
                .unwrap();
        }
    }

    async fn recv_http_response(&mut self, target_stream_id: u32) -> (u32, Vec<u8>) {
        let mut status = 0u32;
        let mut body = Vec::new();
        loop {
            let frames = self.recv_substream_frames().await.unwrap();
            let mut done = false;
            for (sid, sf, fin) in frames {
                if sid != target_stream_id {
                    continue;
                }
                match sf.payload {
                    Some(Payload::HttpResHead(h)) => status = h.status,
                    Some(Payload::HttpBodyChunk(c)) => {
                        body.extend_from_slice(&c.data);
                        if c.eof {
                            done = true;
                        }
                    }
                    _ => {}
                }
                if fin {
                    done = true;
                }
            }
            if done {
                return (status, body);
            }
        }
    }

    async fn recv_substream_frames(&mut self) -> Result<Vec<(u32, SubstreamFrame, bool)>, String> {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), self.ws_rx.next())
                .await
                .map_err(|_| "timeout".to_string())?
                .ok_or("eof")?
                .map_err(|e| e.to_string())?;
            if let WsMessage::Binary(b) = msg {
                let tf = TunnelFrame::decode(b.as_slice()).map_err(|e| e.to_string())?;
                if let Some(Body::NoiseData(nd)) = tf.body {
                    let pt = self.tx_state.recv.decrypt_with_ad(b"", &nd.ciphertext).unwrap();
                    let yframes = self.parser.push_and_parse(&pt).unwrap();
                    let mut out = Vec::new();
                    for yf in yframes {
                        if yf.frame_type == YAMUX_TYPE_DATA && !yf.data.is_empty() {
                            let sr = self.stream_readers.entry(yf.stream_id).or_default();
                            for sf in sr.push(&yf.data).unwrap() {
                                out.push((yf.stream_id, sf, (yf.flags & YAMUX_FLAG_FIN) != 0));
                            }
                        }
                    }
                    if !out.is_empty() {
                        return Ok(out);
                    }
                }
            }
        }
    }

    async fn http_get(&mut self, path: &str, headers: Vec<HttpHeader>) -> (u32, Vec<u8>) {
        let sid = self.next_stream_id;
        self.next_stream_id += 2;
        self.send_substream(
            sid,
            YAMUX_FLAG_SYN | YAMUX_FLAG_FIN,
            &SubstreamFrame {
                payload: Some(Payload::HttpReqHead(HttpReqHead {
                    method: "GET".into(),
                    path: path.into(),
                    query: String::new(),
                    headers,
                    has_body: false,
                })),
            },
        )
        .await;
        self.recv_http_response(sid).await
    }
}

#[tokio::test]
async fn l3_dataplane_cookiejar_isolation_header_strip_redirect_range_ws_and_security_guards() {
    let _unused = start_mock_loopback_gateway;
    let gw_addr = start_mock_loopback_gateway_with_ws().await;
    let pop_addr = start_mock_pop_bridge().await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops: vec![PopEndpoint {
            pop_id: "pop-mock-l3".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
        cmd_signing_keys: vec![],
    };
    let manifest_env = sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());

    let cli_a_priv = [0xA1u8; 32];
    let cli_b_priv = [0xB2u8; 32];
    let cli_a_pub = X25519Pub::from(&StaticSecret::from(cli_a_priv)).to_bytes();
    let cli_b_pub = X25519Pub::from(&StaticSecret::from(cli_b_priv)).to_bytes();

    let tmp_dir = std::env::temp_dir().join(format!("hermes-sidecar-dp-l3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
    store
        .save_authorized_clients(&HashSet::from([cli_a_pub, cli_b_pub]))
        .unwrap();

    let instance_id = "inst-plugin-dp-l3";
    let handle = start_sidecar(SidecarConfig {
        instance_id: instance_id.into(),
        pop_ws_url: pop_ws_url.clone(),
        pop_ticket: b"gw-ticket".to_vec(),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&store),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: Some(manifest_env),
        control_plane_url: None,
        gateway_token: None,
    })
    .await
    .unwrap();

    let mut events = handle.take_events_rx().unwrap();
    match tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap()
    {
        SidecarEvent::Authenticated { .. } => {}
        other => panic!("expected Authenticated, got {other:?}"),
    }

    let mut cli_a = MockRelayClient::connect(&pop_ws_url, instance_id, cli_a_priv, gw_pub)
        .await
        .unwrap();
    let mut cli_b = MockRelayClient::connect(&pop_ws_url, instance_id, cli_b_priv, gw_pub)
        .await
        .unwrap();

    // 1. Multi-client CookieJar isolation & header stripping (Cookie / X-Forwarded-For stripped)
    for (cli, user) in [(&mut cli_a, "alice"), (&mut cli_b, "bob")] {
        let sid = cli.next_stream_id;
        cli.next_stream_id += 2;
        cli.send_substream(
            sid,
            YAMUX_FLAG_SYN,
            &SubstreamFrame {
                payload: Some(Payload::HttpReqHead(HttpReqHead {
                    method: "POST".into(),
                    path: "/auth/password-login".into(),
                    query: String::new(),
                    headers: vec![],
                    has_body: true,
                })),
            },
        )
        .await;
        cli.send_substream(
            sid,
            YAMUX_FLAG_FIN,
            &SubstreamFrame {
                payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                    data: format!("{{\"user\":\"{user}\"}}").into_bytes(),
                    eof: true,
                })),
            },
        )
        .await;
        assert_eq!(cli.recv_http_response(sid).await.0, 200);
    }

    let (st_a, body_a) = cli_a
        .http_get(
            "/api/whoami",
            vec![
                HttpHeader { name: "cookie".into(), value: "hermes_sess=spoofed".into() },
                HttpHeader { name: "x-forwarded-for".into(), value: "1.2.3.4".into() },
            ],
        )
        .await;
    assert_eq!(st_a, 200);
    let json_a: serde_json::Value = serde_json::from_slice(&body_a).unwrap();
    assert_eq!(json_a["cookie"], "hermes_sess=alice");
    assert_eq!(json_a["xff"], "");

    let (st_b, body_b) = cli_b.http_get("/api/whoami", vec![]).await;
    assert_eq!(st_b, 200);
    let json_b: serde_json::Value = serde_json::from_slice(&body_b).unwrap();
    assert_eq!(json_b["cookie"], "hermes_sess=bob");

    // 2. 3xx -> 502 block
    assert_eq!(cli_a.http_get("/api/redirect", vec![]).await.0, 502);

    // 3. HTTP Range 206
    let (rng_status, rng_body) = cli_a
        .http_get(
            "/api/fs/download",
            vec![HttpHeader { name: "range".into(), value: "bytes=0-15".into() }],
        )
        .await;
    assert_eq!(rng_status, 206);
    assert_eq!(rng_body.len(), 16);

    // 4. WS_TUNNEL bidirectional frame
    let ws_sid = cli_a.next_stream_id;
    cli_a.next_stream_id += 2;
    cli_a
        .send_substream(
            ws_sid,
            YAMUX_FLAG_SYN,
            &SubstreamFrame {
                payload: Some(Payload::WsOpen(WsOpen {
                    path: "/api/ws".into(),
                    query: String::new(),
                })),
            },
        )
        .await;
    let ack = cli_a.recv_substream_frames().await.unwrap();
    assert!(matches!(ack[0].1.payload, Some(Payload::WsOpenAck(ref a)) if a.ok));
    cli_a
        .send_substream(
            ws_sid,
            0,
            &SubstreamFrame {
                payload: Some(Payload::WsFrame(WsFrame {
                    is_binary: false,
                    data: b"{\"ping\":1}".to_vec(),
                })),
            },
        )
        .await;
    let echo = cli_a.recv_substream_frames().await.unwrap();
    assert!(matches!(
        echo[0].1.payload,
        Some(Payload::WsFrame(ref wf)) if wf.data == b"{\"ping\":1}"
    ));

    // 5. TC-PLUG-P0-02: traversal & /auth/* blocked with 403 over real tunnel
    for bad_path in [
        "/api/../etc/passwd",
        "/api/%2e%2e/secret",
        "/api/%2fetc/passwd",
        "/api/%5csecret",
        "/auth/other",
    ] {
        assert_eq!(cli_a.http_get(bad_path, vec![]).await.0, 403, "expected 403 for {bad_path}");
    }

    // 6. peer_roomlink & remote_static mismatch rejected
    for (bad_kind, announced_pk) in [
        ("peer_roomlink", cli_a_pub),
        ("client_admin", cli_b_pub), // spoofing cli_b_pub in ConnectReq while encrypting Msg1 with cli_a_priv!
    ] {
        let (ws, _) = tokio_tungstenite::connect_async(&pop_ws_url).await.unwrap();
        let (mut tx, mut rx) = ws.split();
        tx.send(WsMessage::Binary(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::AuthHello(hermes_relay_protocol::wire::AuthHello {
                    pop_ticket: b"cli-bad".to_vec(),
                })),
            }
            .encode_to_vec(),
        ))
        .await
        .unwrap();
        let _ = rx.next().await;

        tx.send(WsMessage::Binary(
            TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::ConnectReq(ConnectReq {
                    instance_id: instance_id.into(),
                    client_pub_key: announced_pk.to_vec(),
                    tunnel_kind: bad_kind.into(),
                })),
            }
            .encode_to_vec(),
        ))
        .await
        .unwrap();

        if bad_kind == "client_admin" {
            let prologue = encode_prologue(&PrologueFields {
                version: PROTOCOL_VERSION,
                instance_id,
                client_pub_key: announced_pk,
                gw_pub_key: gw_pub,
                tunnel_kind: "client_admin",
            })
            .unwrap();
            let mut hs = InitiatorHandshake::new(cli_a_priv, gw_pub, &prologue, None);
            let msg1 = hs.write_msg1(b"").unwrap();
            tx.send(WsMessage::Binary(
                TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::NoiseData(NoiseData { ciphertext: msg1 })),
                }
                .encode_to_vec(),
            ))
            .await
            .unwrap();
        }

        let mut saw_reject = false;
        let mut saw_accept_or_msg2 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        while let Ok(Some(Ok(WsMessage::Binary(b)))) =
            tokio::time::timeout_at(deadline, rx.next()).await
        {
            let tf = TunnelFrame::decode(b.as_slice()).unwrap();
            match tf.body {
                Some(Body::ConnectAck(ack)) if !ack.ok => {
                    saw_reject = true;
                    break;
                }
                Some(Body::ConnectAck(ack)) if ack.ok => {
                    saw_accept_or_msg2 = true;
                    break;
                }
                Some(Body::NoiseData(_)) => {
                    saw_accept_or_msg2 = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(
            !saw_accept_or_msg2,
            "spoofed session must never receive ConnectAck(ok=true) or Noise Msg2 for kind={bad_kind}"
        );
        if bad_kind == "peer_roomlink" {
            assert!(saw_reject, "expected ConnectAck(ok=false) for peer_roomlink");
        }
    }

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
