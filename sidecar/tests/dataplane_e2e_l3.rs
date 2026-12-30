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

// ============================================================================
// Stage 1C Generic L3 Harness & RS-1C-06 .. RS-1C-14
// ============================================================================

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RecordedHttpRequest {
    fn header_first(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct RecordedWsUpgrade {
    path: String,
    query: String,
    headers: Vec<(String, String)>,
}

impl RecordedWsUpgrade {
    fn header_first(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
enum MockWsAction {
    AcceptEcho,
    AcceptEchoNotifyClose(mpsc::UnboundedSender<String>),
    RejectHttp {
        status_line: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

struct MockHttpReply {
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type HttpHandlerFn = Arc<dyn Fn(&RecordedHttpRequest) -> MockHttpReply + Send + Sync>;
type WsHandlerFn = Arc<dyn Fn(&RecordedWsUpgrade) -> MockWsAction + Send + Sync>;

struct GenericGatewayHandle {
    addr: SocketAddr,
    http_requests: Arc<std::sync::Mutex<Vec<RecordedHttpRequest>>>,
    ws_upgrades: Arc<std::sync::Mutex<Vec<RecordedWsUpgrade>>>,
    tcp_accepts: Arc<std::sync::atomic::AtomicUsize>,
    stop_tx: tokio::sync::watch::Sender<bool>,
}

impl GenericGatewayHandle {
    fn reset_counts(&self) {
        self.http_requests.lock().unwrap().clear();
        self.ws_upgrades.lock().unwrap().clear();
        self.tcp_accepts
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn take_http_requests(&self) -> Vec<RecordedHttpRequest> {
        std::mem::take(&mut *self.http_requests.lock().unwrap())
    }

    fn take_ws_upgrades(&self) -> Vec<RecordedWsUpgrade> {
        std::mem::take(&mut *self.ws_upgrades.lock().unwrap())
    }

    fn accept_count(&self) -> usize {
        self.tcp_accepts.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

async fn start_generic_recording_gateway(
    bind_addr: SocketAddr,
    http_handler: HttpHandlerFn,
    ws_handler: WsHandlerFn,
) -> GenericGatewayHandle {
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let http_requests: Arc<std::sync::Mutex<Vec<RecordedHttpRequest>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let ws_upgrades: Arc<std::sync::Mutex<Vec<RecordedWsUpgrade>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let tcp_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

    let reqs_c = Arc::clone(&http_requests);
    let ws_c = Arc::clone(&ws_upgrades);
    let acc_c = Arc::clone(&tcp_accepts);

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            acc_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let reqs_c = Arc::clone(&reqs_c);
            let ws_c = Arc::clone(&ws_c);
            let http_handler = Arc::clone(&http_handler);
            let ws_handler = Arc::clone(&ws_handler);

            tokio::spawn(async move {
                let mut peek_buf = [0u8; 4096];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let peek_head = String::from_utf8_lossy(&peek_buf[..n]).to_string();
                let is_ws = peek_head
                    .to_ascii_lowercase()
                    .contains("upgrade: websocket");

                if is_ws {
                    // Parse upgrade request line & headers from peeked bytes
                    let head_part = peek_head.split("\r\n\r\n").next().unwrap_or("");
                    let mut lines = head_part.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let uri = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let (path, query) = uri
                        .split_once('?')
                        .map(|(p, q)| (p.to_string(), q.to_string()))
                        .unwrap_or_else(|| (uri.to_string(), String::new()));
                    let mut hdrs = Vec::new();
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            hdrs.push((k.trim().to_string(), v.trim().to_string()));
                        }
                    }
                    let rec = RecordedWsUpgrade {
                        path,
                        query,
                        headers: hdrs,
                    };
                    let rec_query = rec.query.clone();
                    let action = ws_handler(&rec);
                    ws_c.lock().unwrap().push(rec);

                    match action {
                        MockWsAction::AcceptEcho => {
                            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                                let _ = ws
                                    .send(WsMessage::Text(r#"{"event":"gateway.ready"}"#.into()))
                                    .await;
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
                        }
                        MockWsAction::AcceptEchoNotifyClose(closed_tx) => {
                            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                                let _ = ws
                                    .send(WsMessage::Text(r#"{"event":"gateway.ready"}"#.into()))
                                    .await;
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
                            let _ = closed_tx.send(rec_query);
                        }
                        MockWsAction::RejectHttp {
                            status_line,
                            headers,
                            body,
                        } => {
                            let mut discard = [0u8; 4096];
                            let _ = stream.read(&mut discard).await;
                            let mut raw = format!(
                                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                body.len()
                            );
                            for (k, v) in headers {
                                raw.push_str(&format!("{k}: {v}\r\n"));
                            }
                            raw.push_str("\r\n");
                            let _ = stream.write_all(raw.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.shutdown().await;
                        }
                    }
                    return;
                }

                // Read full HTTP/1.1 request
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
                            if buf.len() > 65_536 {
                                return;
                            }
                        }
                    }
                };
                let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let uri = parts.next().unwrap_or("/");
                let (path, query) = uri
                    .split_once('?')
                    .map(|(p, q)| (p.to_string(), q.to_string()))
                    .unwrap_or_else(|| (uri.to_string(), String::new()));
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        let k_s = k.trim().to_string();
                        let v_s = v.trim().to_string();
                        if k_s.eq_ignore_ascii_case("content-length") {
                            content_len = v_s.parse::<usize>().unwrap_or(0);
                        }
                        headers.push((k_s, v_s));
                    }
                }
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(nr) => buf.extend_from_slice(&tmp[..nr]),
                    }
                }
                let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
                let rec = RecordedHttpRequest {
                    method,
                    path,
                    query,
                    headers,
                    body,
                };
                let reply = http_handler(&rec);
                reqs_c.lock().unwrap().push(rec);

                let mut raw = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status_line,
                    reply.body.len()
                );
                for (k, v) in reply.headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                let _ = stream.write_all(raw.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    GenericGatewayHandle {
        addr,
        http_requests,
        ws_upgrades,
        tcp_accepts,
        stop_tx,
    }
}

async fn start_redirect_sink() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nSINK")
                .await;
        }
    });
    (addr, hits, task)
}

async fn start_controllable_pop_bridge(
) -> (SocketAddr, Arc<RwLock<Option<mpsc::Sender<TunnelFrame>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw_tx_slot: Arc<RwLock<Option<mpsc::Sender<TunnelFrame>>>> = Arc::new(RwLock::new(None));
    let gw_tx_out = Arc::clone(&gw_tx_slot);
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
                    let id = format!(
                        "cli#{}",
                        seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    );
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

    (addr, gw_tx_out)
}

impl MockRelayClient {
    async fn send_http_request(
        &mut self,
        method: &str,
        path: &str,
        query: &str,
        headers: Vec<HttpHeader>,
        body: Vec<u8>,
        fin: bool,
    ) -> (u32, Vec<(String, String)>, Vec<u8>, bool) {
        let sid = self.next_stream_id;
        self.next_stream_id += 2;
        let has_body = !body.is_empty();
        self.send_substream(
            sid,
            YAMUX_FLAG_SYN | if !has_body && fin { YAMUX_FLAG_FIN } else { 0 },
            &SubstreamFrame {
                payload: Some(Payload::HttpReqHead(HttpReqHead {
                    method: method.into(),
                    path: path.into(),
                    query: query.into(),
                    headers,
                    has_body,
                })),
            },
        )
        .await;
        if has_body {
            self.send_substream(
                sid,
                if fin { YAMUX_FLAG_FIN } else { 0 },
                &SubstreamFrame {
                    payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                        data: body,
                        eof: true,
                    })),
                },
            )
            .await;
        }
        let mut status = 0u32;
        let mut resp_headers = Vec::new();
        let mut resp_body = Vec::new();
        let mut saw_eof = false;
        loop {
            let frames = self.recv_substream_frames().await.unwrap();
            let mut done = false;
            for (fsid, sf, ffin) in frames {
                if fsid != sid {
                    continue;
                }
                match sf.payload {
                    Some(Payload::HttpResHead(h)) => {
                        status = h.status;
                        for hh in h.headers {
                            resp_headers.push((hh.name, hh.value));
                        }
                    }
                    Some(Payload::HttpBodyChunk(c)) => {
                        resp_body.extend_from_slice(&c.data);
                        if c.eof {
                            saw_eof = true;
                            done = true;
                        }
                    }
                    _ => {}
                }
                if ffin {
                    done = true;
                }
            }
            if done {
                return (status, resp_headers, resp_body, saw_eof);
            }
        }
    }

    async fn open_ws(&mut self, path: &str, query: &str) -> (u32, hermes_relay_protocol::wire::WsOpenAck) {
        let sid = self.next_stream_id;
        self.next_stream_id += 2;
        self.send_substream(
            sid,
            YAMUX_FLAG_SYN,
            &SubstreamFrame {
                payload: Some(Payload::WsOpen(WsOpen {
                    path: path.into(),
                    query: query.into(),
                })),
            },
        )
        .await;
        loop {
            let frames = self.recv_substream_frames().await.unwrap();
            for (fsid, sf, _) in frames {
                if fsid != sid {
                    continue;
                }
                if let Some(Payload::WsOpenAck(ack)) = sf.payload {
                    return (sid, ack);
                }
            }
        }
    }
}

fn unique_l3_state_dir(tag: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hermes-1c-l3-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct L3SidecarFixture {
    handle: hermes_flux_relay_sidecar::tunnel::SidecarHandle,
    events_rx: mpsc::UnboundedReceiver<SidecarEvent>,
    pop_ws_url: String,
    gw_tx_slot: Arc<RwLock<Option<mpsc::Sender<TunnelFrame>>>>,
    instance_id: String,
    gw_pub: [u8; 32],
    cmd_sk: SigningKey,
    tmp_dir: std::path::PathBuf,
}

impl L3SidecarFixture {
    async fn start(
        tag: &str,
        gateway_addr: SocketAddr,
        authorized_clients: HashSet<[u8; 32]>,
    ) -> Self {
        let (pop_addr, gw_tx_slot) = start_controllable_pop_bridge().await;
        let pop_ws_url = format!("ws://{pop_addr}");
        let root_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let cmd_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let identity = Arc::new(SidecarIdentity::generate());
        let gw_pub = identity.noise_static_pub_bytes();
        let instance_id = format!("inst_1c_{tag}");
        let now = now_ms();

        let manifest = PopManifest {
            manifest_version: 1,
            issued_at_ms: now - 1000,
            expires_at_ms: now + 3_600_000,
            pops: vec![PopEndpoint {
                pop_id: "pop-mock-l3".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop_addr.port() as u32,
                spki_pin_sha256: String::new(),
                allow_plaintext: true,
            }],
            cmd_signing_keys: vec![hermes_relay_protocol::wire::DelegatedSigningKey {
                key_id: "cmd-key-1".into(),
                ed25519_pub_key: cmd_sk.verifying_key().to_bytes().to_vec(),
                not_before_ms: now - 1000,
                expires_at_ms: now + 3_600_000,
            }],
        };
        let signed_manifest =
            sign_envelope(&root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec());

        let tmp_dir = unique_l3_state_dir(tag);
        let store = Arc::new(SidecarStateStore::new(&tmp_dir).unwrap());
        store.save_authorized_clients(&authorized_clients).unwrap();
        let handle = start_sidecar(SidecarConfig {
            instance_id: instance_id.clone(),
            gateway_addr,
            pop_ws_url: pop_ws_url.clone(),
            pop_ticket: b"gw-ticket-1c".to_vec(),
            identity,
            state_store: store,
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: Some(signed_manifest),
            control_plane_url: None,
            gateway_token: None,
        })
        .await
        .unwrap();

        let mut events = handle.take_events_rx().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = events.recv().await {
                if matches!(ev, SidecarEvent::Authenticated { .. }) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        Self {
            handle,
            events_rx: events,
            pop_ws_url,
            gw_tx_slot,
            instance_id,
            gw_pub,
            cmd_sk,
            tmp_dir,
        }
    }

    fn cleanup(self) {
        self.handle.shutdown();
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

async fn send_raw_http_once(addr: SocketAddr, raw_req: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(raw_req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn rs_1c_06_b5_webapp_public_url_cookie_write_contract() {
    let cli_priv = [0x61u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    // Mock gateway enforcing upstream v1.0.7/v1.1.2 cookie_origin_is_allowed with
    // non-loopback webapp.public_url = http://127.0.0.1.nip.io:<port> and auth_required = true.
    let public_origin_slot: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let pub_orig_c = Arc::clone(&public_origin_slot);

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(move |req| {
            let public_origin = pub_orig_c.lock().unwrap().clone();
            let host = req.header_first("host").unwrap_or("");
            let origin = req.header_first("origin");
            let sec_fetch_site = req.header_first("sec-fetch-site");
            let cookie = req.header_first("cookie").unwrap_or("");
            let is_authed = cookie.contains("hermes_sess=valid_1c");

            // Upstream cookie_origin_is_allowed for state-changing cookie requests:
            // - Loopback Host accepted
            // - If Origin is present: MUST match public_origin (else 403!)
            // - If Origin is omitted: Sec-Fetch-Site must be absent or "none" (else 403!)
            let is_write = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            if is_write && req.path != "/auth/password-login" {
                if !is_authed {
                    return MockHttpReply {
                        status_line: "401 Unauthorized".into(),
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body: br#"{"detail":"unauthorized"}"#.to_vec(),
                    };
                }
                let host_ok = host.starts_with("127.0.0.1:") || host.starts_with("[::1]:");
                let origin_ok = match origin {
                    Some(o) => !public_origin.is_empty() && o.eq_ignore_ascii_case(&public_origin),
                    None => sec_fetch_site.is_none() || sec_fetch_site == Some("none"),
                };
                if !host_ok || !origin_ok {
                    return MockHttpReply {
                        status_line: "403 Forbidden".into(),
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body: br#"{"detail":"origin_forbidden"}"#.to_vec(),
                    };
                }
            }

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/api/status") => {
                    let payload = if is_authed {
                        r#"{"auth_required":true,"version":"1.1.2","install_id":"abcd1234efgh5678"}"#
                    } else {
                        r#"{"auth_required":true,"version":"1.1.2"}"#
                    };
                    MockHttpReply {
                        status_line: "200 OK".into(),
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body: payload.as_bytes().to_vec(),
                    }
                }
                ("POST", "/auth/password-login") => MockHttpReply {
                    status_line: "200 OK".into(),
                    headers: vec![
                        ("Content-Type".into(), "application/json".into()),
                        (
                            "Set-Cookie".into(),
                            "hermes_sess=valid_1c; HttpOnly; Path=/".into(),
                        ),
                    ],
                    body: br#"{"ok":true}"#.to_vec(),
                },
                ("POST", "/api/auth/ws-ticket") => MockHttpReply {
                    status_line: "200 OK".into(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: br#"{"ticket":"t_b5_ok"}"#.to_vec(),
                },
                ("POST", "/api/fs/rename") => MockHttpReply {
                    status_line: "200 OK".into(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: br#"{"renamed":true}"#.to_vec(),
                },
                _ => MockHttpReply {
                    status_line: "404 Not Found".into(),
                    headers: vec![],
                    body: b"not found".to_vec(),
                },
            }
        }),
        Arc::new(|ws| {
            if ws.path == "/api/ws" && ws.query.contains("ticket=t_b5_ok") {
                MockWsAction::AcceptEcho
            } else {
                MockWsAction::RejectHttp {
                    status_line: "401 Unauthorized".into(),
                    headers: vec![],
                    body: b"bad ticket".to_vec(),
                }
            }
        }),
    )
    .await;

    *public_origin_slot.lock().unwrap() = format!("http://127.0.0.1.nip.io:{}", gw.addr.port());

    let fixture = L3SidecarFixture::start("rs06", gw.addr, HashSet::from([cli_pub])).await;
    gw.reset_counts();

    let mut cli = MockRelayClient::connect(
        &fixture.pop_ws_url,
        &fixture.instance_id,
        cli_priv,
        fixture.gw_pub,
    )
    .await
    .unwrap();

    // 1. Client injects hostile Origin, Sec-Fetch-Site, Forwarded -> stripped by sidecar
    let (st_login, login_hdrs, _, eof_login) = cli
        .send_http_request(
            "POST",
            "/auth/password-login",
            "",
            vec![
                HttpHeader { name: "Content-Type".into(), value: "application/json".into() },
                HttpHeader { name: "Origin".into(), value: "http://evil.example".into() },
                HttpHeader { name: "Sec-Fetch-Site".into(), value: "cross-site".into() },
                HttpHeader { name: "Forwarded".into(), value: "for=203.0.113.9".into() },
            ],
            br#"{"password":"secret"}"#.to_vec(),
            true,
        )
        .await;
    assert_eq!(st_login, 200);
    assert!(eof_login);
    assert!(
        !login_hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")),
        "Set-Cookie must never leak back to client"
    );

    let login_reqs = gw.take_http_requests();
    assert_eq!(login_reqs.len(), 1);
    assert_eq!(login_reqs[0].header_first("host"), Some(gw.addr.to_string().as_str()));
    assert_eq!(login_reqs[0].header_first("origin"), None, "Origin must be omitted on forwarded HTTP");
    assert_eq!(login_reqs[0].header_first("sec-fetch-site"), None, "Sec-Fetch-* must be stripped");
    assert_eq!(login_reqs[0].header_first("forwarded"), None, "Forwarded must be stripped");

    // 2. Full authenticated chain: GET /api/status -> POST /api/auth/ws-ticket -> WS /api/ws -> POST /api/fs/rename
    let (st_status, _, body_status, _) = cli
        .send_http_request("GET", "/api/status", "", vec![], vec![], true)
        .await;
    assert_eq!(st_status, 200);
    assert!(String::from_utf8_lossy(&body_status).contains("abcd1234efgh5678"));

    let (st_ticket, _, body_ticket, _) = cli
        .send_http_request(
            "POST",
            "/api/auth/ws-ticket",
            "",
            vec![
                HttpHeader { name: "Origin".into(), value: "http://evil.example".into() },
                HttpHeader { name: "Sec-Fetch-Mode".into(), value: "cors".into() },
            ],
            vec![],
            true,
        )
        .await;
    assert_eq!(st_ticket, 200, "B5 fix must allow cookie-auth ws-ticket under non-loopback public_url");
    assert!(String::from_utf8_lossy(&body_ticket).contains("t_b5_ok"));

    let (_ws_sid, ws_ack) = cli.open_ws("/api/ws", "ticket=t_b5_ok").await;
    assert!(ws_ack.ok && ws_ack.status == 101);

    let (st_ren, _, body_ren, _) = cli
        .send_http_request(
            "POST",
            "/api/fs/rename",
            "profile=default",
            vec![HttpHeader { name: "Content-Type".into(), value: "application/json".into() }],
            br#"{"path":"/a","name":"b"}"#.to_vec(),
            true,
        )
        .await;
    assert_eq!(st_ren, 200);
    assert_eq!(body_ren, br#"{"renamed":true}"#);

    // 3. Negative controls directly against the same mock gateway:
    //    (a) cookie-bearing wrong Origin -> 403
    let (neg_403, _) = send_raw_http_once(
        gw.addr,
        &format!(
            "POST /api/auth/ws-ticket HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nCookie: hermes_sess=valid_1c\r\nContent-Length: 0\r\n\r\n",
            gw.addr, gw.addr
        ),
    )
    .await;
    assert_eq!(neg_403, 403, "negative control: mismatched Origin with cookie must return 403");

    //    (b) missing session cookie -> 401
    let (neg_401, _) = send_raw_http_once(
        gw.addr,
        &format!(
            "POST /api/auth/ws-ticket HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\n\r\n",
            gw.addr
        ),
    )
    .await;
    assert_eq!(neg_401, 401, "negative control: missing session cookie must return 401");

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_07_learning_get_put_delete_round_trip() {
    let cli_priv = [0x62u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"auth_required":false,"version":"1.1.2"}"#.to_vec(),
            },
            ("GET", "/api/learning/graph") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"nodes":["m:1"]}"#.to_vec(),
            },
            ("PUT", "/api/learning/node") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"updated":true}"#.to_vec(),
            },
            ("DELETE", "/api/learning/node") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"deleted":true}"#.to_vec(),
            },
            _ => MockHttpReply {
                status_line: "404 Not Found".into(),
                headers: vec![],
                body: b"not found".to_vec(),
            },
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs07", gw.addr, HashSet::from([cli_pub])).await;
    gw.reset_counts();
    let mut cli = MockRelayClient::connect(
        &fixture.pop_ws_url,
        &fixture.instance_id,
        cli_priv,
        fixture.gw_pub,
    )
    .await
    .unwrap();

    let (st1, _, b1, eof1) = cli
        .send_http_request("GET", "/api/learning/graph", "profile=default", vec![], vec![], true)
        .await;
    assert_eq!((st1, b1.as_slice(), eof1), (200, br#"{"nodes":["m:1"]}"#.as_slice(), true));

    let put_body = br#"{"id":"m:1","content":"updated","profile":"default"}"#.to_vec();
    let (st2, _, b2, eof2) = cli
        .send_http_request(
            "PUT",
            "/api/learning/node",
            "",
            vec![HttpHeader { name: "Content-Type".into(), value: "application/json".into() }],
            put_body.clone(),
            true,
        )
        .await;
    assert_eq!((st2, b2.as_slice(), eof2), (200, br#"{"updated":true}"#.as_slice(), true));

    let del_body = br#"{"id":"m:1","profile":"default"}"#.to_vec();
    let (st3, _, b3, eof3) = cli
        .send_http_request(
            "DELETE",
            "/api/learning/node",
            "profile=default",
            vec![HttpHeader { name: "Content-Type".into(), value: "application/json".into() }],
            del_body.clone(),
            true,
        )
        .await;
    assert_eq!((st3, b3.as_slice(), eof3), (200, br#"{"deleted":true}"#.as_slice(), true));

    let recs = gw.take_http_requests();
    assert_eq!(recs.len(), 3);
    assert_eq!(
        (
            recs[0].method.as_str(),
            recs[0].path.as_str(),
            recs[0].query.as_str(),
            recs[0].header_first("content-type"),
            recs[0].body.as_slice(),
        ),
        ("GET", "/api/learning/graph", "profile=default", None, b"".as_slice())
    );
    assert_eq!(
        (
            recs[1].method.as_str(),
            recs[1].path.as_str(),
            recs[1].query.as_str(),
            recs[1].header_first("content-type"),
            recs[1].body.as_slice(),
        ),
        ("PUT", "/api/learning/node", "", Some("application/json"), put_body.as_slice())
    );
    assert_eq!(
        (
            recs[2].method.as_str(),
            recs[2].path.as_str(),
            recs[2].query.as_str(),
            recs[2].header_first("content-type"),
            recs[2].body.as_slice(),
        ),
        ("DELETE", "/api/learning/node", "profile=default", Some("application/json"), del_body.as_slice())
    );

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_08_upstream_accurate_stage_1a_1b_route_round_trip() {
    let cli_priv = [0x63u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    let rename_replies = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
        MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"ok":true}"#.to_vec() },
        MockHttpReply { status_line: "409 Conflict".into(), headers: vec![], body: br#"{"code":"conflict"}"#.to_vec() },
        MockHttpReply { status_line: "501 Not Implemented".into(), headers: vec![], body: br#"{"code":"atomic_rename_unsupported"}"#.to_vec() },
    ])));
    let rename_replies_c = Arc::clone(&rename_replies);

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"auth_required":false,"version":"1.1.2"}"#.to_vec(),
            },
            ("POST", "/api/fs/rename") => rename_replies_c
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(MockHttpReply { status_line: "500 Internal Server Error".into(), headers: vec![], body: vec![] }),
            ("GET", "/api/fs/stat") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"exists":true}"#.to_vec() },
            ("GET", "/api/memory/pending") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"items":[]}"#.to_vec() },
            ("POST", "/api/memory/pending/deadbeef/approve") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"approved":"deadbeef"}"#.to_vec() },
            ("POST", "/api/memory/pending/bad/approve") => MockHttpReply { status_line: "400 Bad Request".into(), headers: vec![], body: br#"{"error":"invalid_id"}"#.to_vec() },
            ("POST", "/api/memory/pending/00000000/discard") => MockHttpReply { status_line: "404 Not Found".into(), headers: vec![], body: br#"{"error":"missing"}"#.to_vec() },
            ("PUT", "/api/skills/toggle") => MockHttpReply { status_line: "409 Conflict".into(), headers: vec![], body: br#"{"error":"revoked"}"#.to_vec() },
            ("GET", "/api/skills/hub/search") => MockHttpReply { status_line: "400 Bad Request".into(), headers: vec![], body: br#"{"error":"deprecated_source"}"#.to_vec() },
            ("GET", "/api/model/options") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"models":["m1"]}"#.to_vec() },
            ("POST", "/api/model/set") => MockHttpReply { status_line: "503 Service Unavailable".into(), headers: vec![], body: br#"{"error":"code_skew"}"#.to_vec() },
            ("PUT", "/api/cron/jobs/j1") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"job":"j1"}"#.to_vec() },
            ("POST", "/api/cron/jobs/j1/trigger") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"triggered":true}"#.to_vec() },
            ("GET", "/api/cron/jobs/paused/550e8400-e29b-41d4-a716-446655440000") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"paused":true}"#.to_vec() },
            ("POST", "/api/gateway/restart") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"restarting":true}"#.to_vec() },
            ("GET", "/api/actions/gateway-restart/status") => MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: br#"{"idle":true}"#.to_vec() },
            _ => MockHttpReply { status_line: "404 Not Found".into(), headers: vec![], body: b"not found".to_vec() },
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs08", gw.addr, HashSet::from([cli_pub])).await;
    gw.reset_counts();
    let mut cli = MockRelayClient::connect(
        &fixture.pop_ws_url,
        &fixture.instance_id,
        cli_priv,
        fixture.gw_pub,
    )
    .await
    .unwrap();

    let cases: Vec<(&str, &str, &str, Vec<u8>, u32, &[u8])> = vec![
        ("POST", "/api/fs/rename", "profile=compat-profile", br#"{"path":"/tmp/a","name":"b"}"#.to_vec(), 200, br#"{"ok":true}"#),
        ("POST", "/api/fs/rename", "profile=compat-profile", br#"{"path":"/tmp/a","name":"b"}"#.to_vec(), 409, br#"{"code":"conflict"}"#),
        ("POST", "/api/fs/rename", "profile=compat-profile", br#"{"path":"/tmp/a","name":"b"}"#.to_vec(), 501, br#"{"code":"atomic_rename_unsupported"}"#),
        ("GET", "/api/fs/stat", "path=%2Ftmp%2Fa", vec![], 200, br#"{"exists":true}"#),
        ("GET", "/api/memory/pending", "", vec![], 200, br#"{"items":[]}"#),
        ("POST", "/api/memory/pending/deadbeef/approve", "", vec![], 200, br#"{"approved":"deadbeef"}"#),
        ("POST", "/api/memory/pending/bad/approve", "", vec![], 400, br#"{"error":"invalid_id"}"#),
        ("POST", "/api/memory/pending/00000000/discard", "", vec![], 404, br#"{"error":"missing"}"#),
        ("PUT", "/api/skills/toggle", "", br#"{"skill":"revoked","enabled":true}"#.to_vec(), 409, br#"{"error":"revoked"}"#),
        ("GET", "/api/skills/hub/search", "source=skills.sh", vec![], 400, br#"{"error":"deprecated_source"}"#),
        ("GET", "/api/model/options", "", vec![], 200, br#"{"models":["m1"]}"#),
        ("POST", "/api/model/set", "", br#"{"model":"m1"}"#.to_vec(), 503, br#"{"error":"code_skew"}"#),
        ("PUT", "/api/cron/jobs/j1", "", br#"{"schedule":"* * * * *"}"#.to_vec(), 200, br#"{"job":"j1"}"#),
        ("POST", "/api/cron/jobs/j1/trigger", "", vec![], 200, br#"{"triggered":true}"#),
        ("GET", "/api/cron/jobs/paused/550e8400-e29b-41d4-a716-446655440000", "profile=default", vec![], 200, br#"{"paused":true}"#),
        ("POST", "/api/gateway/restart", "", vec![], 200, br#"{"restarting":true}"#),
        ("GET", "/api/actions/gateway-restart/status", "", vec![], 200, br#"{"idle":true}"#),
    ];

    for (method, path, query, body, exp_status, exp_resp) in &cases {
        let hdrs = if body.is_empty() {
            vec![]
        } else {
            vec![HttpHeader { name: "Content-Type".into(), value: "application/json".into() }]
        };
        let (st, _, resp_body, eof) = cli
            .send_http_request(method, path, query, hdrs, body.clone(), true)
            .await;
        assert_eq!(st, *exp_status, "status mismatch for {method} {path}?{query}");
        assert_eq!(resp_body.as_slice(), *exp_resp, "body mismatch for {method} {path}?{query}");
        assert!(eof, "eof missing for {method} {path}?{query}");
    }

    let recs = gw.take_http_requests();
    assert_eq!(recs.len(), cases.len());
    for (rec, (method, path, query, body, _, _)) in recs.iter().zip(cases.iter()) {
        let exp_ct = if body.is_empty() { None } else { Some("application/json") };
        assert_eq!(
            (
                rec.method.as_str(),
                rec.path.as_str(),
                rec.query.as_str(),
                rec.header_first("content-type"),
                rec.body.as_slice(),
            ),
            (*method, *path, *query, exp_ct, body.as_slice())
        );
    }

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_09_http_five_point_redirect_bounds_and_zero_hit_sink() {
    let cli_priv = [0x64u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (sink_addr, sink_hits, sink_task) = start_redirect_sink().await;

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(move |req| {
            if req.path == "/api/status" {
                return MockHttpReply {
                    status_line: "200 OK".into(),
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: br#"{"auth_required":false}"#.to_vec(),
                };
            }
            if let Some(code_s) = req.path.strip_prefix("/api/code/") {
                let code: u16 = code_s.parse().unwrap_or(200);
                let mut hdrs = vec![];
                if (300..400).contains(&code) {
                    hdrs.push(("Location".into(), format!("http://{sink_addr}/steal")));
                }
                return MockHttpReply {
                    status_line: format!("{code} Status{code}"),
                    headers: hdrs,
                    body: format!("code-{code}").into_bytes(),
                };
            }
            MockHttpReply { status_line: "404 Not Found".into(), headers: vec![], body: vec![] }
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs09", gw.addr, HashSet::from([cli_pub])).await;
    let mut cli = MockRelayClient::connect(
        &fixture.pop_ws_url,
        &fixture.instance_id,
        cli_priv,
        fixture.gw_pub,
    )
    .await
    .unwrap();

    // 299 passes through
    let (st299, _, b299, _) = cli.send_http_request("GET", "/api/code/299", "", vec![], vec![], true).await;
    assert_eq!(st299, 299);
    assert_eq!(b299, b"code-299");

    // 300, 301, 302, 303, 307, 308, 350, 399 ALL blocked -> 502 "upstream redirect blocked"
    for code in [300u16, 301, 302, 303, 307, 308, 350, 399] {
        let (st, hdrs, body, _) = cli
            .send_http_request("GET", &format!("/api/code/{code}"), "", vec![], vec![], true)
            .await;
        assert_eq!(st, 502, "expected 502 for upstream {code}");
        assert!(
            String::from_utf8_lossy(&body).contains("upstream redirect blocked"),
            "expected 'upstream redirect blocked' for {code}, got {:?}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("location")),
            "Location header must not leak on blocked redirect {code}"
        );
    }

    // 400 passes through
    let (st400, _, b400, _) = cli.send_http_request("GET", "/api/code/400", "", vec![], vec![], true).await;
    assert_eq!(st400, 400);
    assert_eq!(b400, b"code-400");

    assert_eq!(
        sink_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "redirect sink must receive 0 hits"
    );
    sink_task.abort();
    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_10_separated_cookie_jar_eviction_and_l3_revocation() {
    use hermes_flux_relay_sidecar::guard::CookieJarMap;
    use hermes_flux_relay_sidecar::mux::{PrioritizedMuxSender, StreamDispatchTable};
    use hermes_flux_relay_sidecar::proxy::run_substream_handler;
    use hermes_relay_protocol::wire::{control_command::Command, CmdDisconnectRevoked, ControlCommand};
    use hermes_relay_protocol::DOMAIN_CONTROL_CMD;

    // Part (a): Direct CookieJarMap + proxy run_substream_handler eviction test
    let gw_evict = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|req| MockHttpReply {
            status_line: "200 OK".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: format!("{{\"cookie\":\"{}\"}}", req.header_first("cookie").unwrap_or("")).into_bytes(),
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let jars = Arc::new(CookieJarMap::default());
    let key_ev = [0xEEu8; 32];
    jars.update_from_set_cookie(&key_ev, "hermes_sess=evict_tok; HttpOnly; Path=/");

    async fn run_one_proxy_get(
        gw_addr: SocketAddr,
        client_key: [u8; 32],
        jars: Arc<CookieJarMap>,
        sid: u32,
    ) {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(32);
        let (hi_tx, mut hi_rx) = mpsc::channel(32);
        let (lo_tx, mut lo_rx) = mpsc::channel(32);
        let mux = PrioritizedMuxSender::new(ctrl_tx, hi_tx, lo_tx);
        let streams = Arc::new(StreamDispatchTable::default());
        let (in_tx, in_rx) = mpsc::channel(8);
        let drain_ctrl = tokio::spawn(async move { while ctrl_rx.recv().await.is_some() {} });
        let drain_hi = tokio::spawn(async move { while hi_rx.recv().await.is_some() {} });
        let drain_lo = tokio::spawn(async move { while lo_rx.recv().await.is_some() {} });
        let head = encode_length_prefixed(&SubstreamFrame {
            payload: Some(Payload::HttpReqHead(HttpReqHead {
                method: "GET".into(),
                path: "/api/whoami".into(),
                query: String::new(),
                headers: vec![],
                has_body: false,
            })),
        })
        .unwrap();
        in_tx.send((Bytes::from(head), true)).await.unwrap();
        drop(in_tx);
        run_substream_handler(sid, in_rx, mux, streams, gw_addr, client_key, jars).await;
        drain_ctrl.abort();
        drain_hi.abort();
        drain_lo.abort();
    }

    run_one_proxy_get(gw_evict.addr, key_ev, Arc::clone(&jars), 1).await;
    jars.evict(&key_ev);
    run_one_proxy_get(gw_evict.addr, key_ev, Arc::clone(&jars), 3).await;
    let ev_reqs = gw_evict.take_http_requests();
    assert_eq!(ev_reqs.len(), 2);
    assert_eq!(ev_reqs[0].header_first("cookie"), Some("hermes_sess=evict_tok"));
    assert_eq!(ev_reqs[1].header_first("cookie"), None, "evicted client must send no Cookie header");
    gw_evict.stop();

    // Part (b): Full L3 2-client concurrent isolation + CmdDisconnectRevoked
    let cli_a_priv = [0x71u8; 32];
    let cli_b_priv = [0x72u8; 32];
    let cli_a_pub = X25519Pub::from(&StaticSecret::from(cli_a_priv)).to_bytes();
    let cli_b_pub = X25519Pub::from(&StaticSecret::from(cli_b_priv)).to_bytes();

    let (ws_closed_tx, mut ws_closed_rx) = mpsc::unbounded_channel::<String>();
    let ws_closed_tx_c = ws_closed_tx.clone();
    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"auth_required":true}"#.to_vec(),
            },
            ("POST", "/auth/password-login") => {
                let tok = if String::from_utf8_lossy(&req.body).contains("tokA") { "tokA" } else { "tokB" };
                MockHttpReply {
                    status_line: "200 OK".into(),
                    headers: vec![("Set-Cookie".into(), format!("hermes_sess={tok}; HttpOnly; Path=/"))],
                    body: format!("{{\"tok\":\"{tok}\"}}").into_bytes(),
                }
            }
            ("GET", "/api/whoami") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: format!("{{\"cookie\":\"{}\"}}", req.header_first("cookie").unwrap_or("")).into_bytes(),
            },
            _ => MockHttpReply { status_line: "404 Not Found".into(), headers: vec![], body: vec![] },
        }),
        Arc::new(move |_| MockWsAction::AcceptEchoNotifyClose(ws_closed_tx_c.clone())),
    )
    .await;

    let mut fixture = L3SidecarFixture::start("rs10", gw.addr, HashSet::from([cli_a_pub, cli_b_pub])).await;
    gw.reset_counts();

    let mut cli_a = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_a_priv, fixture.gw_pub)
        .await
        .unwrap();
    let mut cli_b = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_b_priv, fixture.gw_pub)
        .await
        .unwrap();

    // Both log in concurrently; Set-Cookie stripped
    let (sa, hdrs_a, _, _) = cli_a
        .send_http_request("POST", "/auth/password-login", "", vec![], br#"{"u":"tokA"}"#.to_vec(), true)
        .await;
    let (sb, hdrs_b, _, _) = cli_b
        .send_http_request("POST", "/auth/password-login", "", vec![], br#"{"u":"tokB"}"#.to_vec(), true)
        .await;
    assert_eq!((sa, sb), (200, 200));
    assert!(!hdrs_a.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")));
    assert!(!hdrs_b.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")));

    // Forged Cookie on HTTP is stripped; upstream sees strictly tokA / tokB on HTTP + WS
    let (_, _, body_a, _) = cli_a
        .send_http_request(
            "GET",
            "/api/whoami",
            "",
            vec![HttpHeader { name: "Cookie".into(), value: "hermes_sess=evil".into() }],
            vec![],
            true,
        )
        .await;
    let (_, _, body_b, _) = cli_b
        .send_http_request(
            "GET",
            "/api/whoami",
            "",
            vec![HttpHeader { name: "Cookie".into(), value: "hermes_sess=evil".into() }],
            vec![],
            true,
        )
        .await;
    assert_eq!(body_a, br#"{"cookie":"hermes_sess=tokA"}"#);
    assert_eq!(body_b, br#"{"cookie":"hermes_sess=tokB"}"#);

    let (_wsa, ack_a) = cli_a.open_ws("/api/ws", "ticket=a").await;
    let (_wsb, ack_b) = cli_b.open_ws("/api/ws", "ticket=b").await;
    assert!(ack_a.ok && ack_b.ok);
    let ws_ups = gw.take_ws_upgrades();
    assert_eq!(ws_ups.len(), 2);
    assert_eq!(ws_ups[0].header_first("cookie"), Some("hermes_sess=tokA"));
    assert_eq!(ws_ups[1].header_first("cookie"), Some("hermes_sess=tokB"));

    // Revoke client_A via signed CmdDisconnectRevoked
    let now = now_ms();
    let rev_cmd = ControlCommand {
        instance_id: fixture.instance_id.clone(),
        gw_pub_key: fixture.gw_pub.to_vec(),
        cmd_epoch: 1,
        issued_at_ms: now,
        expires_at_ms: now + 60_000,
        command: Some(Command::DisconnectRevoked(CmdDisconnectRevoked {
            client_pub_key: cli_a_pub.to_vec(),
            revocation_epoch: 1,
            reason: "rs_1c_10_revoke".into(),
        })),
    };
    let signed_rev = sign_envelope(
        &fixture.cmd_sk,
        "cmd-key-1",
        DOMAIN_CONTROL_CMD,
        rev_cmd.encode_to_vec(),
    );
    gw.reset_counts();
    {
        let gw_tx = fixture.gw_tx_slot.read().await.clone().unwrap();
        gw_tx
            .send(TunnelFrame {
                version: 1,
                client_id: String::new(),
                transport_epoch: 0,
                body: Some(Body::CmdEnvelope(signed_rev)),
            })
            .await
            .unwrap();
    }
    // Deterministically await SidecarEvent::ClientRevoked AND original client_A WS transport closure (D11, 0 sleep!)
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = fixture.events_rx.recv().await {
            if matches!(ev, SidecarEvent::ClientRevoked { client_pub_key } if client_pub_key == cli_a_pub) {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for SidecarEvent::ClientRevoked");

    let closed_query = tokio::time::timeout(Duration::from_secs(3), ws_closed_rx.recv())
        .await
        .expect("timed out waiting for original client_A WS stream closure")
        .expect("ws_closed_rx dropped prematurely");
    assert_eq!(closed_query, "ticket=a", "original client_A active WS transport must close on revocation");
    assert!(ws_closed_rx.try_recv().is_err(), "client_B active WS transport must remain open");

    // Attempt sending over the ORIGINAL revoked cli_a session -> must produce 0 upstream gateway hits
    let stale_sid = cli_a.next_stream_id;
    cli_a.next_stream_id += 2;
    cli_a
        .send_substream(
            stale_sid,
            YAMUX_FLAG_SYN | YAMUX_FLAG_FIN,
            &SubstreamFrame {
                payload: Some(Payload::HttpReqHead(HttpReqHead {
                    method: "GET".into(),
                    path: "/api/whoami".into(),
                    query: String::new(),
                    headers: vec![],
                    has_body: false,
                })),
            },
        )
        .await;

    // Attempt new connection from revoked client_A -> must fail with exact DEVICE_REVOKED code (D11)
    let reconn_a = MockRelayClient::connect(
        &fixture.pop_ws_url,
        &fixture.instance_id,
        cli_a_priv,
        fixture.gw_pub,
    )
    .await;
    assert_eq!(
        reconn_a.err().as_deref(),
        Some("DEVICE_REVOKED"),
        "revoked client_A must be rejected with exact DEVICE_REVOKED error code"
    );

    // client_B remains authenticated on BOTH HTTP and WS
    let (sb2, _, body_b2, _) = cli_b
        .send_http_request("GET", "/api/whoami", "", vec![], vec![], true)
        .await;
    assert_eq!(sb2, 200);
    assert_eq!(body_b2, br#"{"cookie":"hermes_sess=tokB"}"#);
    let (_wsb2, ack_b2) = cli_b.open_ws("/api/ws", "ticket=b2").await;
    assert!(ack_b2.ok);
    let post_http = gw.take_http_requests();
    assert_eq!(post_http.len(), 1);
    assert_eq!(post_http[0].header_first("cookie"), Some("hermes_sess=tokB"));
    let post_ws = gw.take_ws_upgrades();
    assert_eq!(post_ws.len(), 1);
    assert_eq!(post_ws[0].header_first("cookie"), Some("hermes_sess=tokB"));

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_11_exact_upload_and_range_206_bytes_with_multimap_headers() {
    let cli_priv = [0x65u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"auth_required":false}"#.to_vec(),
            },
            ("POST", "/api/chat/file-upload") => MockHttpReply {
                status_line: "200 OK".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: format!("{{\"len\":{}}}", req.body.len()).into_bytes(),
            },
            ("GET", "/api/files/stream") => {
                let data = b"0123456789";
                if req.header_first("range") == Some("bytes=0-3") {
                    MockHttpReply {
                        status_line: "206 Partial Content".into(),
                        headers: vec![
                            ("Content-Range".into(), "bytes 0-3/10".into()),
                            ("X-Hermes-Login-Id".into(), "login_abc".into()),
                            ("X-Multi".into(), "v1".into()),
                            ("X-Multi".into(), "v2".into()),
                            ("Set-Cookie".into(), "hermes_sess=strip_me; HttpOnly".into()),
                        ],
                        body: data[0..4].to_vec(),
                    }
                } else {
                    MockHttpReply { status_line: "200 OK".into(), headers: vec![], body: data.to_vec() }
                }
            }
            _ => MockHttpReply { status_line: "404 Not Found".into(), headers: vec![], body: vec![] },
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs11", gw.addr, HashSet::from([cli_pub])).await;
    gw.reset_counts();
    let mut cli = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_priv, fixture.gw_pub)
        .await
        .unwrap();

    // 1. Exact binary upload bytes
    let upload_bytes = b"\x00\x01\x02HERMES_UPLOAD_9f8e7d\xff".to_vec();
    let (st_up, _, b_up, eof_up) = cli
        .send_http_request(
            "POST",
            "/api/chat/file-upload",
            "",
            vec![HttpHeader { name: "Content-Type".into(), value: "application/octet-stream".into() }],
            upload_bytes.clone(),
            true,
        )
        .await;
    assert_eq!(st_up, 200);
    assert!(eof_up);
    assert_eq!(b_up, format!("{{\"len\":{}}}", upload_bytes.len()).into_bytes());

    // 2. Range 206 + exact 4 bytes + multimap headers + Set-Cookie stripped
    let (st_rng, hdrs_rng, b_rng, eof_rng) = cli
        .send_http_request(
            "GET",
            "/api/files/stream",
            "path=a.bin",
            vec![HttpHeader { name: "Range".into(), value: "bytes=0-3".into() }],
            vec![],
            true,
        )
        .await;
    assert_eq!(st_rng, 206);
    assert_eq!(b_rng, b"0123");
    assert!(eof_rng);
    assert!(
        hdrs_rng.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-range") && v == "bytes 0-3/10")
    );
    assert!(
        hdrs_rng.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-hermes-login-id") && v == "login_abc")
    );
    let multi_vals: Vec<&str> = hdrs_rng
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-multi"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(multi_vals, vec!["v1", "v2"]);
    assert!(!hdrs_rng.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")));

    let recs = gw.take_http_requests();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].body, upload_bytes);
    assert_eq!(recs[1].header_first("range"), Some("bytes=0-3"));

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_12_ws_local_and_upstream_errors_502_and_closed_port_restart() {
    let cli_priv = [0x66u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (sink_addr, sink_hits, sink_task) = start_redirect_sink().await;

    let make_ws_handler = move || -> WsHandlerFn {
        Arc::new(move |ws| match ws.query.as_str() {
            "case=401" => MockWsAction::RejectHttp {
                status_line: "401 Unauthorized".into(),
                headers: vec![("X-Secret-Leak".into(), "secret_401".into())],
                body: b"upstream_401_body".to_vec(),
            },
            "case=403" => MockWsAction::RejectHttp {
                status_line: "403 Forbidden".into(),
                headers: vec![("X-Secret-Leak".into(), "secret_403".into())],
                body: b"upstream_403_body".to_vec(),
            },
            "case=302" => MockWsAction::RejectHttp {
                status_line: "302 Found".into(),
                headers: vec![("Location".into(), format!("http://{sink_addr}/ws-steal"))],
                body: b"redirect_body".to_vec(),
            },
            "case=500" => MockWsAction::RejectHttp {
                status_line: "500 Internal Server Error".into(),
                headers: vec![("X-Secret-Leak".into(), "secret_500".into())],
                body: b"upstream_500_body".to_vec(),
            },
            _ => MockWsAction::AcceptEcho,
        })
    };

    let make_http_handler = || -> HttpHandlerFn {
        Arc::new(|_| MockHttpReply {
            status_line: "200 OK".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"auth_required":false}"#.to_vec(),
        })
    };

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        make_http_handler(),
        make_ws_handler(),
    )
    .await;
    let gw_addr = gw.addr;

    let fixture = L3SidecarFixture::start("rs12", gw_addr, HashSet::from([cli_pub])).await;
    let mut cli = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_priv, fixture.gw_pub)
        .await
        .unwrap();

    // 1. Local bad WS path -> 403
    let (_, ack_403) = cli.open_ws("/api/other", "").await;
    assert!(!ack_403.ok && ack_403.status == 403);

    // 2. Local bad URI (whitespace/control in query) -> 400
    let (_, ack_400) = cli.open_ws("/api/ws", "bad query\r\n").await;
    assert!(!ack_400.ok && ack_400.status == 400);

    // 3. Upstream 401, 403, 302, 500 -> WsOpenAck { ok: false, status: 502 } with zero leaked body/headers
    for q in ["case=401", "case=403", "case=302", "case=500"] {
        let (_, ack) = cli.open_ws("/api/ws", q).await;
        assert!(!ack.ok && ack.status == 502, "expected 502 for {q}, got {ack:?}");
        assert!(!ack.error_message.contains("secret_"), "upstream header leaked in {ack:?}");
        assert!(!ack.error_message.contains("upstream_"), "upstream body leaked in {ack:?}");
    }
    assert_eq!(sink_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 4. Stop disposable listener (closed port -> I/O failure -> 502), then restart on SAME port -> 101 succeeds!
    gw.stop();
    // Wait deterministically until port is closed and fail explicitly on exhaustion (D11)
    let mut port_closed = false;
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(gw_addr).await.is_err() {
            port_closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(port_closed, "disposable gateway listener port did not close before 502 check");
    let (_, ack_closed) = cli.open_ws("/api/ws", "case=ok").await;
    assert!(!ack_closed.ok && ack_closed.status == 502);

    // Restart listener on same gw_addr and verify next valid WS stream succeeds on same Noise/Yamux session
    let gw_restarted = start_generic_recording_gateway(gw_addr, make_http_handler(), make_ws_handler()).await;
    let (_, ack_ok) = cli.open_ws("/api/ws", "case=ok").await;
    assert!(ack_ok.ok && ack_ok.status == 101);

    gw_restarted.stop();
    sink_task.abort();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_13_ws_query_separation_and_bidirectional_frames() {
    let cli_priv = [0x67u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|_| MockHttpReply {
            status_line: "200 OK".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"auth_required":false}"#.to_vec(),
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs13", gw.addr, HashSet::from([cli_pub])).await;
    let mut cli = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_priv, fixture.gw_pub)
        .await
        .unwrap();

    let (ws_sid, ack) = cli.open_ws("/api/ws", "ticket=t1&profile=default").await;
    assert!(ack.ok && ack.status == 101);

    // First frame from mock gateway is JSON-RPC gateway.ready
    let ready_frames = cli.recv_substream_frames().await.unwrap();
    assert!(matches!(
        &ready_frames[0].1.payload,
        Some(Payload::WsFrame(wf)) if !wf.is_binary && wf.data == br#"{"event":"gateway.ready"}"#
    ));

    // Send binary frame and verify bidirectional echo
    let bin_payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01];
    cli.send_substream(
        ws_sid,
        0,
        &SubstreamFrame {
            payload: Some(Payload::WsFrame(WsFrame {
                is_binary: true,
                data: bin_payload.clone(),
            })),
        },
    )
    .await;
    let echo_frames = cli.recv_substream_frames().await.unwrap();
    assert!(matches!(
        &echo_frames[0].1.payload,
        Some(Payload::WsFrame(wf)) if wf.is_binary && wf.data == bin_payload
    ));

    let ws_ups = gw.take_ws_upgrades();
    assert_eq!(ws_ups.len(), 1);
    assert_eq!(ws_ups[0].path, "/api/ws");
    assert_eq!(ws_ups[0].query, "ticket=t1&profile=default");
    assert_eq!(ws_ups[0].header_first("host"), Some(gw.addr.to_string().as_str()));
    assert_eq!(
        ws_ups[0].header_first("origin"),
        Some(format!("http://{}", gw.addr).as_str())
    );

    gw.stop();
    fixture.cleanup();
}

#[tokio::test]
async fn rs_1c_14_forbidden_tunnel_routes_never_touch_upstream() {
    let cli_priv = [0x68u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();

    let gw = start_generic_recording_gateway(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(|_| MockHttpReply {
            status_line: "200 OK".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"auth_required":false}"#.to_vec(),
        }),
        Arc::new(|_| MockWsAction::AcceptEcho),
    )
    .await;

    let fixture = L3SidecarFixture::start("rs14", gw.addr, HashSet::from([cli_pub])).await;
    let mut cli = MockRelayClient::connect(&fixture.pop_ws_url, &fixture.instance_id, cli_priv, fixture.gw_pub)
        .await
        .unwrap();

    // Reset counts AFTER bootstrap /api/status probe
    gw.reset_counts();

    for (method, path) in [
        ("POST", "/api/plugins/hermes-flux-relay/enroll"),
        ("GET", "/auth/native/authorize"),
        ("GET", "/api/../etc/passwd"),
    ] {
        let (st, _, _, _) = cli.send_http_request(method, path, "", vec![], vec![], true).await;
        assert_eq!(st, 403, "expected 403 for {method} {path}");
    }

    assert_eq!(gw.take_http_requests().len(), 0, "forbidden routes must produce 0 upstream HTTP requests");
    assert_eq!(gw.accept_count(), 0, "forbidden routes must produce 0 upstream TCP accepts");

    gw.stop();
    fixture.cleanup();
}
