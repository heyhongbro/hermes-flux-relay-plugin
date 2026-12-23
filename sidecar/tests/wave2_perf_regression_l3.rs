use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::mux::{
    SubstreamFrameReader, YamuxFrame, YamuxParser, YAMUX_FLAG_FIN, YAMUX_FLAG_RST, YAMUX_FLAG_SYN,
    YAMUX_TYPE_DATA, YAMUX_TYPE_PING,
};
use hermes_flux_relay_sidecar::tunnel::{
    encode_base64, start_sidecar, start_sidecar_supervisor_with_options, SidecarConfig,
    SidecarEvent, SidecarSupervisorConfig, SupervisorOptions,
};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::noise::InitiatorHandshake;
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    encode_length_prefixed, substream_frame::Payload, tunnel_frame::Body, AuthAck, ConnectReq,
    HttpBodyChunk, HttpReqHead, NoiseData, PopEndpoint, PopManifest, QuotaState,
    SessionCredit, SubstreamFrame, TunnelFrame, WsFrame, WsOpen,
};
use hermes_relay_protocol::{DOMAIN_POP_MANIFEST, PROTOCOL_VERSION};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Notify, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct GatewayMockState {
    infinite_closed: AtomicBool,
    infinite_closed_notify: Notify,
    infinite_chunks_sent: AtomicUsize,
}

impl GatewayMockState {
    fn new() -> Self {
        Self {
            infinite_closed: AtomicBool::new(false),
            infinite_closed_notify: Notify::new(),
            infinite_chunks_sent: AtomicUsize::new(0),
        }
    }
}

async fn start_wave2_mock_gateway(state: Arc<GatewayMockState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut peek_buf = [0u8; 2048];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let peek_head = String::from_utf8_lossy(&peek_buf[..n]).to_ascii_lowercase();
                if peek_head.contains("upgrade: websocket") && peek_head.contains(" /api/ws") {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while let Some(Ok(msg)) = ws.next().await {
                            match msg {
                                WsMessage::Text(txt) if txt == "send_huge" => {
                                    // 1.5 MiB binary frame (> MAX_SUBSTREAM_FRAME_LEN = 1 MiB)
                                    let huge = vec![0xABu8; 1_572_864];
                                    let _ = ws.send(WsMessage::Binary(huge)).await;
                                }
                                WsMessage::Text(txt) if txt == "drop_eof" => {
                                    // Abrupt TCP drop without sending a WS Close frame
                                    drop(ws);
                                    return;
                                }
                                WsMessage::Text(_) | WsMessage::Binary(_) => {
                                    if ws.send(msg).await.is_err() {
                                        break;
                                    }
                                }
                                WsMessage::Close(_) => break,
                                _ => {}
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
                let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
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

                if method == "GET" && path == "/api/fs/infinite" {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        st.infinite_closed.store(true, Ordering::SeqCst);
                        st.infinite_closed_notify.notify_waiters();
                        return;
                    }
                    let chunk = vec![0x42u8; 16_384];
                    let chunk_hdr = format!("{:x}\r\n", chunk.len());
                    loop {
                        if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                            || stream.write_all(&chunk).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            break;
                        }
                        st.infinite_chunks_sent.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    st.infinite_closed.store(true, Ordering::SeqCst);
                    st.infinite_closed_notify.notify_waiters();
                    return;
                }

                let (status_line, extra_hdrs, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) =
                    match (method, path) {
                        ("GET", "/api/status") => (
                            "200 OK",
                            vec![("Content-Type", "application/json".into())],
                            br#"{"status":"ok","auth_required":true,"version":"0.1.8"}"#.to_vec(),
                        ),
                        ("POST", "/auth/password-login") => {
                            let body_text = String::from_utf8_lossy(body_bytes);
                            let user = if body_text.contains("alice") {
                                "alice"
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
                            (
                                "200 OK",
                                vec![("Content-Type", "application/json".into())],
                                serde_json::json!({ "cookie": cookie })
                                    .to_string()
                                    .into_bytes(),
                            )
                        }
                        ("GET", "/api/fs/list") => {
                            let sz = query
                                .strip_prefix("size=")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(49_152);
                            let mut payload = Vec::with_capacity(sz);
                            payload.extend_from_slice(b"{\"entries\":\"");
                            while payload.len() + 2 < sz {
                                payload.push(b'a');
                            }
                            payload.extend_from_slice(b"\"}");
                            (
                                "200 OK",
                                vec![("Content-Type", "application/json".into())],
                                payload,
                            )
                        }
                        ("GET", "/api/fs/download") => {
                            let sz = query
                                .split('&')
                                .find_map(|p| p.strip_prefix("size="))
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(65_536);
                            let fill = query
                                .split('&')
                                .find_map(|p| p.strip_prefix("fill="))
                                .and_then(|s| s.parse::<u8>().ok())
                                .unwrap_or(0x55);
                            (
                                "200 OK",
                                vec![("Content-Type", "application/octet-stream".into())],
                                vec![fill; sz],
                            )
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

struct CreditTrackingPopController {
    initial_credit: AtomicU64,
    auto_replenish: AtomicBool,
    remaining_credit: AtomicI64,
    min_remaining_credit: AtomicI64,
    gw_tx_slot: RwLock<Option<mpsc::Sender<TunnelFrame>>>,
    last_client_id: Mutex<Option<String>>,
    force_close_gw: Notify,
}

impl CreditTrackingPopController {
    fn new(initial_credit: u64, auto_replenish: bool) -> Arc<Self> {
        Arc::new(Self {
            initial_credit: AtomicU64::new(initial_credit),
            auto_replenish: AtomicBool::new(auto_replenish),
            remaining_credit: AtomicI64::new(initial_credit as i64),
            min_remaining_credit: AtomicI64::new(initial_credit as i64),
            gw_tx_slot: RwLock::new(None),
            last_client_id: Mutex::new(None),
            force_close_gw: Notify::new(),
        })
    }

    async fn grant_credit(&self, bytes: u64) {
        let cid = self.last_client_id.lock().unwrap().clone();
        if let (Some(cid), Some(gw_tx)) = (cid, self.gw_tx_slot.read().await.clone()) {
            self.remaining_credit
                .fetch_add(bytes as i64, Ordering::SeqCst);
            let _ = gw_tx
                .send(TunnelFrame {
                    version: 1,
                    client_id: cid,
                    transport_epoch: 0,
                    body: Some(Body::SessionCredit(SessionCredit {
                        credit_bytes: bytes,
                    })),
                })
                .await;
        }
    }

    async fn send_quota(&self, qs: QuotaState) {
        if let Some(gw_tx) = self.gw_tx_slot.read().await.clone() {
            let _ = gw_tx
                .send(TunnelFrame {
                    version: 1,
                    client_id: String::new(),
                    transport_epoch: 0,
                    body: Some(Body::QuotaState(qs)),
                })
                .await;
        }
    }

    fn min_credit_observed(&self) -> i64 {
        self.min_remaining_credit.load(Ordering::SeqCst)
    }

    fn current_credit(&self) -> i64 {
        self.remaining_credit.load(Ordering::SeqCst)
    }
}

async fn start_credit_tracking_pop(
    pop_id: &'static str,
    ctrl: Arc<CreditTrackingPopController>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_txs: Arc<RwLock<HashMap<String, mpsc::Sender<TunnelFrame>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let seq = Arc::new(AtomicU64::new(1));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let ctrl = Arc::clone(&ctrl);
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
                let (out_tx, mut out_rx) = mpsc::channel::<TunnelFrame>(2048);

                let writer = tokio::spawn(async move {
                    while let Some(f) = out_rx.recv().await {
                        if ws_tx
                            .send(WsMessage::Binary(f.encode_to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });

                let cid = if is_gw {
                    *ctrl.gw_tx_slot.write().await = Some(out_tx.clone());
                    String::new()
                } else {
                    let id = format!("cli#{}", seq.fetch_add(1, Ordering::Relaxed));
                    client_txs.write().await.insert(id.clone(), out_tx.clone());
                    *ctrl.last_client_id.lock().unwrap() = Some(id.clone());
                    id
                };

                let _ = out_tx
                    .send(TunnelFrame {
                        version: 1,
                        client_id: String::new(),
                        transport_epoch: 0,
                        body: Some(Body::AuthAck(AuthAck {
                            ok: true,
                            pop_id: pop_id.into(),
                            error_code: String::new(),
                        })),
                    })
                    .await;

                loop {
                    let msg_opt = if is_gw {
                        tokio::select! {
                            _ = ctrl.force_close_gw.notified() => break,
                            m = ws_rx.next() => m,
                        }
                    } else {
                        ws_rx.next().await
                    };
                    let Some(Ok(msg)) = msg_opt else {
                        break;
                    };
                    let WsMessage::Binary(b) = msg else {
                        if msg.is_close() {
                            break;
                        }
                        continue;
                    };
                    let mut tf = TunnelFrame::decode(b.as_slice()).unwrap();
                    if is_gw {
                        if let Some(Body::NoiseData(ref nd)) = tf.body {
                            let len = nd.ciphertext.len() as i64;
                            let after = ctrl.remaining_credit.fetch_sub(len, Ordering::SeqCst) - len;
                            let mut cur_min = ctrl.min_remaining_credit.load(Ordering::SeqCst);
                            while after < cur_min {
                                match ctrl.min_remaining_credit.compare_exchange_weak(
                                    cur_min,
                                    after,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                ) {
                                    Ok(_) => break,
                                    Err(actual) => cur_min = actual,
                                }
                            }
                            if ctrl.auto_replenish.load(Ordering::SeqCst) && !tf.client_id.is_empty()
                            {
                                ctrl.remaining_credit.fetch_add(len, Ordering::SeqCst);
                                let _ = out_tx
                                    .send(TunnelFrame {
                                        version: 1,
                                        client_id: tf.client_id.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::SessionCredit(SessionCredit {
                                            credit_bytes: len as u64,
                                        })),
                                    })
                                    .await;
                            }
                        }
                        if !tf.client_id.is_empty() {
                            if let Some(tx) = client_txs.read().await.get(&tf.client_id).cloned() {
                                let _ = tx.send(tf).await;
                            }
                        }
                    } else {
                        let is_connect_req = matches!(tf.body, Some(Body::ConnectReq(_)));
                        tf.client_id = cid.clone();
                        if let Some(gw_tx) = ctrl.gw_tx_slot.read().await.clone() {
                            let _ = gw_tx.send(tf).await;
                            if is_connect_req {
                                let init_c = ctrl.initial_credit.load(Ordering::SeqCst);
                                ctrl.remaining_credit.store(init_c as i64, Ordering::SeqCst);
                                ctrl.min_remaining_credit
                                    .store(init_c as i64, Ordering::SeqCst);
                                let _ = gw_tx
                                    .send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::SessionCredit(SessionCredit {
                                            credit_bytes: init_c,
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

struct TestClient {
    ws_tx: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsMessage,
    >,
    ws_rx: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    tx_state: hermes_relay_protocol::noise::TransportState,
    parser: YamuxParser,
    stream_readers: HashMap<u32, SubstreamFrameReader>,
    next_stream_id: u32,
}

impl TestClient {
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
            let msg = ws_rx
                .next()
                .await
                .ok_or("eof")?
                .map_err(|e| e.to_string())?;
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

    fn alloc_stream_id(&mut self) -> u32 {
        let sid = self.next_stream_id;
        self.next_stream_id += 2;
        sid
    }

    async fn send_yamux(&mut self, yf: &YamuxFrame) {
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

    async fn send_substream(&mut self, stream_id: u32, flags: u16, frame: &SubstreamFrame) {
        let payload = encode_length_prefixed(frame).unwrap();
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags,
            stream_id,
            length: payload.len() as u32,
            data: Bytes::from(payload),
        };
        self.send_yamux(&yf).await;
    }

    async fn send_http_get(&mut self, path: &str, query: &str) -> u32 {
        let sid = self.alloc_stream_id();
        self.send_substream(
            sid,
            YAMUX_FLAG_SYN | YAMUX_FLAG_FIN,
            &SubstreamFrame {
                payload: Some(Payload::HttpReqHead(HttpReqHead {
                    method: "GET".into(),
                    path: path.into(),
                    query: query.into(),
                    headers: vec![],
                    has_body: false,
                })),
            },
        )
        .await;
        sid
    }

    async fn send_rst(&mut self, stream_id: u32) {
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags: YAMUX_FLAG_RST,
            stream_id,
            length: 0,
            data: Bytes::new(),
        };
        self.send_yamux(&yf).await;
    }

    async fn recv_next_substream_frames(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<(u32, SubstreamFrame, bool)>, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let msg = tokio::time::timeout_at(deadline, self.ws_rx.next())
                .await
                .map_err(|_| "timeout".to_string())?
                .ok_or("eof")?
                .map_err(|e| e.to_string())?;
            if let WsMessage::Binary(b) = msg {
                let tf = TunnelFrame::decode(b.as_slice()).map_err(|e| e.to_string())?;
                if let Some(Body::NoiseData(nd)) = tf.body {
                    let pt = self
                        .tx_state
                        .recv
                        .decrypt_with_ad(b"", &nd.ciphertext)
                        .map_err(|e| format!("decrypt_err:{e:?}"))?;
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
}

fn setup_temp_store(tag: &str, client_pub: [u8; 32]) -> (std::path::PathBuf, Arc<SidecarStateStore>) {
    let dir = std::env::temp_dir().join(format!(
        "hermes-wave2-{tag}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    store
        .save_authorized_clients(&HashSet::from([client_pub]))
        .unwrap();
    (dir, store)
}

fn build_manifest(root_sk: &SigningKey, pops: Vec<PopEndpoint>) -> hermes_relay_protocol::wire::SignedEnvelope {
    let now = now_ms();
    let manifest = PopManifest {
        manifest_version: 1,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 60_000,
        pops,
        cmd_signing_keys: vec![],
    };
    sign_envelope(root_sk, "root", DOMAIN_POP_MANIFEST, manifest.encode_to_vec())
}

/// RG-1a:
/// 1) Saturate low_tx down to credit floor (high_reserve) -> WS high_tx preempts immediately (< 50ms e2e),
///    and POP's send_credit NEVER underflows negative.
/// 2) Tiny 16 KiB POP credit window (Old POP N-1 compat) -> proportional high_reserve does NOT deadlock low_rx,
///    full 64 KiB download succeeds with zero negative credit overshoot.
#[tokio::test]
async fn rg_1a_credit_floor_preemption_no_negative_overshoot_and_tiny_16kib_window() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(gw_state).await;

    // Part 1: 128 KiB initial window, NO auto-replenish -> low_tx saturates down to high_reserve (32 KiB)
    let pop_ctrl = CreditTrackingPopController::new(131_072, false);
    let pop_addr = start_credit_tracking_pop("pop-rg1a", Arc::clone(&pop_ctrl)).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-rg1a".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_priv = [0xA1u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("rg1a-p1", cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-rg1a".into(),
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
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap(),
        SidecarEvent::Authenticated { .. }
    ));

    let mut cli = TestClient::connect(&pop_ws_url, "inst-rg1a", cli_priv, gw_pub)
        .await
        .unwrap();

    // Open WS tunnel first
    let ws_sid = cli.alloc_stream_id();
    cli.send_substream(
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
    let ack = cli
        .recv_next_substream_frames(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(matches!(ack[0].1.payload, Some(Payload::WsOpenAck(ref a)) if a.ok));

    // Start a 512 KiB bulk download to saturate low_tx down to high_reserve
    let _bulk_sid = cli.send_http_get("/api/fs/download", "size=524288").await;

    // Drain bulk frames until low_tx pauses at high_reserve
    let mut bulk_received = 0usize;
    while let Ok(frames) = cli
        .recv_next_substream_frames(Duration::from_millis(120))
        .await
    {
        for (_, sf, _) in frames {
            if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                bulk_received += c.data.len();
            }
        }
    }
    assert!(bulk_received > 0, "expected some bulk data before hitting high_reserve");
    assert!(
        pop_ctrl.min_credit_observed() >= 0,
        "send_credit MUST NEVER underflow negative! min_credit={}",
        pop_ctrl.min_credit_observed()
    );
    assert!(
        pop_ctrl.current_credit() >= 16_384,
        "low_tx must stop at proportional high_reserve (32 KiB for 128 KiB window), remaining={}",
        pop_ctrl.current_credit()
    );

    // Now send high-priority WS RPC while low_tx is stalled at the credit floor!
    let t0 = Instant::now();
    cli.send_substream(
        ws_sid,
        0,
        &SubstreamFrame {
            payload: Some(Payload::WsFrame(WsFrame {
                is_binary: false,
                data: b"{\"urgent\":true}".to_vec(),
            })),
        },
    )
    .await;

    let mut got_ws_echo = false;
    let ws_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < ws_deadline {
        if let Ok(frames) = cli
            .recv_next_substream_frames(Duration::from_millis(100))
            .await
        {
            for (sid, sf, _) in frames {
                if sid == ws_sid {
                    if let Some(Payload::WsFrame(wf)) = sf.payload {
                        if wf.data == b"{\"urgent\":true}" {
                            got_ws_echo = true;
                            break;
                        }
                    }
                }
            }
            if got_ws_echo {
                break;
            }
        }
    }
    let preempt_ms = t0.elapsed().as_millis();
    assert!(
        got_ws_echo,
        "high-priority WS RPC must preempt stalled low_tx using high_reserve!"
    );
    assert!(
        preempt_ms < 100,
        "WS preemption took too long: {preempt_ms}ms"
    );
    assert!(
        pop_ctrl.min_credit_observed() >= 0,
        "send_credit underflowed negative after WS preemption: {}",
        pop_ctrl.min_credit_observed()
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Part 2: Tiny 16 KiB POP credit window (Old POP N-1 compat) with auto-replenish
    let pop_ctrl2 = CreditTrackingPopController::new(16_384, true);
    let pop_addr2 = start_credit_tracking_pop("pop-rg1a-tiny", Arc::clone(&pop_ctrl2)).await;
    let pop_ws_url2 = format!("ws://{pop_addr2}");
    let manifest_env2 = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-rg1a-tiny".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr2.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let (tmp_dir2, store2) = setup_temp_store("rg1a-p2", cli_pub);
    let handle2 = start_sidecar(SidecarConfig {
        instance_id: "inst-rg1a-tiny".into(),
        pop_ws_url: pop_ws_url2.clone(),
        pop_ticket: b"gw-ticket".to_vec(),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: Arc::clone(&store2),
        root_verifying_key: root_sk.verifying_key(),
        initial_manifest: Some(manifest_env2),
        control_plane_url: None,
        gateway_token: None,
    })
    .await
    .unwrap();
    let mut events2 = handle2.take_events_rx().unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), events2.recv())
            .await
            .unwrap()
            .unwrap(),
        SidecarEvent::Authenticated { .. }
    ));

    let mut cli2 = TestClient::connect(&pop_ws_url2, "inst-rg1a-tiny", cli_priv, gw_pub)
        .await
        .unwrap();
    let sid2 = cli2.send_http_get("/api/fs/download", "size=65536").await;
    let mut got_bytes = 0usize;
    let mut got_eof = false;
    while !got_eof {
        let frames = cli2
            .recv_next_substream_frames(Duration::from_secs(3))
            .await
            .expect("tiny 16 KiB POP window must NOT deadlock low_rx");
        for (sid, sf, fin) in frames {
            if sid == sid2 {
                if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                    got_bytes += c.data.len();
                    if c.eof || fin {
                        got_eof = true;
                    }
                }
            }
        }
    }
    assert_eq!(got_bytes, 65_536);
    assert!(
        pop_ctrl2.min_credit_observed() >= 0,
        "tiny 16 KiB POP window must NEVER underflow negative! min_credit={}",
        pop_ctrl2.min_credit_observed()
    );

    handle2.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir2);
}

/// RG-2a: Stream infinite HTTP GET body, send YAMUX_FLAG_RST after HttpReqHead+FIN ->
/// upstream loopback TCP connection closes in < 100ms and stops streaming.
#[tokio::test]
async fn rg_2a_yamux_rst_cancels_active_http_get_and_closes_upstream_within_100ms() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(Arc::clone(&gw_state)).await;
    let pop_ctrl = CreditTrackingPopController::new(1_048_576, true);
    let pop_addr = start_credit_tracking_pop("pop-rg2a", pop_ctrl).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-rg2a".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_priv = [0xA2u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("rg2a", cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-rg2a".into(),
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
    let _ = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap();

    let mut cli = TestClient::connect(&pop_ws_url, "inst-rg2a", cli_priv, gw_pub)
        .await
        .unwrap();
    // Send GET with SYN | FIN (standard HTTP GET)
    let sid = cli.send_http_get("/api/fs/infinite", "").await;

    // Wait for first body chunk so we know upstream is actively streaming
    let mut got_chunk = false;
    while !got_chunk {
        let frames = cli
            .recv_next_substream_frames(Duration::from_secs(2))
            .await
            .unwrap();
        for (fsid, sf, _) in frames {
            if fsid == sid && matches!(sf.payload, Some(Payload::HttpBodyChunk(ref c)) if !c.data.is_empty())
            {
                got_chunk = true;
                break;
            }
        }
    }
    assert!(!gw_state.infinite_closed.load(Ordering::SeqCst));

    // Send YAMUX_FLAG_RST to cancel the active HTTP GET
    let t_rst = Instant::now();
    cli.send_rst(sid).await;

    if !gw_state.infinite_closed.load(Ordering::SeqCst) {
        let res = tokio::time::timeout(
            Duration::from_millis(100),
            gw_state.infinite_closed_notify.notified(),
        )
        .await;
        assert!(
            res.is_ok() || gw_state.infinite_closed.load(Ordering::SeqCst),
            "upstream mock gateway socket did NOT close within 100ms after YAMUX_FLAG_RST (chunks_sent={})",
            gw_state.infinite_chunks_sent.load(Ordering::Relaxed)
        );
    }
    assert!(
        t_rst.elapsed() < Duration::from_millis(100),
        "upstream close took {:?}, expected < 100ms",
        t_rst.elapsed()
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// RG-3: proxy.rs receives >1 MiB WS frame (1.5 MiB) AND upstream EOF ->
/// sends explicit WsClose (1009 for >1 MiB, clean close for EOF) and terminates cleanly (zero zombie task).
#[tokio::test]
async fn rg_3_ws_oversized_frame_and_upstream_eof_send_explicit_close_with_zero_zombies() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(gw_state).await;
    let pop_ctrl = CreditTrackingPopController::new(1_048_576, true);
    let pop_addr = start_credit_tracking_pop("pop-rg3", pop_ctrl).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x43u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-rg3".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_priv = [0xA3u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("rg3", cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-rg3".into(),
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
    let _ = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap();

    let mut cli = TestClient::connect(&pop_ws_url, "inst-rg3", cli_priv, gw_pub)
        .await
        .unwrap();

    // Case A: 1.5 MiB frame from upstream Gateway -> explicit WsClose(code=1009) + stream removed
    let ws1 = cli.alloc_stream_id();
    cli.send_substream(
        ws1,
        YAMUX_FLAG_SYN,
        &SubstreamFrame {
            payload: Some(Payload::WsOpen(WsOpen {
                path: "/api/ws".into(),
                query: String::new(),
            })),
        },
    )
    .await;
    let ack1 = cli
        .recv_next_substream_frames(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(matches!(ack1[0].1.payload, Some(Payload::WsOpenAck(ref a)) if a.ok));

    cli.send_substream(
        ws1,
        0,
        &SubstreamFrame {
            payload: Some(Payload::WsFrame(WsFrame {
                is_binary: false,
                data: b"send_huge".to_vec(),
            })),
        },
    )
    .await;

    let close1 = cli
        .recv_next_substream_frames(Duration::from_secs(2))
        .await
        .expect("expected explicit WsClose(1009) on >1 MiB WS frame");
    assert!(
        close1.iter().any(|(sid, sf, fin)| {
            *sid == ws1
                && *fin
                && matches!(sf.payload, Some(Payload::WsClose(ref wc)) if wc.code == 1009)
        }),
        "expected WsClose(code=1009, fin=true), got: {close1:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        handle.active_streams_count().await,
        0,
        "handle_ws_tunnel must terminate cleanly (no zombie task after >1 MiB frame)"
    );

    // Case B: Upstream abrupt TCP EOF -> explicit clean WsClose + stream removed
    let ws2 = cli.alloc_stream_id();
    cli.send_substream(
        ws2,
        YAMUX_FLAG_SYN,
        &SubstreamFrame {
            payload: Some(Payload::WsOpen(WsOpen {
                path: "/api/ws".into(),
                query: String::new(),
            })),
        },
    )
    .await;
    let ack2 = cli
        .recv_next_substream_frames(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(matches!(ack2[0].1.payload, Some(Payload::WsOpenAck(ref a)) if a.ok));

    cli.send_substream(
        ws2,
        0,
        &SubstreamFrame {
            payload: Some(Payload::WsFrame(WsFrame {
                is_binary: false,
                data: b"drop_eof".to_vec(),
            })),
        },
    )
    .await;

    let close2 = cli
        .recv_next_substream_frames(Duration::from_secs(2))
        .await
        .expect("expected explicit WsClose on upstream EOF");
    assert!(
        close2.iter().any(|(sid, sf, fin)| {
            *sid == ws2 && *fin && matches!(sf.payload, Some(Payload::WsClose(_)))
        }),
        "expected WsClose(fin=true) on upstream EOF, got: {close2:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        handle.active_streams_count().await,
        0,
        "handle_ws_tunnel must terminate cleanly (no zombie task after upstream EOF)"
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// RG-9: Flood >1,400 encrypted Noise frames (exceeding ctrl_mux_tx=256 AND inbound_tx=1024) while
/// !credit_ready -> verify 0 silent Noise frame drops (no AEAD nonce desync; after credit is granted,
/// subsequent encrypted HTTP GET /api/status succeeds with 200 OK).
#[tokio::test]
async fn rg_9_no_silent_noise_frame_drop_or_task_ab_deadlock_when_credit_exhausted() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(gw_state).await;
    // Initial credit = 48B (just enough for Msg2 -> leaves 0B credit -> !credit_ready!)
    let pop_ctrl = CreditTrackingPopController::new(48, false);
    let pop_addr = start_credit_tracking_pop("pop-rg9", Arc::clone(&pop_ctrl)).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x49u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-rg9".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_priv = [0xA9u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("rg9", cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-rg9".into(),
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
    let _ = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap();

    let mut cli = TestClient::connect(&pop_ws_url, "inst-rg9", cli_priv, gw_pub)
        .await
        .unwrap();

    // Send 1,500 encrypted Yamux PING SYN frames while send_credit == 0 (!credit_ready).
    // On buggy code: ctrl_mux_tx (256) fills -> Task A blocks -> inbound_tx (1024) fills ->
    // frames 1281..1500 silently dropped -> AEAD nonce permanently desynced!
    for i in 1..=1500u32 {
        let ping = YamuxFrame {
            frame_type: YAMUX_TYPE_PING,
            flags: YAMUX_FLAG_SYN,
            stream_id: 0,
            length: i,
            data: Bytes::new(),
        };
        cli.send_yamux(&ping).await;
    }

    // Give Sidecar a moment to process inbound burst while still !credit_ready
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        pop_ctrl.min_credit_observed() >= 0,
        "must not transmit without credit while !credit_ready, min_credit={}",
        pop_ctrl.min_credit_observed()
    );

    // Now replenish credit and send an encrypted HTTP GET /api/status!
    // If even 1 Noise frame was silently dropped, AEAD decryption on Sidecar will fail.
    pop_ctrl.grant_credit(524_288).await;
    let status_sid = cli.send_http_get("/api/status", "").await;

    let mut got_200 = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !got_200 {
        let frames = cli
            .recv_next_substream_frames(Duration::from_secs(2))
            .await
            .expect("after credit grant, /api/status must decrypt & respond without AEAD nonce desync");
        for (sid, sf, _) in frames {
            if sid == status_sid {
                if let Some(Payload::HttpResHead(h)) = sf.payload {
                    assert_eq!(h.status, 200);
                    got_200 = true;
                }
            }
        }
    }
    assert!(
        got_200,
        "expected HTTP 200 from /api/status proving 0 silent Noise frame drops"
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Three-Tier HTTP Priority (16 KiB First-Chunk Boost for /api/fs/list + high tier for /api/status)
/// AND Per-Stream Fair Interleaving on low_tx.
#[tokio::test]
async fn wave2_three_tier_http_boost_and_per_stream_fair_interleaving() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(gw_state).await;

    // Part 1: 16 KiB first-chunk boost for /api/fs/list while low_tx is paused at high_reserve
    let pop_ctrl = CreditTrackingPopController::new(131_072, false);
    let pop_addr = start_credit_tracking_pop("pop-boost", Arc::clone(&pop_ctrl)).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: "pop-boost".into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_priv = [0xA4u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("boost", cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: "inst-boost".into(),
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
    let _ = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap();

    let mut cli = TestClient::connect(&pop_ws_url, "inst-boost", cli_priv, gw_pub)
        .await
        .unwrap();

    // Saturate low_tx down to high_reserve (32 KiB for 128 KiB window)
    let _bulk = cli.send_http_get("/api/fs/download", "size=524288").await;
    while cli
        .recv_next_substream_frames(Duration::from_millis(120))
        .await
        .is_ok()
    {}

    // Now request 48 KiB /api/fs/list -> HttpResHead + first 16 KiB MUST arrive via high_tx,
    // while remaining 32 KiB demotes to low_tx (waits for credit replenishment).
    let list_sid = cli.send_http_get("/api/fs/list", "size=49152").await;
    let mut list_head_ok = false;
    let mut list_boosted_bytes = 0usize;
    let mut list_eof_early = false;
    while let Ok(frames) = cli
        .recv_next_substream_frames(Duration::from_millis(150))
        .await
    {
        for (sid, sf, fin) in frames {
            if sid == list_sid {
                match sf.payload {
                    Some(Payload::HttpResHead(h)) => {
                        assert_eq!(h.status, 200);
                        list_head_ok = true;
                    }
                    Some(Payload::HttpBodyChunk(c)) => {
                        list_boosted_bytes += c.data.len();
                        if c.eof || fin {
                            list_eof_early = true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(
        list_head_ok,
        "/api/fs/list HttpResHead must be boosted onto high_tx even when low_tx is stalled"
    );
    assert_eq!(
        list_boosted_bytes, 16_384,
        "/api/fs/list must boost exactly 16 KiB on high_tx and demote the rest to low_tx"
    );
    assert!(
        !list_eof_early,
        "remaining 32 KiB of /api/fs/list must be demoted to low_tx, not boosted on high_tx"
    );

    // /api/status must also complete fully on high_tx while low_tx is still paused!
    let status_sid = cli.send_http_get("/api/status", "").await;
    let mut status_done = false;
    while let Ok(frames) = cli
        .recv_next_substream_frames(Duration::from_millis(200))
        .await
    {
        for (sid, sf, fin) in frames {
            if sid == status_sid {
                if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                    if c.eof || fin {
                        status_done = true;
                        break;
                    }
                }
            }
        }
        if status_done {
            break;
        }
    }
    assert!(status_done, "/api/status must complete fully on high_tx");

    // Replenish credit and verify /api/fs/list finishes all 49,152 bytes in order
    pop_ctrl.auto_replenish.store(true, Ordering::SeqCst);
    pop_ctrl.grant_credit(1_048_576).await;
    let mut list_total = list_boosted_bytes;
    let mut list_done = false;
    while !list_done {
        let frames = cli
            .recv_next_substream_frames(Duration::from_secs(3))
            .await
            .unwrap();
        for (sid, sf, fin) in frames {
            if sid == list_sid {
                if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                    list_total += c.data.len();
                    if c.eof || fin {
                        list_done = true;
                    }
                }
            }
        }
    }
    assert_eq!(list_total, 49_152);

    // Part 2: Per-stream fair interleaving under pacing (3 x 384 KiB downloads + 1 x 96 KiB download)
    // Pace low_rx gently so all 4 streams queue concurrently in the fair scheduler.
    pop_ctrl
        .send_quota(QuotaState {
            throttled: false,
            sustained_bps: 4_000_000, // 4 Mbps (~500 KB/s) -> ~30ms per 16 KiB chunk
            throttled_bps: 0,
            recommended_chunk_bytes: 16_384,
            recommended_window_bytes: 262_144,
            monthly_remaining_bytes: 1_000_000_000,
            attachment_warn_bytes: 0,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let s1 = cli.send_http_get("/api/fs/download", "size=393216&fill=1").await;
    let s2 = cli.send_http_get("/api/fs/download", "size=393216&fill=2").await;
    let s3 = cli.send_http_get("/api/fs/download", "size=393216&fill=3").await;
    let s4 = cli.send_http_get("/api/fs/download", "size=98304&fill=4").await;

    let mut finished_order = Vec::new();
    let mut received_by_stream: HashMap<u32, usize> = HashMap::new();
    while finished_order.len() < 4 {
        let frames = cli
            .recv_next_substream_frames(Duration::from_secs(8))
            .await
            .unwrap();
        for (sid, sf, fin) in frames {
            if ![s1, s2, s3, s4].contains(&sid) {
                continue;
            }
            if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                *received_by_stream.entry(sid).or_insert(0) += c.data.len();
                if (c.eof || fin) && !finished_order.contains(&sid) {
                    finished_order.push(sid);
                }
            }
        }
    }
    assert_eq!(received_by_stream[&s4], 98_304);
    assert_eq!(
        finished_order[0], s4,
        "96 KiB stream s4 must finish FIRST via per-stream round-robin fair interleaving, got order: {finished_order:?} (s1={s1}, s2={s2}, s3={s3}, s4={s4})"
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Persistent CookieJarMap across Sidecar supervisor reconnect/failover.
#[tokio::test]
async fn wave2_cookie_jar_persists_across_supervisor_reconnect() {
    let gw_state = Arc::new(GatewayMockState::new());
    let gw_addr = start_wave2_mock_gateway(gw_state).await;

    let pop1_ctrl = CreditTrackingPopController::new(1_048_576, true);
    let pop1_addr = start_credit_tracking_pop("pop-cookie-1", Arc::clone(&pop1_ctrl)).await;
    let pop2_ctrl = CreditTrackingPopController::new(1_048_576, true);
    let pop2_addr = start_credit_tracking_pop("pop-cookie-2", Arc::clone(&pop2_ctrl)).await;

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x45u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![
            PopEndpoint {
                pop_id: "pop-cookie-1".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop1_addr.port() as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
            PopEndpoint {
                pop_id: "pop-cookie-2".into(),
                region_id: "local".into(),
                wss_host: "127.0.0.1".into(),
                port: pop2_addr.port() as u32,
                spki_pin_sha256: String::new(),
            allow_plaintext: false,
            },
        ],
    );
    let cli_priv = [0xA5u8; 32];
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store("cookie-persist", cli_pub);

    // Minimal mock control-plane serving /v1/scheduler/assign and /v1/instances/.../devices
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let assign_count = Arc::new(AtomicUsize::new(0));
    let cli_pub_hex = hex::encode(cli_pub);
    let ac = Arc::clone(&assign_count);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = cp_listener.accept().await else {
                break;
            };
            let ac = Arc::clone(&ac);
            let cli_pub_hex = cli_pub_hex.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/v1/scheduler/assign") {
                    let idx = ac.fetch_add(1, Ordering::SeqCst);
                    let pop_id = if idx == 0 {
                        "pop-cookie-1"
                    } else {
                        "pop-cookie-2"
                    };
                    serde_json::json!({
                        "primaryPop": { "popId": pop_id },
                        "popTicketB64": encode_base64(b"gw-ticket-sup"),
                    })
                    .to_string()
                } else if req.contains("/devices") {
                    serde_json::json!({
                        "devices": [{
                            "clientPubKeyHex": cli_pub_hex,
                            "revokedAtMs": serde_json::Value::Null
                        }]
                    })
                    .to_string()
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let sup = start_sidecar_supervisor_with_options(
        SidecarSupervisorConfig {
            instance_id: "inst-cookie-persist".into(),
            control_plane_url: format!("http://{cp_addr}"),
            gateway_token: None,
            gateway_addr: gw_addr,
            identity: Arc::clone(&sidecar_id),
            state_store: Arc::clone(&store),
            root_verifying_key: root_sk.verifying_key(),
            initial_manifest: manifest_env,
            heartbeat_interval_ms: 0,
            blackhole_timeout_ms: 0,
            preferred_pop_id: None,
            preferred_region: None,
        },
        SupervisorOptions::default(),
    )
    .await
    .unwrap();

    // Wait for Sidecar to authenticate on POP 1
    let mut cli1 = loop {
        if let Ok(c) = TestClient::connect(
            &format!("ws://{pop1_addr}"),
            "inst-cookie-persist",
            cli_priv,
            gw_pub,
        )
        .await
        {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    };

    // Login as alice on POP 1 -> Sidecar stores hermes_sess=alice in CookieJarMap
    let login_sid = cli1.alloc_stream_id();
    cli1.send_substream(
        login_sid,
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
    cli1.send_substream(
        login_sid,
        YAMUX_FLAG_FIN,
        &SubstreamFrame {
            payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                data: br#"{"user":"alice"}"#.to_vec(),
                eof: true,
            })),
        },
    )
    .await;
    let mut login_ok = false;
    while !login_ok {
        let frames = cli1
            .recv_next_substream_frames(Duration::from_secs(2))
            .await
            .unwrap();
        for (sid, sf, fin) in frames {
            if sid == login_sid {
                if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                    if c.eof || fin {
                        login_ok = true;
                    }
                }
            }
        }
    }

    // Force POP 1 disconnect -> supervisor fails over to POP 2
    pop1_ctrl.force_close_gw.notify_waiters();

    // Wait for Sidecar to authenticate on POP 2
    let deadline = Instant::now() + Duration::from_secs(5);
    while pop2_ctrl.gw_tx_slot.read().await.is_none() {
        assert!(Instant::now() < deadline, "supervisor did not fail over to POP 2");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Connect client to POP 2 and call /api/whoami WITHOUT logging in again
    let mut cli2 = TestClient::connect(
        &format!("ws://{pop2_addr}"),
        "inst-cookie-persist",
        cli_priv,
        gw_pub,
    )
    .await
    .unwrap();
    let who_sid = cli2.send_http_get("/api/whoami", "").await;
    let mut who_body = Vec::new();
    let mut who_done = false;
    while !who_done {
        let frames = cli2
            .recv_next_substream_frames(Duration::from_secs(2))
            .await
            .unwrap();
        for (sid, sf, fin) in frames {
            if sid == who_sid {
                if let Some(Payload::HttpBodyChunk(c)) = sf.payload {
                    who_body.extend_from_slice(&c.data);
                    if c.eof || fin {
                        who_done = true;
                    }
                }
            }
        }
    }
    let json: serde_json::Value = serde_json::from_slice(&who_body).unwrap();
    assert_eq!(
        json["cookie"], "hermes_sess=alice",
        "CookieJarMap must persist across Sidecar supervisor reconnects!"
    );

    sup.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
