use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::mux::{
    fair_low_channel, SubstreamFrameReader, YamuxFrame, YamuxParser, YAMUX_FLAG_FIN,
    YAMUX_FLAG_SYN, YAMUX_TYPE_DATA,
};
use hermes_flux_relay_sidecar::tunnel::{start_sidecar, SidecarConfig, SidecarEvent};
use hermes_relay_protocol::envelope::sign_envelope;
use hermes_relay_protocol::noise::InitiatorHandshake;
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    encode_length_prefixed, substream_frame::Payload, tunnel_frame::Body, AuthAck, ConnectReq,
    HttpBodyChunk, HttpReqHead, NoiseData, PopEndpoint, PopManifest, QuotaState, SessionCredit,
    SubstreamFrame, TunnelFrame,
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

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup_temp_store(tag: &str, client_pub: [u8; 32]) -> (TempDirGuard, Arc<SidecarStateStore>) {
    let dir = std::env::temp_dir().join(format!(
        "hermes-red-{tag}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(SidecarStateStore::new(&dir).unwrap());
    store
        .save_authorized_clients(&HashSet::from([client_pub]))
        .unwrap();
    (TempDirGuard(dir), store)
}

fn build_manifest(
    root_sk: &SigningKey,
    pops: Vec<PopEndpoint>,
) -> hermes_relay_protocol::wire::SignedEnvelope {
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

async fn start_mock_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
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
                let mut content_len = 0usize;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(nr) => buf.extend_from_slice(&tmp[..nr]),
                    }
                }

                let (status_line, ctype, resp_body): (&str, &str, Vec<u8>) = match (method, path) {
                    ("GET", "/api/status") => (
                        "200 OK",
                        "application/json",
                        br#"{"status":"ok","auth_required":true,"version":"0.1.8"}"#.to_vec(),
                    ),
                    ("POST", "/api/echo") => (
                        "200 OK",
                        "application/json",
                        br#"{"echoed":true}"#.to_vec(),
                    ),
                    ("GET", "/api/fs/download") => {
                        let sz = query
                            .split('&')
                            .find_map(|p| p.strip_prefix("size="))
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(65_536);
                        ("200 OK", "application/octet-stream", vec![0x5Au8; sz])
                    }
                    _ => ("404 Not Found", "text/plain", b"not found".to_vec()),
                };

                let raw_resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(raw_resp.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    addr
}

struct MockPopCtrl {
    initial_credit: AtomicU64,
    credit_delay_ms: AtomicU64,
    credit_wire_bps: AtomicU64,
    auto_replenish: AtomicBool,
    inflight_bytes: AtomicU64,
    max_inflight_bytes: AtomicU64,
    watermark_epoch: AtomicU64,
    gw_tx_slot: RwLock<Option<mpsc::Sender<TunnelFrame>>>,
    last_client_id: Mutex<Option<String>>,
    uplink_credits: Mutex<Vec<u64>>,
    delay_tx: Mutex<Option<mpsc::UnboundedSender<(tokio::time::Instant, String, u64, u64)>>>,
    next_wire_free_at: Mutex<Option<tokio::time::Instant>>,
}

impl MockPopCtrl {
    fn new(initial_credit: u64, credit_delay_ms: u64, auto_replenish: bool) -> Arc<Self> {
        Arc::new(Self {
            initial_credit: AtomicU64::new(initial_credit),
            credit_delay_ms: AtomicU64::new(credit_delay_ms),
            credit_wire_bps: AtomicU64::new(0),
            auto_replenish: AtomicBool::new(auto_replenish),
            inflight_bytes: AtomicU64::new(0),
            max_inflight_bytes: AtomicU64::new(0),
            watermark_epoch: AtomicU64::new(0),
            gw_tx_slot: RwLock::new(None),
            last_client_id: Mutex::new(None),
            uplink_credits: Mutex::new(Vec::new()),
            delay_tx: Mutex::new(None),
            next_wire_free_at: Mutex::new(None),
        })
    }

    fn reset_inflight_watermark(&self) {
        self.watermark_epoch.fetch_add(1, Ordering::SeqCst);
        self.inflight_bytes.store(0, Ordering::SeqCst);
        self.max_inflight_bytes.store(0, Ordering::SeqCst);
    }

    fn record_inflight_add(&self, delta: u64) {
        let cur = self.inflight_bytes.fetch_add(delta, Ordering::SeqCst) + delta;
        let mut prev_max = self.max_inflight_bytes.load(Ordering::SeqCst);
        while cur > prev_max {
            match self.max_inflight_bytes.compare_exchange_weak(
                prev_max,
                cur,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev_max = actual,
            }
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

    async fn send_raw_credit(&self, credit_bytes: u64) {
        let cid = self.last_client_id.lock().unwrap().clone();
        if let (Some(cid), Some(gw_tx)) = (cid, self.gw_tx_slot.read().await.clone()) {
            let _ = gw_tx
                .send(TunnelFrame {
                    version: 1,
                    client_id: cid,
                    transport_epoch: 0,
                    body: Some(Body::SessionCredit(SessionCredit { credit_bytes })),
                })
                .await;
        }
    }
}

async fn start_mock_pop(pop_id: &'static str, ctrl: Arc<MockPopCtrl>) -> SocketAddr {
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
                let is_gw = matches!(
                    first.body,
                    Some(Body::AuthHello(ref h)) if h.pop_ticket.starts_with(b"gw")
                );
                let (out_tx, mut out_rx) = mpsc::channel::<TunnelFrame>(4096);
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
                    let (dtx, mut drx) =
                        mpsc::unbounded_channel::<(tokio::time::Instant, String, u64, u64)>();
                    *ctrl.delay_tx.lock().unwrap() = Some(dtx);
                    let ctrl_d = Arc::clone(&ctrl);
                    let out_d = out_tx.clone();
                    tokio::spawn(async move {
                        let mut deferred: Option<(tokio::time::Instant, String, u64, u64)> = None;
                        loop {
                            let first = if let Some(item) = deferred.take() {
                                item
                            } else if let Some(item) = drx.recv().await {
                                item
                            } else {
                                break;
                            };
                            tokio::time::sleep_until(first.0).await;
                            let now = tokio::time::Instant::now();
                            let mut batch = vec![(first.1, first.2, first.3)];
                            while let Ok(nxt) = drx.try_recv() {
                                if nxt.0 <= now + Duration::from_millis(5) {
                                    batch.push((nxt.1, nxt.2, nxt.3));
                                } else {
                                    deferred = Some(nxt);
                                    break;
                                }
                            }
                            for (c, l, e) in batch {
                                if ctrl_d.watermark_epoch.load(Ordering::SeqCst) == e {
                                    let mut cur = ctrl_d.inflight_bytes.load(Ordering::SeqCst);
                                    loop {
                                        let next = cur.saturating_sub(l);
                                        match ctrl_d.inflight_bytes.compare_exchange_weak(
                                            cur,
                                            next,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        ) {
                                            Ok(_) => break,
                                            Err(actual) => cur = actual,
                                        }
                                    }
                                }
                                let _ = out_d
                                    .send(TunnelFrame {
                                        version: 1,
                                        client_id: c,
                                        transport_epoch: 0,
                                        body: Some(Body::SessionCredit(SessionCredit {
                                            credit_bytes: l,
                                        })),
                                    })
                                    .await;
                            }
                        }
                    });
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

                while let Some(Ok(msg)) = ws_rx.next().await {
                    let WsMessage::Binary(b) = msg else {
                        if msg.is_close() {
                            break;
                        }
                        continue;
                    };
                    let mut tf = TunnelFrame::decode(b.as_slice()).unwrap();
                    if is_gw {
                        if let Some(Body::SessionCredit(ref sc)) = tf.body {
                            ctrl.uplink_credits.lock().unwrap().push(sc.credit_bytes);
                        }
                        if let Some(Body::NoiseData(ref nd)) = tf.body {
                            let len = nd.ciphertext.len() as u64;
                            let epoch = ctrl.watermark_epoch.load(Ordering::SeqCst);
                            ctrl.record_inflight_add(len);
                            if ctrl.auto_replenish.load(Ordering::SeqCst) && !tf.client_id.is_empty()
                            {
                                let delay_ms = ctrl.credit_delay_ms.load(Ordering::SeqCst);
                                let wire_bps = ctrl.credit_wire_bps.load(Ordering::SeqCst);
                                let now = tokio::time::Instant::now();
                                let serialized_at = if wire_bps > 0 {
                                    let ser_us = (len * 8 * 1_000_000) / wire_bps;
                                    let mut guard = ctrl.next_wire_free_at.lock().unwrap();
                                    let start = guard.map_or(now, |t| t.max(now));
                                    let end = start + Duration::from_micros(ser_us);
                                    *guard = Some(end);
                                    end
                                } else {
                                    now
                                };
                                let deliver_at = serialized_at + Duration::from_millis(delay_ms);
                                if let Some(dtx) = ctrl.delay_tx.lock().unwrap().as_ref() {
                                    let _ = dtx.send((
                                        deliver_at,
                                        tf.client_id.clone(),
                                        len,
                                        epoch,
                                    ));
                                }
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

    async fn read_http_response_bytes(
        &mut self,
        target_sid: u32,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut body = Vec::new();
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
                        .map_err(|e| format!("decrypt:{e:?}"))?;
                    for yf in self.parser.push_and_parse(&pt).unwrap() {
                        if yf.frame_type == YAMUX_TYPE_DATA && !yf.data.is_empty() {
                            let sr = self.stream_readers.entry(yf.stream_id).or_default();
                            for sf in sr.push(&yf.data).unwrap() {
                                if yf.stream_id == target_sid {
                                    if let Some(Payload::HttpBodyChunk(chunk)) = sf.payload {
                                        body.extend_from_slice(&chunk.data);
                                        if chunk.eof {
                                            return Ok(body);
                                        }
                                    }
                                }
                            }
                        }
                        if yf.stream_id == target_sid && (yf.flags & YAMUX_FLAG_FIN) != 0 {
                            return Ok(body);
                        }
                    }
                }
            }
        }
    }
}

async fn boot_sidecar(
    tag: &str,
    pop_id: &'static str,
    pop_ctrl: Arc<MockPopCtrl>,
    cli_priv: [u8; 32],
) -> (
    TempDirGuard,
    String,
    [u8; 32],
    hermes_flux_relay_sidecar::tunnel::SidecarHandle,
) {
    let gw_addr = start_mock_gateway().await;
    let pop_addr = start_mock_pop(pop_id, pop_ctrl).await;
    let pop_ws_url = format!("ws://{pop_addr}");

    let sidecar_id = Arc::new(SidecarIdentity::generate());
    let gw_pub = sidecar_id.noise_static_pub_bytes();
    let root_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let manifest_env = build_manifest(
        &root_sk,
        vec![PopEndpoint {
            pop_id: pop_id.into(),
            region_id: "local".into(),
            wss_host: "127.0.0.1".into(),
            port: pop_addr.port() as u32,
            spki_pin_sha256: String::new(),
            allow_plaintext: false,
        }],
    );
    let cli_pub = X25519Pub::from(&StaticSecret::from(cli_priv)).to_bytes();
    let (tmp_dir, store) = setup_temp_store(tag, cli_pub);

    let handle = start_sidecar(SidecarConfig {
        instance_id: format!("inst-{tag}"),
        pop_ws_url: pop_ws_url.clone(),
        pop_ticket: b"gw-ticket".to_vec(),
        gateway_addr: gw_addr,
        identity: Arc::clone(&sidecar_id),
        state_store: store,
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

    (tmp_dir, pop_ws_url, gw_pub, handle)
}

/// RISK-P0-1a: Under realistic 6 Mbps WAN + 250ms RTT (BDP = 187.5 KiB) with 16 Mbps POP quota,
/// CreditFlowTracker's hardcoded `btl_bw * 0.12` collapses throughput down to the 48 KiB floor (~192 KB/s).
#[tokio::test]
async fn risk_p0_1a_high_rtt_250ms_throughput_must_not_collapse_to_48kib_floor() {
    let pop_ctrl = MockPopCtrl::new(512 * 1024, 250, true);
    pop_ctrl.credit_wire_bps.store(6_000_000, Ordering::SeqCst);
    let cli_priv = [0xC1u8; 32];
    let (_tmp_dir, pop_ws_url, gw_pub, handle) =
        boot_sidecar("p0-1a", "pop-p0-1a", Arc::clone(&pop_ctrl), cli_priv).await;

    pop_ctrl
        .send_quota(QuotaState {
            throttled: false,
            sustained_bps: 16_000_000,
            throttled_bps: 131_072,
            recommended_chunk_bytes: 16_384,
            recommended_window_bytes: 65_536,
            monthly_remaining_bytes: u64::MAX,
            attachment_warn_bytes: 10 * 1024 * 1024,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut cli = TestClient::connect(&pop_ws_url, "inst-p0-1a", cli_priv, gw_pub)
        .await
        .unwrap();

    // Warmup 192 KiB first so CreditFlowTracker fills delivery_samples_ring under 250ms RTT
    let warm_sid = cli.send_http_get("/api/fs/download", "size=196608").await;
    let warm_body = cli
        .read_http_response_bytes(warm_sid, Duration::from_secs(8))
        .await
        .expect("warmup download");
    assert_eq!(warm_body.len(), 196_608);

    // Allow any in-flight warmup credit-return tasks (250ms) to settle before measuring bulk phase
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Now measure sustained throughput & max in-flight window over 768 KiB
    pop_ctrl.reset_inflight_watermark();
    let t0 = Instant::now();
    let sid = cli.send_http_get("/api/fs/download", "size=786432").await;
    let body = cli
        .read_http_response_bytes(sid, Duration::from_secs(10))
        .await
        .expect("bulk download");
    let elapsed = t0.elapsed().as_secs_f64();
    assert_eq!(body.len(), 786_432);

    let max_inflight = pop_ctrl.max_inflight_bytes.load(Ordering::SeqCst);
    let throughput_bps_bytes = (body.len() as f64) / elapsed;

    handle.shutdown();

    assert!(
        max_inflight >= 131_072 && throughput_bps_bytes >= 450_000.0,
        "6 Mbps / 250ms RTT WAN collapsed to 48 KiB floor: max_inflight={}B, throughput={:.0} B/s (elapsed={:.2}s)",
        max_inflight,
        throughput_bps_bytes,
        elapsed
    );
}

/// RISK-P0-1b: App-limited small interactive responses spaced 150ms apart must NOT
/// poison CreditFlowTracker and crush a subsequent fast bulk transfer's burst window to 48 KiB.
#[tokio::test]
async fn risk_p0_1b_app_limited_interactive_traffic_must_not_poison_bulk_window() {
    let pop_ctrl = MockPopCtrl::new(512 * 1024, 5, true);
    let cli_priv = [0xC2u8; 32];
    let (_tmp_dir, pop_ws_url, gw_pub, handle) =
        boot_sidecar("p0-1b", "pop-p0-1b", Arc::clone(&pop_ctrl), cli_priv).await;

    pop_ctrl
        .send_quota(QuotaState {
            throttled: false,
            sustained_bps: 16_000_000,
            throttled_bps: 131_072,
            recommended_chunk_bytes: 16_384,
            recommended_window_bytes: 65_536,
            monthly_remaining_bytes: u64::MAX,
            attachment_warn_bytes: 10 * 1024 * 1024,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut cli = TestClient::connect(&pop_ws_url, "inst-p0-1b", cli_priv, gw_pub)
        .await
        .unwrap();

    // 4 app-limited 24 KiB interactive responses spaced 140ms apart (~170 KB/s apparent rate, >64 KiB net)
    for _ in 0..4 {
        let sid = cli.send_http_get("/api/fs/download", "size=24576").await;
        let b = cli
            .read_http_response_bytes(sid, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(b.len(), 24_576);
        tokio::time::sleep(Duration::from_millis(140)).await;
    }

    // Hold credit return for 300ms during the bulk burst so we observe Sidecar's allowed in-flight cap
    pop_ctrl.auto_replenish.store(false, Ordering::SeqCst);
    pop_ctrl.reset_inflight_watermark();

    let bulk_sid = cli.send_http_get("/api/fs/download", "size=262144").await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let first_burst_inflight = pop_ctrl.max_inflight_bytes.load(Ordering::SeqCst);

    // Replenish remaining so cleanup exits cleanly
    pop_ctrl.auto_replenish.store(true, Ordering::SeqCst);
    pop_ctrl.send_raw_credit(512 * 1024).await;
    let _ = cli
        .read_http_response_bytes(bulk_sid, Duration::from_secs(5))
        .await;

    handle.shutdown();

    assert!(
        first_burst_inflight >= 90_000,
        "prior app-limited traffic poisoned bulk window down to {}B (expected >= 90,000B)",
        first_burst_inflight
    );
}

/// RISK-P0-BONUS: Unclamped `sc.credit_bytes as i64` wraps `1u64 << 63` to `i64::MIN`,
/// permanently deadlocking Sidecar's outbound writer.
#[tokio::test]
async fn risk_p0_bonus_malicious_session_credit_i64_overflow_must_not_deadlock() {
    let pop_ctrl = MockPopCtrl::new(512 * 1024, 0, true);
    let cli_priv = [0xC3u8; 32];
    let (_tmp_dir, pop_ws_url, gw_pub, handle) =
        boot_sidecar("p0-ovf", "pop-p0-ovf", Arc::clone(&pop_ctrl), cli_priv).await;

    let mut cli = TestClient::connect(&pop_ws_url, "inst-p0-ovf", cli_priv, gw_pub)
        .await
        .unwrap();

    // Inject malicious u64::MAX / (1 << 63) SessionCredit
    pop_ctrl.send_raw_credit(1u64 << 63).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sid = cli.send_http_get("/api/status", "").await;
    let status_res = cli
        .read_http_response_bytes(sid, Duration::from_secs(2))
        .await;

    handle.shutdown();

    assert!(
        status_res.is_ok(),
        "Sidecar outbound writer deadlocked after receiving SessionCredit(1<<63): {:?}",
        status_res.err()
    );
}

/// RISK-P1-2: FairLowSender::send must NOT resurrect a stream cancelled by drop_stream(stream_id).
#[tokio::test]
async fn risk_p1_2_fair_low_sender_drop_stream_must_not_resurrect_cancelled_stream() {
    let (tx, rx) = fair_low_channel(2);
    let make_frame = |sid: u32| YamuxFrame {
        frame_type: YAMUX_TYPE_DATA,
        flags: 0,
        stream_id: sid,
        length: 16,
        data: Bytes::from(vec![0xABu8; 16]),
    };

    tx.send(make_frame(7)).await.unwrap();
    tx.drop_stream(7);

    let send_res = tx.send(make_frame(7)).await;
    let still_queued = rx.has_queued();
    assert!(
        send_res.is_err() && !still_queued,
        "dropped stream 7 was resurrected by FairLowSender::send (send_res={send_res:?}, has_queued={still_queued})"
    );
}

/// RISK-P1-3: Sidecar must flush sub-threshold uplink SessionCredit via a tail-flush timer
/// so strict Client credit reservation never deadlocks on small uploads/pings.
#[tokio::test]
async fn risk_p1_3_sidecar_must_flush_uplink_credit_tail_below_threshold() {
    let pop_ctrl = MockPopCtrl::new(512 * 1024, 0, true);
    let cli_priv = [0xC4u8; 32];
    let (_tmp_dir, pop_ws_url, gw_pub, handle) =
        boot_sidecar("p1-tail", "pop-p1-tail", Arc::clone(&pop_ctrl), cli_priv).await;

    pop_ctrl
        .send_quota(QuotaState {
            throttled: false,
            sustained_bps: 16_000_000,
            throttled_bps: 131_072,
            recommended_chunk_bytes: 16_384,
            recommended_window_bytes: 65_536,
            monthly_remaining_bytes: u64::MAX,
            attachment_warn_bytes: 10 * 1024 * 1024,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut cli = TestClient::connect(&pop_ws_url, "inst-p1-tail", cli_priv, gw_pub)
        .await
        .unwrap();

    // Clear handshake-phase uplink credits if any
    pop_ctrl.uplink_credits.lock().unwrap().clear();

    // Send a 1,500-byte POST body (< 4,096 B Sidecar threshold) and close stream
    let sid = cli.alloc_stream_id();
    cli.send_substream(
        sid,
        YAMUX_FLAG_SYN,
        &SubstreamFrame {
            payload: Some(Payload::HttpReqHead(HttpReqHead {
                method: "POST".into(),
                path: "/api/echo".into(),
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
                data: vec![0x78u8; 1_500],
                eof: true,
            })),
        },
    )
    .await;
    let _ = cli
        .read_http_response_bytes(sid, Duration::from_secs(3))
        .await
        .unwrap();

    // Wait up to 600ms for Sidecar's uplink credit tail-flush timer to emit SessionCredit
    let deadline = Instant::now() + Duration::from_millis(600);
    let mut flushed_bytes = 0u64;
    while Instant::now() < deadline {
        let sum: u64 = pop_ctrl.uplink_credits.lock().unwrap().iter().sum();
        if sum >= 1_500 {
            flushed_bytes = sum;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    handle.shutdown();

    assert!(
        flushed_bytes >= 1_500,
        "Sidecar never flushed sub-threshold uplink SessionCredit within 600ms (flushed={}B)",
        flushed_bytes
    );
}
