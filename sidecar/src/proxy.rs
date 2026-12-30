use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hermes_relay_protocol::wire::{
    substream_frame::Payload, HttpBodyChunk, HttpHeader, HttpReqHead, HttpResHead, StreamError,
    SubstreamFrame, WsClose, WsFrame, WsOpen, WsOpenAck, MAX_SUBSTREAM_FRAME_LEN,
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use prost::Message;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::guard::{
    validate_http_request_path, validate_loopback_target, validate_ws_path, CookieJarMap,
};
use crate::mux::{PrioritizedMuxSender, StreamDispatchTable, SubstreamFrameReader};
use crate::telemetry::{DiagnosticContext, SidecarTelemetryCollector};

pub const INTERACTIVE_BOOST_BUDGET_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPriorityTier {
    /// Control & auth endpoints routed strictly to high_tx.
    High,
    /// Interactive JSON GETs: HttpResHead + up to 16 KiB body on high_tx, then demote to low_tx.
    InteractiveBoost { boost_budget_bytes: usize },
    /// Bulk/default HTTP streams routed to fair per-stream low_tx.
    Low,
}

pub fn classify_http_priority(method: &str, path: &str) -> HttpPriorityTier {
    let norm = path.split('?').next().unwrap_or(path).trim_end_matches('/').to_ascii_lowercase();
    if norm == "/api/status"
        || norm == "/auth/password-login"
        || norm == "/api/auth/ws-ticket"
        || (method.eq_ignore_ascii_case("POST") && norm == "/api/gateway/restart")
        || (method.eq_ignore_ascii_case("GET") && norm == "/api/actions/gateway-restart/status")
    {
        return HttpPriorityTier::High;
    }
    if method.eq_ignore_ascii_case("GET")
        && matches!(
            norm.as_str(),
            "/api/fs/list"
                | "/api/fs/default-cwd"
                | "/api/fs/read-text"
                | "/api/sessions"
                | "/api/profiles"
        )
    {
        return HttpPriorityTier::InteractiveBoost {
            boost_budget_bytes: INTERACTIVE_BOOST_BUDGET_BYTES,
        };
    }
    HttpPriorityTier::Low
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    loop {
        if cancel_rx.changed().await.is_err() {
            return;
        }
        if *cancel_rx.borrow() {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_substream_handler(
    stream_id: u32,
    rx: mpsc::Receiver<(Bytes, bool)>,
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
) {
    run_substream_handler_with_telemetry(
        stream_id,
        rx,
        mux,
        streams,
        gateway_addr,
        client_pub_key,
        cookie_jars,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn run_substream_handler_with_telemetry(
    stream_id: u32,
    rx: mpsc::Receiver<(Bytes, bool)>,
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    run_substream_handler_with_cancel(
        stream_id,
        rx,
        cancel_rx,
        mux,
        streams,
        gateway_addr,
        client_pub_key,
        cookie_jars,
        telemetry,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn run_substream_handler_with_cancel(
    stream_id: u32,
    mut rx: mpsc::Receiver<(Bytes, bool)>,
    mut cancel_rx: watch::Receiver<bool>,
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    if validate_loopback_target(gateway_addr).is_err() {
        let _ = mux.send_rst(stream_id).await;
        streams.remove(stream_id);
        return;
    }

    let mut reader = SubstreamFrameReader::default();

    loop {
        let recv_opt = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                streams.remove(stream_id);
                return;
            }
            item = rx.recv() => item,
        };
        let Some((chunk, eof)) = recv_opt else {
            break;
        };
        if !chunk.is_empty() {
            match reader.push(&chunk) {
                Ok(mut parsed) if !parsed.is_empty() => {
                    let first_frame = parsed.remove(0);
                    // Put any remaining frames back via a small vec below
                    handle_dispatched_stream(
                        stream_id,
                        first_frame,
                        parsed,
                        eof,
                        reader,
                        rx,
                        cancel_rx,
                        mux,
                        streams,
                        gateway_addr,
                        client_pub_key,
                        cookie_jars,
                        telemetry,
                    )
                    .await;
                    return;
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = send_stream_error(&mux, stream_id, "BAD_SUBSTREAM", e).await;
                    streams.remove(stream_id);
                    return;
                }
            }
        }
        if eof {
            break;
        }
    }
    streams.remove(stream_id);
}

#[allow(clippy::too_many_arguments)]
async fn handle_dispatched_stream(
    stream_id: u32,
    first: SubstreamFrame,
    trailing: Vec<SubstreamFrame>,
    first_eof: bool,
    reader: SubstreamFrameReader,
    rx: mpsc::Receiver<(Bytes, bool)>,
    cancel_rx: watch::Receiver<bool>,
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    match first.payload {
        Some(Payload::HttpReqHead(head)) => {
            handle_http_req(
                stream_id,
                head,
                trailing,
                first_eof,
                reader,
                rx,
                cancel_rx,
                mux,
                Arc::clone(&streams),
                gateway_addr,
                client_pub_key,
                cookie_jars,
                telemetry,
            )
            .await;
        }
        Some(Payload::WsOpen(ws_open)) => {
            streams.set_high_priority(stream_id, true);
            handle_ws_tunnel(
                stream_id,
                ws_open,
                trailing,
                reader,
                rx,
                cancel_rx,
                mux,
                gateway_addr,
                client_pub_key,
                cookie_jars,
                telemetry,
            )
            .await;
        }
        _ => {
            let _ = send_stream_error(&mux, stream_id, "UNEXPECTED_HEAD", "expected HttpReqHead or WsOpen").await;
        }
    }
    streams.remove(stream_id);
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_req(
    stream_id: u32,
    head: HttpReqHead,
    trailing: Vec<SubstreamFrame>,
    first_eof: bool,
    mut reader: SubstreamFrameReader,
    mut rx: mpsc::Receiver<(Bytes, bool)>,
    mut cancel_rx: watch::Receiver<bool>,
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    let valid_path = match validate_http_request_path(&head.method, &head.path) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_http_error_status(&mux, stream_id, true, 403, &e.to_string()).await;
            return;
        }
    };

    let priority_tier = classify_http_priority(&head.method, &valid_path);
    let head_high = matches!(
        priority_tier,
        HttpPriorityTier::High | HttpPriorityTier::InteractiveBoost { .. }
    );
    streams.set_high_priority(stream_id, matches!(priority_tier, HttpPriorityTier::High));

    let mut body_bytes = Vec::new();
    if head.has_body {
        let mut saw_eof = false;
        for f in trailing {
            if let Some(Payload::HttpBodyChunk(c)) = f.payload {
                body_bytes.extend_from_slice(&c.data);
                if c.eof {
                    saw_eof = true;
                }
            }
        }
        if !saw_eof && !first_eof {
            loop {
                let recv_opt = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => return,
                    item = rx.recv() => item,
                };
                let Some((chunk, eof)) = recv_opt else {
                    break;
                };
                if !chunk.is_empty() {
                    match reader.push(&chunk) {
                        Ok(frames) => {
                            for f in frames {
                                if let Some(Payload::HttpBodyChunk(c)) = f.payload {
                                    body_bytes.extend_from_slice(&c.data);
                                    if c.eof {
                                        saw_eof = true;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            let _ = send_stream_error(&mux, stream_id, "BAD_SUBSTREAM", e).await;
                            return;
                        }
                    }
                }
                if saw_eof || eof {
                    break;
                }
            }
        }
    }

    let uri = if head.query.is_empty() {
        valid_path
    } else {
        format!("{valid_path}?{}", head.query)
    };

    let method = match Method::from_bytes(head.method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            let _ = send_http_error_status(&mux, stream_id, head_high, 400, "invalid HTTP method").await;
            return;
        }
    };

    let t_loopback = std::time::Instant::now();
    let connect_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = TcpStream::connect(gateway_addr) => res,
    };
    let stream = match connect_res {
        Ok(s) => s,
        Err(e) => {
            if let Some(ref tel) = telemetry {
                tel.record_error(
                    "sidecar_proxy_error",
                    "LOOPBACK_HTTP_CONNECT_FAIL",
                    vec!["PROXY_HTTP_CONNECT".into()],
                    DiagnosticContext {
                        stage: Some("proxy".into()),
                        http_status: Some(502),
                        os_errno: e.raw_os_error(),
                        ..Default::default()
                    },
                    true,
                );
            }
            let _ = send_http_error_status(&mux, stream_id, head_high, 502, &e.to_string()).await;
            return;
        }
    };
    let io = TokioIo::new(stream);
    let hs_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = hyper::client::conn::http1::handshake(io) => res,
    };
    let (mut sender, conn) = match hs_res {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(ref tel) = telemetry {
                tel.record_error(
                    "sidecar_proxy_error",
                    "LOOPBACK_HTTP_HANDSHAKE_FAIL",
                    vec!["PROXY_HTTP_HANDSHAKE".into()],
                    DiagnosticContext {
                        stage: Some("proxy".into()),
                        http_status: Some(502),
                        ..Default::default()
                    },
                    true,
                );
            }
            let _ = send_http_error_status(&mux, stream_id, head_high, 502, &e.to_string()).await;
            return;
        }
    };
    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let mut builder = Request::builder()
        .method(method)
        .uri(&uri)
        .header("host", gateway_addr.to_string());

    for HttpHeader { name, value } in &head.headers {
        let lower = name.to_ascii_lowercase();
        if is_stripped_proxy_request_header(&lower) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }

    if let Some(cookie) = cookie_jars.cookie_header_for(&client_pub_key) {
        builder = builder.header("cookie", cookie);
    }

    let req = match builder.body(Full::new(Bytes::from(body_bytes))) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_http_error_status(&mux, stream_id, head_high, 400, &e.to_string()).await;
            return;
        }
    };

    let send_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = sender.send_request(req) => res,
    };
    let mut res = match send_res {
        Ok(r) => {
            if let Some(ref tel) = telemetry {
                tel.record_perf(
                    "sidecar_loopback_rtt_ms",
                    t_loopback.elapsed().as_millis() as u64,
                );
            }
            r
        }
        Err(e) => {
            if let Some(ref tel) = telemetry {
                tel.record_error(
                    "sidecar_proxy_error",
                    "LOOPBACK_HTTP_SEND_FAIL",
                    vec!["PROXY_HTTP_SEND".into()],
                    DiagnosticContext {
                        stage: Some("proxy".into()),
                        http_status: Some(502),
                        ..Default::default()
                    },
                    true,
                );
            }
            let _ = send_http_error_status(&mux, stream_id, head_high, 502, &e.to_string()).await;
            return;
        }
    };

    let status = res.status().as_u16();
    if (300..400).contains(&status) {
        let _ = send_http_error_status(&mux, stream_id, head_high, 502, "upstream redirect blocked").await;
        return;
    }

    let mut res_headers = Vec::new();
    for (name, val) in res.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if let Ok(v) = val.to_str() {
            if lower == "set-cookie" {
                cookie_jars.update_from_set_cookie(&client_pub_key, v);
                continue;
            }
            res_headers.push(HttpHeader {
                name: name.as_str().to_string(),
                value: v.to_string(),
            });
        }
    }

    let head_frame = SubstreamFrame {
        payload: Some(Payload::HttpResHead(HttpResHead {
            status: status as u32,
            headers: res_headers,
            has_body: true,
        })),
    };
    let head_sent = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        r = mux.send_substream_frame(stream_id, head_high, &head_frame, false) => r,
    };
    if head_sent.is_err() {
        return;
    }

    // Stream response body in bounded chunks (supports Range 206, large files, and byte-budgeted boost)
    let mut boost_remaining = match priority_tier {
        HttpPriorityTier::InteractiveBoost { boost_budget_bytes } => boost_budget_bytes,
        _ => 0,
    };
    let mut demoted_to_low = matches!(priority_tier, HttpPriorityTier::Low);

    let max_slice = mux.max_chunk_bytes().saturating_sub(64).max(1024);
    loop {
        let frame_opt = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return,
            f = res.body_mut().frame() => f,
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    for piece in data.chunks(max_slice) {
                        if piece.is_empty() {
                            continue;
                        }
                        match priority_tier {
                            HttpPriorityTier::High => {
                                let chunk_frame = SubstreamFrame {
                                    payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                        data: piece.to_vec(),
                                        eof: false,
                                    })),
                                };
                                let sent = tokio::select! {
                                    biased;
                                    _ = wait_cancelled(&mut cancel_rx) => return,
                                    r = mux.send_substream_frame(stream_id, true, &chunk_frame, false) => r,
                                };
                                if sent.is_err() {
                                    return;
                                }
                            }
                            HttpPriorityTier::InteractiveBoost { .. } => {
                                if boost_remaining > 0 {
                                    if piece.len() <= boost_remaining {
                                        boost_remaining -= piece.len();
                                        let chunk_frame = SubstreamFrame {
                                            payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                                data: piece.to_vec(),
                                                eof: false,
                                            })),
                                        };
                                        let sent = tokio::select! {
                                            biased;
                                            _ = wait_cancelled(&mut cancel_rx) => return,
                                            r = mux.send_substream_frame(stream_id, true, &chunk_frame, false) => r,
                                        };
                                        if sent.is_err() {
                                            return;
                                        }
                                    } else {
                                        let (hi_part, lo_part) = piece.split_at(boost_remaining);
                                        boost_remaining = 0;
                                        demoted_to_low = true;
                                        let hi_frame = SubstreamFrame {
                                            payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                                data: hi_part.to_vec(),
                                                eof: false,
                                            })),
                                        };
                                        let sent_hi = tokio::select! {
                                            biased;
                                            _ = wait_cancelled(&mut cancel_rx) => return,
                                            r = mux.send_substream_frame(stream_id, true, &hi_frame, false) => r,
                                        };
                                        if sent_hi.is_err() {
                                            return;
                                        }
                                        if !lo_part.is_empty() {
                                            let lo_frame = SubstreamFrame {
                                                payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                                    data: lo_part.to_vec(),
                                                    eof: false,
                                                })),
                                            };
                                            let sent_lo = tokio::select! {
                                                biased;
                                                _ = wait_cancelled(&mut cancel_rx) => return,
                                                r = mux.send_substream_frame(stream_id, false, &lo_frame, false) => r,
                                            };
                                            if sent_lo.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                } else {
                                    demoted_to_low = true;
                                    let chunk_frame = SubstreamFrame {
                                        payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                            data: piece.to_vec(),
                                            eof: false,
                                        })),
                                    };
                                    let sent = tokio::select! {
                                        biased;
                                        _ = wait_cancelled(&mut cancel_rx) => return,
                                        r = mux.send_substream_frame(stream_id, false, &chunk_frame, false) => r,
                                    };
                                    if sent.is_err() {
                                        return;
                                    }
                                }
                            }
                            HttpPriorityTier::Low => {
                                let chunk_frame = SubstreamFrame {
                                    payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                        data: piece.to_vec(),
                                        eof: false,
                                    })),
                                };
                                let sent = tokio::select! {
                                    biased;
                                    _ = wait_cancelled(&mut cancel_rx) => return,
                                    r = mux.send_substream_frame(stream_id, false, &chunk_frame, false) => r,
                                };
                                if sent.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    let eof_high = match priority_tier {
        HttpPriorityTier::High => true,
        HttpPriorityTier::InteractiveBoost { .. } => !demoted_to_low,
        HttpPriorityTier::Low => false,
    };
    let eof_frame = SubstreamFrame {
        payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
            data: Vec::new(),
            eof: true,
        })),
    };
    let _ = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        r = mux.send_substream_frame(stream_id, eof_high, &eof_frame, true) => r,
    };
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_tunnel(
    stream_id: u32,
    ws_open: WsOpen,
    trailing: Vec<SubstreamFrame>,
    mut reader: SubstreamFrameReader,
    mut rx: mpsc::Receiver<(Bytes, bool)>,
    mut cancel_rx: watch::Receiver<bool>,
    mux: PrioritizedMuxSender,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    if let Err(e) = validate_ws_path(&ws_open.path) {
        let ack = SubstreamFrame {
            payload: Some(Payload::WsOpenAck(WsOpenAck {
                ok: false,
                status: 403,
                error_message: e.to_string(),
            })),
        };
        let _ = mux.send_substream_frame(stream_id, true, &ack, true).await;
        return;
    }

    let ws_uri = if ws_open.query.is_empty() {
        format!("ws://{gateway_addr}{}", ws_open.path)
    } else {
        format!("ws://{gateway_addr}{}?{}", ws_open.path, ws_open.query)
    };

    let mut req = match ws_uri.into_client_request() {
        Ok(r) => r,
        Err(e) => {
            let ack = SubstreamFrame {
                payload: Some(Payload::WsOpenAck(WsOpenAck {
                    ok: false,
                    status: 400,
                    error_message: e.to_string(),
                })),
            };
            let _ = mux.send_substream_frame(stream_id, true, &ack, true).await;
            return;
        }
    };

    let origin = format!("http://{gateway_addr}");
    if let Ok(val) = origin.parse() {
        req.headers_mut().insert("Origin", val);
    }
    if let Some(cookie) = cookie_jars.cookie_header_for(&client_pub_key) {
        if let Ok(val) = cookie.parse() {
            req.headers_mut().insert("Cookie", val);
        }
    }

    let t_ws = std::time::Instant::now();
    let ws_conn_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => return,
        res = tokio_tungstenite::connect_async(req) => res,
    };
    let (ws_stream, _) = match ws_conn_res {
        Ok(pair) => {
            if let Some(ref tel) = telemetry {
                tel.record_perf("sidecar_loopback_rtt_ms", t_ws.elapsed().as_millis() as u64);
            }
            pair
        }
        Err(e) => {
            if let Some(ref tel) = telemetry {
                tel.record_error(
                    "sidecar_proxy_error",
                    "LOOPBACK_WS_CONNECT_FAIL",
                    vec!["PROXY_WS_CONNECT".into()],
                    DiagnosticContext {
                        stage: Some("proxy".into()),
                        http_status: Some(502),
                        ..Default::default()
                    },
                    true,
                );
            }
            let ack = SubstreamFrame {
                payload: Some(Payload::WsOpenAck(WsOpenAck {
                    ok: false,
                    status: 502,
                    error_message: e.to_string(),
                })),
            };
            let _ = mux.send_substream_frame(stream_id, true, &ack, true).await;
            return;
        }
    };

    let ack = SubstreamFrame {
        payload: Some(Payload::WsOpenAck(WsOpenAck {
            ok: true,
            status: 101,
            error_message: String::new(),
        })),
    };
    if mux.send_substream_frame(stream_id, true, &ack, false).await.is_err() {
        return;
    }

    let (mut gw_tx, mut gw_rx) = ws_stream.split();

    for f in trailing {
        if forward_client_ws_frame(&mut gw_tx, f).await.is_err() {
            return;
        }
    }

    let mux_out = mux.clone();
    let mut gw_to_client = tokio::spawn(async move {
        let mut sent_close = false;
        while let Some(msg_res) = gw_rx.next().await {
            match msg_res {
                Ok(WsMessage::Text(txt)) => {
                    let f = SubstreamFrame {
                        payload: Some(Payload::WsFrame(WsFrame {
                            is_binary: false,
                            data: txt.into_bytes(),
                        })),
                    };
                    if f.encoded_len() > MAX_SUBSTREAM_FRAME_LEN {
                        let close_f = SubstreamFrame {
                            payload: Some(Payload::WsClose(WsClose {
                                code: 1009,
                                reason: "message exceeds 1 MiB limit".into(),
                            })),
                        };
                        let _ = mux_out.send_substream_frame(stream_id, true, &close_f, true).await;
                        sent_close = true;
                        break;
                    }
                    if mux_out.send_substream_frame(stream_id, true, &f, false).await.is_err() {
                        sent_close = true;
                        break;
                    }
                }
                Ok(WsMessage::Binary(bin)) => {
                    let f = SubstreamFrame {
                        payload: Some(Payload::WsFrame(WsFrame {
                            is_binary: true,
                            data: bin,
                        })),
                    };
                    if f.encoded_len() > MAX_SUBSTREAM_FRAME_LEN {
                        let close_f = SubstreamFrame {
                            payload: Some(Payload::WsClose(WsClose {
                                code: 1009,
                                reason: "message exceeds 1 MiB limit".into(),
                            })),
                        };
                        let _ = mux_out.send_substream_frame(stream_id, true, &close_f, true).await;
                        sent_close = true;
                        break;
                    }
                    if mux_out.send_substream_frame(stream_id, true, &f, false).await.is_err() {
                        sent_close = true;
                        break;
                    }
                }
                Ok(WsMessage::Close(cf)) => {
                    let (code, reason) = cf
                        .map(|c| (u16::from(c.code) as u32, c.reason.to_string()))
                        .unwrap_or((1000, String::new()));
                    let f = SubstreamFrame {
                        payload: Some(Payload::WsClose(WsClose { code, reason })),
                    };
                    let _ = mux_out.send_substream_frame(stream_id, true, &f, true).await;
                    sent_close = true;
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    let close_f = SubstreamFrame {
                        payload: Some(Payload::WsClose(WsClose {
                            code: 1011,
                            reason: format!("upstream ws error: {e}"),
                        })),
                    };
                    let _ = mux_out.send_substream_frame(stream_id, true, &close_f, true).await;
                    sent_close = true;
                    break;
                }
            }
        }
        if !sent_close {
            let close_f = SubstreamFrame {
                payload: Some(Payload::WsClose(WsClose {
                    code: 1000,
                    reason: "upstream closed".into(),
                })),
            };
            let _ = mux_out.send_substream_frame(stream_id, true, &close_f, true).await;
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = gw_tx.send(WsMessage::Close(None)).await;
                gw_to_client.abort();
                break;
            }
            _ = &mut gw_to_client => {
                let _ = gw_tx.send(WsMessage::Close(None)).await;
                break;
            }
            recv_opt = rx.recv() => {
                let Some((chunk, eof)) = recv_opt else {
                    let _ = gw_tx.send(WsMessage::Close(None)).await;
                    gw_to_client.abort();
                    break;
                };
                if !chunk.is_empty() {
                    match reader.push(&chunk) {
                        Ok(frames) => {
                            for f in frames {
                                if forward_client_ws_frame(&mut gw_tx, f).await.is_err() {
                                    gw_to_client.abort();
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            let code = if e.contains("exceeds max len") { 1009 } else { 1002 };
                            let close_f = SubstreamFrame {
                                payload: Some(Payload::WsClose(WsClose {
                                    code,
                                    reason: e.to_string(),
                                })),
                            };
                            let _ = mux.send_substream_frame(stream_id, true, &close_f, true).await;
                            let _ = gw_tx.send(WsMessage::Close(None)).await;
                            gw_to_client.abort();
                            return;
                        }
                    }
                }
                if eof {
                    let _ = gw_tx.send(WsMessage::Close(None)).await;
                    gw_to_client.abort();
                    break;
                }
            }
        }
    }
}

async fn forward_client_ws_frame<S>(gw_tx: &mut S, frame: SubstreamFrame) -> Result<(), ()>
where
    S: futures_util::Sink<WsMessage> + Unpin,
{
    match frame.payload {
        Some(Payload::WsFrame(wf)) => {
            let msg = if wf.is_binary {
                WsMessage::Binary(wf.data)
            } else {
                let txt = String::from_utf8(wf.data).map_err(|_| ())?;
                WsMessage::Text(txt)
            };
            gw_tx.send(msg).await.map_err(|_| ())
        }
        Some(Payload::WsClose(wc)) => {
            let _ = gw_tx
                .send(WsMessage::Close(Some(CloseFrame {
                    code: CloseCode::from(wc.code as u16),
                    reason: wc.reason.into(),
                })))
                .await;
            Err(())
        }
        _ => Ok(()),
    }
}

/// Returns true if a lowercased HTTP request header name must be stripped
/// before forwarding an inner tunneled HTTP request to the local loopback gateway.
///
/// Only applies to forwarded HTTP requests (NOT WebSocket upgrades).
pub fn is_stripped_proxy_request_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "cookie"
            | "host"
            | "origin"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "forwarded"
    ) || lower_name.starts_with("x-forwarded-")
        || lower_name.starts_with("sec-fetch-")
}

async fn send_http_error_status(
    mux: &PrioritizedMuxSender,
    stream_id: u32,
    high_priority: bool,
    status: u16,
    msg: &str,
) -> Result<(), ()> {
    let head = SubstreamFrame {
        payload: Some(Payload::HttpResHead(HttpResHead {
            status: status as u32,
            headers: vec![HttpHeader {
                name: "content-type".into(),
                value: "text/plain; charset=utf-8".into(),
            }],
            has_body: true,
        })),
    };
    mux.send_substream_frame(stream_id, high_priority, &head, false)
        .await?;
    let body = SubstreamFrame {
        payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
            data: msg.as_bytes().to_vec(),
            eof: true,
        })),
    };
    mux.send_substream_frame(stream_id, high_priority, &body, true)
        .await
}

async fn send_stream_error(
    mux: &PrioritizedMuxSender,
    stream_id: u32,
    code: &str,
    message: &str,
) -> Result<(), ()> {
    let f = SubstreamFrame {
        payload: Some(Payload::StreamError(StreamError {
            code: code.into(),
            message: message.into(),
        })),
    };
    mux.send_substream_frame(stream_id, true, &f, true).await
}

#[cfg(test)]
mod tests {
    use super::{
        classify_http_priority, is_stripped_proxy_request_header, HttpPriorityTier,
        INTERACTIVE_BOOST_BUDGET_BYTES,
    };

    #[test]
    fn rs_1c_05_is_stripped_proxy_request_header_filters_http_headers() {
        for stripped in [
            "cookie",
            "host",
            "origin",
            "connection",
            "content-length",
            "transfer-encoding",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
        ] {
            assert!(
                is_stripped_proxy_request_header(stripped),
                "expected {stripped} to be stripped"
            );
            assert!(
                is_stripped_proxy_request_header(&stripped.to_ascii_uppercase().to_ascii_lowercase()),
                "expected lowercased {stripped} to be stripped"
            );
        }
        for allowed in [
            "content-type",
            "accept",
            "range",
            "authorization",
            "user-agent",
            "x-hermes-request-id",
        ] {
            assert!(
                !is_stripped_proxy_request_header(allowed),
                "expected {allowed} to pass through"
            );
        }
    }

    #[test]
    fn classifies_three_tier_http_priority() {
        assert_eq!(
            classify_http_priority("GET", "/api/status"),
            HttpPriorityTier::High
        );
        assert_eq!(
            classify_http_priority("POST", "/auth/password-login"),
            HttpPriorityTier::High
        );
        assert_eq!(
            classify_http_priority("POST", "/api/auth/ws-ticket"),
            HttpPriorityTier::High
        );
        assert_eq!(
            classify_http_priority("POST", "/api/gateway/restart"),
            HttpPriorityTier::High
        );
        assert_eq!(
            classify_http_priority("GET", "/api/actions/gateway-restart/status"),
            HttpPriorityTier::High
        );

        for path in [
            "/api/fs/list",
            "/api/fs/default-cwd",
            "/api/fs/read-text",
            "/api/sessions",
            "/api/profiles",
        ] {
            assert_eq!(
                classify_http_priority("GET", path),
                HttpPriorityTier::InteractiveBoost {
                    boost_budget_bytes: INTERACTIVE_BOOST_BUDGET_BYTES
                },
                "expected InteractiveBoost for GET {path}"
            );
        }

        assert_eq!(
            classify_http_priority("GET", "/api/fs/download"),
            HttpPriorityTier::Low
        );
        assert_eq!(
            classify_http_priority("POST", "/api/fs/list"),
            HttpPriorityTier::Low
        );
    }
}
