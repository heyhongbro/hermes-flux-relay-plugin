use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hermes_relay_protocol::wire::{
    substream_frame::Payload, HttpBodyChunk, HttpHeader, HttpReqHead, HttpResHead, StreamError,
    SubstreamFrame, WsClose, WsFrame, WsOpen, WsOpenAck,
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::guard::{
    validate_http_request_path, validate_loopback_target, validate_ws_path, CookieJarMap,
};
use crate::mux::{PrioritizedMuxSender, StreamDispatchTable, SubstreamFrameReader};
use crate::telemetry::{DiagnosticContext, SidecarTelemetryCollector};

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
    mut rx: mpsc::Receiver<(Bytes, bool)>,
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

    while let Some((chunk, eof)) = rx.recv().await {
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
    mux: PrioritizedMuxSender,
    streams: Arc<StreamDispatchTable>,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    match first.payload {
        Some(Payload::HttpReqHead(head)) => {
            streams.set_high_priority(stream_id, false);
            handle_http_req(
                stream_id,
                head,
                trailing,
                first_eof,
                reader,
                rx,
                mux,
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
    mux: PrioritizedMuxSender,
    gateway_addr: SocketAddr,
    client_pub_key: [u8; 32],
    cookie_jars: Arc<CookieJarMap>,
    telemetry: Option<Arc<SidecarTelemetryCollector>>,
) {
    let valid_path = match validate_http_request_path(&head.method, &head.path) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_http_error_status(&mux, stream_id, 403, &e.to_string()).await;
            return;
        }
    };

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
            while let Some((chunk, eof)) = rx.recv().await {
                if !chunk.is_empty() {
                    if let Ok(frames) = reader.push(&chunk) {
                        for f in frames {
                            if let Some(Payload::HttpBodyChunk(c)) = f.payload {
                                body_bytes.extend_from_slice(&c.data);
                                if c.eof {
                                    saw_eof = true;
                                }
                            }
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
            let _ = send_http_error_status(&mux, stream_id, 400, "invalid HTTP method").await;
            return;
        }
    };

    let t_loopback = std::time::Instant::now();
    let stream = match TcpStream::connect(gateway_addr).await {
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
            let _ = send_http_error_status(&mux, stream_id, 502, &e.to_string()).await;
            return;
        }
    };
    let io = TokioIo::new(stream);
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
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
            let _ = send_http_error_status(&mux, stream_id, 502, &e.to_string()).await;
            return;
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let origin = format!("http://{gateway_addr}");
    let mut builder = Request::builder()
        .method(method)
        .uri(&uri)
        .header("host", gateway_addr.to_string())
        .header("origin", origin);

    for HttpHeader { name, value } in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "cookie"
            || lower == "host"
            || lower == "origin"
            || lower == "connection"
            || lower == "content-length"
            || lower == "transfer-encoding"
            || lower.starts_with("x-forwarded-")
        {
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
            let _ = send_http_error_status(&mux, stream_id, 400, &e.to_string()).await;
            return;
        }
    };

    let mut res = match sender.send_request(req).await {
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
            let _ = send_http_error_status(&mux, stream_id, 502, &e.to_string()).await;
            return;
        }
    };

    let status = res.status().as_u16();
    if (300..400).contains(&status) {
        let _ = send_http_error_status(&mux, stream_id, 502, "upstream redirect blocked").await;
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
    if mux.send_substream_frame(stream_id, false, &head_frame, false).await.is_err() {
        return;
    }

    // Stream response body in bounded chunks (supports Range 206 & large files without buffering)
    let max_slice = mux.max_chunk_bytes().saturating_sub(64).max(1024);
    while let Some(frame_res) = res.body_mut().frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    for piece in data.chunks(max_slice) {
                        if !piece.is_empty() {
                            let chunk_frame = SubstreamFrame {
                                payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
                                    data: piece.to_vec(),
                                    eof: false,
                                })),
                            };
                            if mux.send_substream_frame(stream_id, false, &chunk_frame, false).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    let eof_frame = SubstreamFrame {
        payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
            data: Vec::new(),
            eof: true,
        })),
    };
    let _ = mux.send_substream_frame(stream_id, false, &eof_frame, true).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_tunnel(
    stream_id: u32,
    ws_open: WsOpen,
    trailing: Vec<SubstreamFrame>,
    mut reader: SubstreamFrameReader,
    mut rx: mpsc::Receiver<(Bytes, bool)>,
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
    let (ws_stream, _) = match tokio_tungstenite::connect_async(req).await {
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
    let gw_to_client = tokio::spawn(async move {
        while let Some(msg_res) = gw_rx.next().await {
            match msg_res {
                Ok(WsMessage::Text(txt)) => {
                    let f = SubstreamFrame {
                        payload: Some(Payload::WsFrame(WsFrame {
                            is_binary: false,
                            data: txt.into_bytes(),
                        })),
                    };
                    if mux_out.send_substream_frame(stream_id, true, &f, false).await.is_err() {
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
                    if mux_out.send_substream_frame(stream_id, true, &f, false).await.is_err() {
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
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    while let Some((chunk, eof)) = rx.recv().await {
        if !chunk.is_empty() {
            if let Ok(frames) = reader.push(&chunk) {
                for f in frames {
                    if forward_client_ws_frame(&mut gw_tx, f).await.is_err() {
                        gw_to_client.abort();
                        return;
                    }
                }
            }
        }
        if eof {
            let _ = gw_tx.send(WsMessage::Close(None)).await;
            break;
        }
    }
    gw_to_client.abort();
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

async fn send_http_error_status(
    mux: &PrioritizedMuxSender,
    stream_id: u32,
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
    mux.send_substream_frame(stream_id, false, &head, false).await?;
    let body = SubstreamFrame {
        payload: Some(Payload::HttpBodyChunk(HttpBodyChunk {
            data: msg.as_bytes().to_vec(),
            eof: true,
        })),
    };
    mux.send_substream_frame(stream_id, false, &body, true).await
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
