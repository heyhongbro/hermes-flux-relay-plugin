use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use hermes_relay_protocol::noise::{ResponderHandshake, TransportState};
use hermes_relay_protocol::prologue::{encode_prologue, PrologueFields};
use hermes_relay_protocol::wire::{
    control_command::Command, tunnel_frame::Body, AuthHello, ConnectAck, NoiseData, SessionCredit,
    SignedEnvelope, TunnelFrame,
};
use hermes_relay_protocol::PROTOCOL_VERSION;
use prost::Message;
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::{info, warn};

use crate::guard::{probe_hermes_gateway_status, validate_loopback_target, CookieJarMap};
use crate::identity::{RevokedDeviceRecord, SidecarIdentity, SidecarStateStore};
use crate::mux::{
    PrioritizedMuxSender, StreamDispatchTable, YamuxFrame, YamuxParser, YAMUX_FLAG_FIN,
    YAMUX_FLAG_RST, YAMUX_FLAG_SYN, YAMUX_TYPE_DATA, YAMUX_TYPE_PING,
};
use crate::proxy::run_substream_handler;
use crate::tuf::TufVerifier;

const CLIENT_CREDIT_WINDOW: u64 = 65_536;

#[derive(Debug, Clone)]
pub enum SidecarEvent {
    Authenticated { pop_id: String },
    ClientConnected { client_id: String, client_pub_key: [u8; 32] },
    ClientRevoked { client_pub_key: [u8; 32] },
    MigrateRequested { target_pop_id: String, deadline_sec: u32 },
}

pub struct SidecarConfig {
    pub instance_id: String,
    pub pop_ws_url: String,
    pub pop_ticket: Vec<u8>,
    pub gateway_addr: SocketAddr,
    pub identity: Arc<SidecarIdentity>,
    pub state_store: Arc<SidecarStateStore>,
    pub root_verifying_key: VerifyingKey,
    pub initial_manifest: Option<SignedEnvelope>,
}

enum ClientSessionState {
    AwaitingMsg1 {
        expected_client_pub_key: [u8; 32],
        handshake: ResponderHandshake,
    },
    Active {
        client_pub_key: [u8; 32],
        inbound_tx: mpsc::Sender<Vec<u8>>,
        mux: PrioritizedMuxSender,
    },
}

pub struct SidecarHandle {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    events_rx: Mutex<Option<mpsc::UnboundedReceiver<SidecarEvent>>>,
    ready: Arc<AtomicBool>,
}

impl SidecarHandle {
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    pub fn take_events_rx(&self) -> Option<mpsc::UnboundedReceiver<SidecarEvent>> {
        self.events_rx.lock().expect("events_rx").take()
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().expect("shutdown").take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_sidecar(config: SidecarConfig) -> Result<SidecarHandle, Box<dyn std::error::Error + Send + Sync>> {
    validate_loopback_target(config.gateway_addr)?;
    let probe = probe_hermes_gateway_status(config.gateway_addr).await?;
    info!(?probe, "verified local Hermes Gateway via /api/status");

    let anti_rollback = config.state_store.load_anti_rollback()?;
    let mut tuf = TufVerifier::new(
        config.root_verifying_key,
        config.instance_id.clone(),
        config.identity.noise_static_pub_bytes(),
        anti_rollback,
    );
    if let Some(env) = &config.initial_manifest {
        tuf.apply_manifest(env, now_ms())?;
        config.state_store.save_anti_rollback(tuf.anti_rollback_state())?;
    }

    let (ws_stream, _) = tokio_tungstenite::connect_async(&config.pop_ws_url).await?;
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // Send first-frame binary AUTH_HELLO
    let hello = TunnelFrame {
        version: 1,
        client_id: String::new(),
        transport_epoch: 0,
        body: Some(Body::AuthHello(AuthHello {
            pop_ticket: config.pop_ticket.clone(),
        })),
    };
    ws_tx.send(WsMessage::Binary(hello.encode_to_vec())).await?;

    let (out_tx, mut out_rx) = mpsc::channel::<TunnelFrame>(256);
    let (events_tx, events_rx) = mpsc::unbounded_channel::<SidecarEvent>();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_clone = Arc::clone(&ready);

    let cookie_jars = Arc::new(CookieJarMap::default());
    let sessions: Arc<RwLock<HashMap<String, ClientSessionState>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let authorized: Arc<RwLock<HashSet<[u8; 32]>>> = Arc::new(RwLock::new(
        config.state_store.load_authorized_clients()?,
    ));
    let revoked_hex: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(
        config
            .state_store
            .load_revoked_devices()?
            .into_iter()
            .map(|r| r.client_pub_key_hex)
            .collect(),
    ));

    let throttled_state = Arc::new(Mutex::new((false, None::<u32>, None::<u32>)));
    let low_pace_bps = Arc::new(AtomicU64::new(0));

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if ws_tx.send(WsMessage::Binary(frame.encode_to_vec())).await.is_err() {
                break;
            }
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                msg_opt = ws_rx.next() => {
                    let msg = match msg_opt {
                        Some(Ok(m)) => m,
                        _ => break,
                    };
                    let raw = match msg {
                        WsMessage::Binary(b) => b,
                        WsMessage::Close(_) => break,
                        _ => continue,
                    };
                    let frame = match TunnelFrame::decode(raw.as_slice()) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };

                    match frame.body {
                        Some(Body::AuthAck(ack)) => {
                            if !ack.ok {
                                warn!(err = %ack.error_code, "AUTH_ACK failed");
                                break;
                            }
                            ready_clone.store(true, Ordering::Relaxed);
                            let _ = events_tx.send(SidecarEvent::Authenticated { pop_id: ack.pop_id });
                        }
                        Some(Body::QuotaState(qs)) => {
                            let rec_chunk = Some(qs.recommended_chunk_bytes).filter(|&v| v > 0);
                            let rec_win = Some(qs.recommended_window_bytes).filter(|&v| v > 0);
                            let pace_bps = if qs.throttled {
                                if qs.monthly_remaining_bytes == 0 && qs.throttled_bps > 0 {
                                    qs.throttled_bps
                                } else {
                                    qs.sustained_bps
                                }
                            } else {
                                0
                            };
                            low_pace_bps.store(pace_bps, Ordering::Relaxed);
                            *throttled_state.lock().expect("ts") = (qs.throttled, rec_chunk, rec_win);
                            let map = sessions.read().await;
                            for st in map.values() {
                                if let ClientSessionState::Active { mux, .. } = st {
                                    mux.set_throttled(qs.throttled, rec_chunk, rec_win);
                                }
                            }
                        }
                        Some(Body::CmdEnvelope(env)) => {
                            match tuf.verify_command(&env, now_ms()) {
                                Ok(cmd) => {
                                    let _ = config.state_store.save_anti_rollback(tuf.anti_rollback_state());
                                    match cmd.command {
                                        Some(Command::DisconnectRevoked(rev)) => {
                                            if let Ok(pk) = <[u8; 32]>::try_from(rev.client_pub_key.as_slice()) {
                                                let pk_hex = hex::encode(pk);
                                                revoked_hex.write().await.insert(pk_hex.clone());
                                                let _ = config.state_store.append_revoked_device(RevokedDeviceRecord {
                                                    client_pub_key_hex: pk_hex,
                                                    revocation_epoch: rev.revocation_epoch,
                                                    reason: rev.reason,
                                                });
                                                cookie_jars.evict(&pk);
                                                let mut map = sessions.write().await;
                                                map.retain(|_, st| match st {
                                                    ClientSessionState::AwaitingMsg1 { expected_client_pub_key, .. } => *expected_client_pub_key != pk,
                                                    ClientSessionState::Active { client_pub_key, .. } => *client_pub_key != pk,
                                                });
                                                let _ = events_tx.send(SidecarEvent::ClientRevoked { client_pub_key: pk });
                                            }
                                        }
                                        Some(Command::MigratePop(m)) => {
                                            let _ = events_tx.send(SidecarEvent::MigrateRequested {
                                                target_pop_id: m.target_pop_id,
                                                deadline_sec: m.deadline_sec,
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                                Err(e) => {
                                    warn!(error = %e, "rejected untrusted/replayed CMD_* envelope");
                                }
                            }
                        }
                        Some(Body::ConnectReq(creq)) => {
                            let cid = frame.client_id.clone();
                            let reject = |code: &str| {
                                let _ = out_tx.try_send(TunnelFrame {
                                    version: 1,
                                    client_id: cid.clone(),
                                    transport_epoch: 0,
                                    body: Some(Body::ConnectAck(ConnectAck {
                                        ok: false,
                                        error_code: code.to_string(),
                                    })),
                                });
                            };
                            if creq.tunnel_kind != "client_admin" || creq.instance_id != config.instance_id {
                                reject("INVALID_TUNNEL_OR_INSTANCE");
                                continue;
                            }
                            let Ok(client_pk) = <[u8; 32]>::try_from(creq.client_pub_key.as_slice()) else {
                                reject("INVALID_CLIENT_PUBKEY");
                                continue;
                            };
                            if revoked_hex.read().await.contains(&hex::encode(client_pk)) {
                                reject("DEVICE_REVOKED");
                                continue;
                            }
                            if !authorized.read().await.contains(&client_pk) {
                                reject("UNAUTHORIZED_CLIENT");
                                continue;
                            }
                            let Ok(prologue) = encode_prologue(&PrologueFields {
                                version: PROTOCOL_VERSION,
                                instance_id: &config.instance_id,
                                client_pub_key: client_pk,
                                gw_pub_key: config.identity.noise_static_pub_bytes(),
                                tunnel_kind: &creq.tunnel_kind,
                            }) else {
                                reject("PROLOGUE_ERROR");
                                continue;
                            };
                            let handshake = ResponderHandshake::new(
                                config.identity.noise_static_secret.to_bytes(),
                                &prologue,
                                None,
                            );
                            sessions.write().await.insert(
                                cid,
                                ClientSessionState::AwaitingMsg1 {
                                    expected_client_pub_key: client_pk,
                                    handshake,
                                },
                            );
                        }
                        Some(Body::NoiseData(nd)) => {
                            let cid = frame.client_id.clone();
                            let mut map = sessions.write().await;
                            let Some(entry) = map.remove(&cid) else {
                                continue;
                            };
                            match entry {
                                ClientSessionState::AwaitingMsg1 {
                                    expected_client_pub_key,
                                    mut handshake,
                                } => {
                                    let Ok(remote_static) = handshake.read_msg1(&nd.ciphertext) else {
                                        let _ = out_tx.try_send(TunnelFrame {
                                            version: 1,
                                            client_id: cid,
                                            transport_epoch: 0,
                                            body: Some(Body::ConnectAck(ConnectAck {
                                                ok: false,
                                                error_code: "NOISE_HANDSHAKE_FAILED".into(),
                                            })),
                                        });
                                        continue;
                                    };
                                    // Mandatory post-handshake binding assertion
                                    if remote_static != expected_client_pub_key {
                                        continue;
                                    }
                                    let Ok((msg2, transport)) = handshake.write_msg2(b"") else {
                                        continue;
                                    };
                                    let _ = out_tx.try_send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::ConnectAck(ConnectAck {
                                            ok: true,
                                            error_code: String::new(),
                                        })),
                                    });
                                    let _ = out_tx.try_send(TunnelFrame {
                                        version: 1,
                                        client_id: cid.clone(),
                                        transport_epoch: 0,
                                        body: Some(Body::NoiseData(NoiseData { ciphertext: msg2 })),
                                    });
                                    let (th, rc, rw) = *throttled_state.lock().expect("ts");
                                    let (inbound_tx, mux) = spawn_client_session(
                                        cid.clone(),
                                        transport,
                                        out_tx.clone(),
                                        config.gateway_addr,
                                        Arc::clone(&cookie_jars),
                                        Arc::clone(&low_pace_bps),
                                    );
                                    mux.set_throttled(th, rc, rw);
                                    map.insert(
                                        cid.clone(),
                                        ClientSessionState::Active {
                                            client_pub_key: remote_static,
                                            inbound_tx,
                                            mux,
                                        },
                                    );
                                    let _ = events_tx.send(SidecarEvent::ClientConnected {
                                        client_id: cid,
                                        client_pub_key: remote_static,
                                    });
                                }
                                ClientSessionState::Active {
                                    client_pub_key,
                                    inbound_tx,
                                    mux,
                                } => {
                                    let _ = inbound_tx.try_send(nd.ciphertext);
                                    map.insert(
                                        cid,
                                        ClientSessionState::Active {
                                            client_pub_key,
                                            inbound_tx,
                                            mux,
                                        },
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        writer_task.abort();
    });

    Ok(SidecarHandle {
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
        events_rx: Mutex::new(Some(events_rx)),
        ready,
    })
}

fn spawn_client_session(
    client_id: String,
    transport: TransportState,
    out_tx: mpsc::Sender<TunnelFrame>,
    gateway_addr: SocketAddr,
    cookie_jars: Arc<CookieJarMap>,
    low_pace_bps: Arc<AtomicU64>,
) -> (mpsc::Sender<Vec<u8>>, PrioritizedMuxSender) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(128);
    let (high_tx, mut high_rx) = mpsc::channel::<YamuxFrame>(128);
    let (low_tx, mut low_rx) = mpsc::channel::<YamuxFrame>(128);
    let mux = PrioritizedMuxSender::new(high_tx, low_tx);
    let streams = Arc::new(StreamDispatchTable::default());

    let client_pub_key = transport.remote_static;
    let mux_in = mux.clone();
    let streams_in = Arc::clone(&streams);
    let out_tx_credit = out_tx.clone();
    let cid_in = client_id.clone();

    // Inbound decrypt + Yamux dispatch + prioritized outbound encrypt (WS_TUNNEL > HTTP_REQ)
    let mut recv_cipher = transport.recv;
    let mut send_cipher = transport.send;
    tokio::spawn(async move {
        let mut parser = YamuxParser::new();
        let mut consumed_since_credit: u64 = 0;
        let mut low_next_send_at = tokio::time::Instant::now();

        loop {
            let pace_bps = low_pace_bps.load(Ordering::Relaxed);
            let now_inst = tokio::time::Instant::now();
            let low_ready = pace_bps == 0 || now_inst >= low_next_send_at;
            tokio::select! {
                biased;
                ct_opt = inbound_rx.recv() => {
                    let Some(ct) = ct_opt else { break; };
                    consumed_since_credit += ct.len() as u64;
                    if consumed_since_credit >= CLIENT_CREDIT_WINDOW / 2 {
                        let delta = consumed_since_credit;
                        consumed_since_credit = 0;
                        let _ = out_tx_credit.try_send(TunnelFrame {
                            version: 1,
                            client_id: cid_in.clone(),
                            transport_epoch: 0,
                            body: Some(Body::SessionCredit(SessionCredit { credit_bytes: delta })),
                        });
                    }
                    let Ok(pt) = recv_cipher.decrypt_with_ad(b"", &ct) else {
                        break;
                    };
                    let Ok(frames) = parser.push_and_parse(&pt) else {
                        break;
                    };
                    for yf in frames {
                        match yf.frame_type {
                            YAMUX_TYPE_DATA => {
                                let is_syn = (yf.flags & YAMUX_FLAG_SYN) != 0;
                                let is_fin = (yf.flags & YAMUX_FLAG_FIN) != 0;
                                let is_rst = (yf.flags & YAMUX_FLAG_RST) != 0;
                                if is_syn {
                                    let (stx, srx) = mpsc::channel::<(Bytes, bool)>(64);
                                    streams_in.insert(yf.stream_id, stx.clone());
                                    let _ = mux_in.send_ack(yf.stream_id).await;
                                    let m = mux_in.clone();
                                    let st_tbl = Arc::clone(&streams_in);
                                    let jars = Arc::clone(&cookie_jars);
                                    tokio::spawn(run_substream_handler(
                                        yf.stream_id,
                                        srx,
                                        m,
                                        st_tbl,
                                        gateway_addr,
                                        client_pub_key,
                                        jars,
                                    ));
                                    if !yf.data.is_empty() || is_fin {
                                        let _ = stx.send((yf.data, is_fin)).await;
                                    }
                                } else if is_rst {
                                    streams_in.remove(yf.stream_id);
                                } else if let Some(stx) = streams_in.get(yf.stream_id) {
                                    let _ = stx.send((yf.data, is_fin)).await;
                                    if is_fin {
                                        streams_in.remove(yf.stream_id);
                                    }
                                }
                            }
                            YAMUX_TYPE_PING => {
                                if (yf.flags & YAMUX_FLAG_SYN) != 0 {
                                    let pong = YamuxFrame {
                                        frame_type: YAMUX_TYPE_PING,
                                        flags: hermes_relay_protocol::wire::MAX_SUBSTREAM_FRAME_LEN as u16 & 0 | 0x0002,
                                        stream_id: 0,
                                        length: yf.length,
                                        data: Bytes::new(),
                                    };
                                    if let Ok(ct) = send_cipher.encrypt_with_ad(b"", &pong.encode()) {
                                        let _ = out_tx_credit.send(TunnelFrame {
                                            version: 1,
                                            client_id: cid_in.clone(),
                                            transport_epoch: 0,
                                            body: Some(Body::NoiseData(NoiseData { ciphertext: ct })),
                                        }).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                h_opt = high_rx.recv() => {
                    let Some(yf) = h_opt else { break; };
                    if send_yamux_encrypted(&mut send_cipher, &out_tx_credit, &cid_in, &mux_in, &yf).await == 0 {
                        return;
                    }
                }
                l_opt = low_rx.recv(), if low_ready => {
                    let Some(yf) = l_opt else { break; };
                    let sent_bytes = send_yamux_encrypted(&mut send_cipher, &out_tx_credit, &cid_in, &mux_in, &yf).await;
                    if sent_bytes == 0 {
                        return;
                    }
                    if pace_bps > 0 {
                        let wait_ms = ((sent_bytes as u64) * 8 * 1000) / pace_bps.max(8_000);
                        low_next_send_at = tokio::time::Instant::now()
                            + std::time::Duration::from_millis(wait_ms.min(1_500));
                    }
                }
                _ = tokio::time::sleep_until(low_next_send_at), if !low_ready => {}
            }
        }
    });

    (inbound_tx, mux)
}

async fn send_yamux_encrypted(
    send_cipher: &mut hermes_relay_protocol::noise::CipherState,
    out_tx_credit: &mpsc::Sender<TunnelFrame>,
    cid_in: &str,
    mux_in: &PrioritizedMuxSender,
    yf: &YamuxFrame,
) -> usize {
    let encoded = yf.encode();
    let chunk_limit = mux_in.max_chunk_bytes().min(hermes_relay_protocol::MAX_NOISE_PLAINTEXT_LEN);
    let mut off = 0usize;
    let mut total_sent = 0usize;
    while off < encoded.len() {
        let end = (off + chunk_limit).min(encoded.len());
        let Ok(ct) = send_cipher.encrypt_with_ad(b"", &encoded[off..end]) else {
            return 0;
        };
        total_sent += ct.len();
        if out_tx_credit
            .send(TunnelFrame {
                version: 1,
                client_id: cid_in.to_string(),
                transport_epoch: 0,
                body: Some(Body::NoiseData(NoiseData { ciphertext: ct })),
            })
            .await
            .is_err()
        {
            return 0;
        }
        off = end;
    }
    total_sent
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
