use prost::{Enumeration, Message, Oneof};

use crate::ProtocolError;

pub const MAX_SUBSTREAM_FRAME_LEN: usize = 1024 * 1024; // 1 MiB safety cap per proto frame
pub const TRANSPORT_PROFILE_V1: u32 = 1;
pub const TRANSPORT_PROFILE_V2: u32 = 2;
pub const MAX_AGENT_VERSION_LEN: usize = 64;

/// Clamp and sanitize an advertised agent version string to <= 64 UTF-8 bytes without control chars.
pub fn clamp_agent_version(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_AGENT_VERSION_LEN));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_AGENT_VERSION_LEN {
            break;
        }
        out.push(ch);
    }
    out
}

/// Hop-by-hop monotonic profile negotiation: omitted or 0 peer profile defaults to V1 (1).
pub fn negotiate_transport_profile(local_max: u32, peer_advertised: u32) -> u32 {
    let local = local_max.max(TRANSPORT_PROFILE_V1);
    let peer = if peer_advertised == 0 {
        TRANSPORT_PROFILE_V1
    } else {
        peer_advertised
    };
    local.min(peer).max(TRANSPORT_PROFILE_V1)
}

#[derive(Clone, PartialEq, Message)]
pub struct AuthHelloV2 {
    #[prost(bytes = "vec", tag = "1")]
    pub pop_ticket: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub transport_profile: u32,
    #[prost(string, tag = "3")]
    pub agent_version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct AuthAckV2 {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub pop_id: String,
    #[prost(string, tag = "3")]
    pub error_code: String,
    #[prost(uint32, tag = "4")]
    pub transport_profile: u32,
    #[prost(string, tag = "5")]
    pub agent_version: String,
}

#[derive(Clone, PartialEq, Message)]
struct TunnelFrameAuthHelloV2 {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(string, tag = "2")]
    client_id: String,
    #[prost(uint64, tag = "3")]
    transport_epoch: u64,
    #[prost(message, tag = "10")]
    auth_hello: Option<AuthHelloV2>,
}

#[derive(Clone, PartialEq, Message)]
struct TunnelFrameAuthAckV2 {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(string, tag = "2")]
    client_id: String,
    #[prost(uint64, tag = "3")]
    transport_epoch: u64,
    #[prost(message, tag = "11")]
    auth_ack: Option<AuthAckV2>,
}

pub fn encode_auth_hello_v2_frame(
    pop_ticket: Vec<u8>,
    transport_profile: u32,
    agent_version: &str,
) -> Vec<u8> {
    TunnelFrameAuthHelloV2 {
        version: 1,
        client_id: String::new(),
        transport_epoch: 0,
        auth_hello: Some(AuthHelloV2 {
            pop_ticket,
            transport_profile,
            agent_version: clamp_agent_version(agent_version),
        }),
    }
    .encode_to_vec()
}

pub fn decode_auth_hello_v2_frame(bytes: &[u8]) -> Result<AuthHelloV2, ProtocolError> {
    let frame = TunnelFrameAuthHelloV2::decode(bytes)?;
    let mut hello = frame
        .auth_hello
        .ok_or(ProtocolError::InvalidHandshakeLength)?;
    hello.agent_version = clamp_agent_version(&hello.agent_version);
    Ok(hello)
}

pub fn encode_auth_ack_v2_frame(
    ok: bool,
    pop_id: &str,
    error_code: &str,
    transport_profile: u32,
    agent_version: &str,
) -> Vec<u8> {
    TunnelFrameAuthAckV2 {
        version: 1,
        client_id: String::new(),
        transport_epoch: 0,
        auth_ack: Some(AuthAckV2 {
            ok,
            pop_id: pop_id.to_string(),
            error_code: error_code.to_string(),
            transport_profile,
            agent_version: clamp_agent_version(agent_version),
        }),
    }
    .encode_to_vec()
}

pub fn decode_auth_ack_v2_frame(bytes: &[u8]) -> Result<AuthAckV2, ProtocolError> {
    let frame = TunnelFrameAuthAckV2::decode(bytes)?;
    let mut ack = frame.auth_ack.ok_or(ProtocolError::InvalidHandshakeLength)?;
    ack.agent_version = clamp_agent_version(&ack.agent_version);
    Ok(ack)
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedEnvelope {
    #[prost(string, tag = "1")]
    pub key_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub payload_bytes: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TunnelFrame {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(string, tag = "2")]
    pub client_id: String,
    #[prost(uint64, tag = "3")]
    pub transport_epoch: u64,
    #[prost(oneof = "tunnel_frame::Body", tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19")]
    pub body: Option<tunnel_frame::Body>,
}

pub mod tunnel_frame {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        AuthHello(AuthHello),
        #[prost(message, tag = "11")]
        AuthAck(AuthAck),
        #[prost(message, tag = "12")]
        ConnectReq(ConnectReq),
        #[prost(message, tag = "13")]
        ConnectAck(ConnectAck),
        #[prost(message, tag = "14")]
        NoiseData(NoiseData),
        #[prost(message, tag = "15")]
        SessionCredit(SessionCredit),
        #[prost(message, tag = "16")]
        QuotaState(QuotaState),
        #[prost(message, tag = "17")]
        CmdEnvelope(SignedEnvelope),
        #[prost(message, tag = "18")]
        PingPong(PingPong),
        #[prost(message, tag = "19")]
        ClientDisconnect(ClientDisconnect),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct AuthHello {
    #[prost(bytes = "vec", tag = "1")]
    pub pop_ticket: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AuthAck {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub pop_id: String,
    #[prost(string, tag = "3")]
    pub error_code: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConnectReq {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub client_pub_key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub tunnel_kind: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConnectAck {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub error_code: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct NoiseData {
    #[prost(bytes = "vec", tag = "1")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SessionCredit {
    #[prost(uint64, tag = "1")]
    pub credit_bytes: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct QuotaState {
    #[prost(bool, tag = "1")]
    pub throttled: bool,
    #[prost(uint64, tag = "2")]
    pub sustained_bps: u64,
    #[prost(uint64, tag = "3")]
    pub throttled_bps: u64,
    #[prost(uint32, tag = "4")]
    pub recommended_chunk_bytes: u32,
    #[prost(uint32, tag = "5")]
    pub recommended_window_bytes: u32,
    #[prost(uint64, tag = "6")]
    pub monthly_remaining_bytes: u64,
    #[prost(uint64, tag = "7")]
    pub attachment_warn_bytes: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct PingPong {
    #[prost(bool, tag = "1")]
    pub is_pong: bool,
    #[prost(uint64, tag = "2")]
    pub nonce: u64,
    #[prost(uint64, tag = "3")]
    pub timestamp_ms: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ClientDisconnect {
    #[prost(uint32, tag = "1")]
    pub close_code: u32,
    #[prost(string, tag = "2")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SubstreamFrame {
    #[prost(oneof = "substream_frame::Payload", tags = "1, 2, 3, 4, 5, 6, 7, 8")]
    pub payload: Option<substream_frame::Payload>,
}

pub mod substream_frame {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Payload {
        #[prost(message, tag = "1")]
        HttpReqHead(HttpReqHead),
        #[prost(message, tag = "2")]
        HttpResHead(HttpResHead),
        #[prost(message, tag = "3")]
        HttpBodyChunk(HttpBodyChunk),
        #[prost(message, tag = "4")]
        WsOpen(WsOpen),
        #[prost(message, tag = "5")]
        WsOpenAck(WsOpenAck),
        #[prost(message, tag = "6")]
        WsFrame(WsFrame),
        #[prost(message, tag = "7")]
        WsClose(WsClose),
        #[prost(message, tag = "8")]
        StreamError(StreamError),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpHeader {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpReqHead {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(string, tag = "3")]
    pub query: String,
    #[prost(message, repeated, tag = "4")]
    pub headers: Vec<HttpHeader>,
    #[prost(bool, tag = "5")]
    pub has_body: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpResHead {
    #[prost(uint32, tag = "1")]
    pub status: u32,
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HttpHeader>,
    #[prost(bool, tag = "3")]
    pub has_body: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpBodyChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub eof: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct WsOpen {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(string, tag = "2")]
    pub query: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct WsOpenAck {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(uint32, tag = "2")]
    pub status: u32,
    #[prost(string, tag = "3")]
    pub error_message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct WsFrame {
    #[prost(bool, tag = "1")]
    pub is_binary: bool,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WsClose {
    #[prost(uint32, tag = "1")]
    pub code: u32,
    #[prost(string, tag = "2")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct StreamError {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ControlCommand {
    #[prost(string, tag = "1")]
    pub instance_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub gw_pub_key: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub cmd_epoch: u64,
    #[prost(uint64, tag = "4")]
    pub issued_at_ms: u64,
    #[prost(uint64, tag = "5")]
    pub expires_at_ms: u64,
    #[prost(oneof = "control_command::Command", tags = "10, 11, 12, 13, 14, 15")]
    pub command: Option<control_command::Command>,
}

pub mod control_command {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Command {
        #[prost(message, tag = "10")]
        MigratePop(CmdMigratePop),
        #[prost(message, tag = "11")]
        ForceReconnect(CmdForceReconnect),
        #[prost(message, tag = "12")]
        UpdateStandby(CmdUpdateStandby),
        #[prost(message, tag = "13")]
        DisconnectRevoked(CmdDisconnectRevoked),
        #[prost(message, tag = "14")]
        UpdatePolicy(CmdUpdatePolicy),
        #[prost(message, tag = "15")]
        ReprobeNow(CmdReprobeNow),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdMigratePop {
    #[prost(string, tag = "1")]
    pub target_pop_id: String,
    #[prost(uint32, tag = "2")]
    pub deadline_sec: u32,
    #[prost(uint32, tag = "3")]
    pub jitter_max_ms: u32,
    #[prost(string, tag = "4")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdForceReconnect {
    #[prost(uint32, tag = "1")]
    pub jitter_max_ms: u32,
    #[prost(string, tag = "2")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdUpdateStandby {
    #[prost(string, tag = "1")]
    pub standby_pop_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdDisconnectRevoked {
    #[prost(bytes = "vec", tag = "1")]
    pub client_pub_key: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub revocation_epoch: u64,
    #[prost(string, tag = "3")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdUpdatePolicy {
    #[prost(uint64, tag = "1")]
    pub policy_version: u64,
    #[prost(string, tag = "2")]
    pub policy_json: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct CmdReprobeNow {
    #[prost(uint32, tag = "1")]
    pub jitter_max_ms: u32,
    #[prost(string, repeated, tag = "2")]
    pub candidate_pop_ids: Vec<String>,
    #[prost(string, tag = "3")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PopManifest {
    #[prost(uint64, tag = "1")]
    pub manifest_version: u64,
    #[prost(uint64, tag = "2")]
    pub issued_at_ms: u64,
    #[prost(uint64, tag = "3")]
    pub expires_at_ms: u64,
    #[prost(message, repeated, tag = "4")]
    pub pops: Vec<PopEndpoint>,
    #[prost(message, repeated, tag = "5")]
    pub cmd_signing_keys: Vec<DelegatedSigningKey>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PopEndpoint {
    #[prost(string, tag = "1")]
    pub pop_id: String,
    #[prost(string, tag = "2")]
    pub region_id: String,
    #[prost(string, tag = "3")]
    pub wss_host: String,
    #[prost(uint32, tag = "4")]
    pub port: u32,
    #[prost(string, tag = "5")]
    pub spki_pin_sha256: String,
    #[prost(bool, tag = "6")]
    pub allow_plaintext: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct DelegatedSigningKey {
    #[prost(string, tag = "1")]
    pub key_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub ed25519_pub_key: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub not_before_ms: u64,
    #[prost(uint64, tag = "4")]
    pub expires_at_ms: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct PopLiveCatalog {
    #[prost(uint64, tag = "1")]
    pub catalog_version: u64,
    #[prost(uint64, tag = "2")]
    pub issued_at_ms: u64,
    #[prost(uint64, tag = "3")]
    pub expires_at_ms: u64,
    #[prost(message, repeated, tag = "4")]
    pub states: Vec<PopLiveState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumeration)]
#[repr(i32)]
pub enum PopStatus {
    Unspecified = 0,
    Canary = 1,
    Active = 2,
    Draining = 3,
    Offline = 4,
}

#[derive(Clone, PartialEq, Message)]
pub struct PopLiveState {
    #[prost(string, tag = "1")]
    pub pop_id: String,
    #[prost(enumeration = "PopStatus", tag = "2")]
    pub status: i32,
    #[prost(uint32, tag = "3")]
    pub load_pct: u32,
}

pub fn encode_length_prefixed<M: Message>(msg: &M) -> Result<Vec<u8>, ProtocolError> {
    let body_len = msg.encoded_len();
    if body_len > MAX_SUBSTREAM_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge);
    }
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    msg.encode(&mut out).expect("Vec has enough capacity");
    Ok(out)
}

pub fn decode_length_prefixed<M: Message + Default>(framed: &[u8]) -> Result<M, ProtocolError> {
    if framed.len() < 4 {
        return Err(ProtocolError::InvalidHandshakeLength);
    }
    let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
    if len > MAX_SUBSTREAM_FRAME_LEN || framed.len() != 4 + len {
        return Err(ProtocolError::FrameTooLarge);
    }
    Ok(M::decode(&framed[4..])?)
}
