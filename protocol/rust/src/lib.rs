pub mod envelope;
pub mod noise;
pub mod pkce;
pub mod prologue;
pub mod spki;
pub mod wire;

pub const PROTOCOL_VERSION: &str = "1";
pub const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_AESGCM_SHA256";

pub const MAX_NOISE_MESSAGE_LEN: usize = 65_535;
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_NOISE_PLAINTEXT_LEN: usize = MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN; // 65,519
pub const DEFAULT_CHUNK_LEN: usize = 16_384;
pub const THROTTLED_CHUNK_LEN: usize = 4_096;

pub const REKEY_FRAME_LIMIT: u64 = 1 << 20; // 1,048,576 frames
pub const REKEY_BYTE_LIMIT: u64 = 1 << 30;  // 1 GiB plaintext
pub const MAX_SESSION_SECS: u64 = 86_400;   // 24h

pub const WS_CLOSE_AUTH_FAILED: u16 = 4001;
pub const WS_CLOSE_DEVICE_REVOKED: u16 = 4003;
pub const WS_CLOSE_SESSION_DISPLACED: u16 = 4009;
pub const WS_CLOSE_CREDIT_VIOLATION: u16 = 4010;

pub const DOMAIN_PROLOGUE: &[u8] = b"hermes-flux-noise-ik-v1\0";
pub const DOMAIN_POP_MANIFEST: &[u8] = b"hermes-flux-pop-manifest-v1\0";
pub const DOMAIN_POP_LIVE: &[u8] = b"hermes-flux-pop-live-v1\0";
pub const DOMAIN_CONTROL_CMD: &[u8] = b"hermes-flux-cmd-v1\0";
pub const DOMAIN_RUNTIME_POLICY: &[u8] = b"hermes-flux-policy-v1\0";
pub const DOMAIN_PKCE_CHALLENGE: &[u8] = b"hermes-flux-pkce-v1\0";
pub const DOMAIN_PKCE_POP: &[u8] = b"hermes-flux-pkce-pop-v1\0";
pub const DOMAIN_GW_AUTH: &[u8] = b"hermes-flux-gw-auth-v1\0";
pub const V2_SUBKEY_INFO: &[u8] = b"hermes-flux-v2-subkey";

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("invalid prologue field: {0}")]
    InvalidPrologue(&'static str),
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("non-empty handshake payload is forbidden in 1-RTT V1")]
    NonEmptyHandshakePayload,
    #[error("invalid handshake message length")]
    InvalidHandshakeLength,
    #[error("plaintext exceeds 65519-byte Noise limit")]
    PlaintextTooLarge,
    #[error("nonce exhausted")]
    NonceExhausted,
    #[error("AEAD encryption/decryption failed")]
    AeadFailed,
    #[error("Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("protobuf decode failed: {0}")]
    DecodeError(#[from] prost::DecodeError),
    #[error("substream frame length exceeds limit")]
    FrameTooLarge,
}
