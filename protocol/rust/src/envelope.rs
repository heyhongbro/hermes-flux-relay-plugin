use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use prost::Message;

use crate::{wire::SignedEnvelope, ProtocolError};

pub fn sign_envelope(
    signing_key: &SigningKey,
    key_id: impl Into<String>,
    domain_sep: &[u8],
    payload_bytes: Vec<u8>,
) -> SignedEnvelope {
    let mut msg = Vec::with_capacity(domain_sep.len() + payload_bytes.len());
    msg.extend_from_slice(domain_sep);
    msg.extend_from_slice(&payload_bytes);
    let sig: Signature = signing_key.sign(&msg);
    SignedEnvelope {
        key_id: key_id.into(),
        payload_bytes,
        signature: sig.to_bytes().to_vec(),
    }
}

/// Verify Ed25519 signature over `domain_sep || payload_bytes` BEFORE decoding Protobuf.
pub fn verify_envelope_raw(
    verifying_key: &VerifyingKey,
    domain_sep: &[u8],
    envelope: &SignedEnvelope,
) -> Result<(), ProtocolError> {
    let sig_bytes: [u8; 64] = envelope
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ProtocolError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(domain_sep.len() + envelope.payload_bytes.len());
    msg.extend_from_slice(domain_sep);
    msg.extend_from_slice(&envelope.payload_bytes);
    verifying_key
        .verify(&msg, &sig)
        .map_err(|_| ProtocolError::InvalidSignature)
}

pub fn verify_and_decode<T: Message + Default>(
    verifying_key: &VerifyingKey,
    domain_sep: &[u8],
    envelope: &SignedEnvelope,
) -> Result<T, ProtocolError> {
    verify_envelope_raw(verifying_key, domain_sep, envelope)?;
    Ok(T::decode(envelope.payload_bytes.as_slice())?)
}
