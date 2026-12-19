use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{ProtocolError, DOMAIN_GW_AUTH, DOMAIN_PKCE_CHALLENGE, DOMAIN_PKCE_POP};

pub fn compute_code_challenge(verifier: &str, gw_pub_key: &[u8; 32]) -> Result<String, ProtocolError> {
    let vb = verifier.as_bytes();
    let v_len = u16::try_from(vb.len()).map_err(|_| ProtocolError::InvalidPrologue("verifier too long"))?;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PKCE_CHALLENGE);
    hasher.update(v_len.to_be_bytes());
    hasher.update(vb);
    hasher.update(32u16.to_be_bytes());
    hasher.update(gw_pub_key);
    let digest = hasher.finalize();
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

pub fn build_pkce_pop_message(
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    challenge: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let inst = instance_id.as_bytes();
    let ch = challenge.as_bytes();
    let inst_len = u16::try_from(inst.len()).map_err(|_| ProtocolError::InvalidPrologue("instance_id too long"))?;
    let ch_len = u16::try_from(ch.len()).map_err(|_| ProtocolError::InvalidPrologue("challenge too long"))?;
    let mut out = Vec::with_capacity(DOMAIN_PKCE_POP.len() + 2 + inst.len() + 34 + 2 + ch.len());
    out.extend_from_slice(DOMAIN_PKCE_POP);
    out.extend_from_slice(&inst_len.to_be_bytes());
    out.extend_from_slice(inst);
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(gw_pub_key);
    out.extend_from_slice(&ch_len.to_be_bytes());
    out.extend_from_slice(ch);
    Ok(out)
}

pub fn sign_pkce_pop(
    identity_key: &SigningKey,
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    challenge: &str,
) -> Result<[u8; 64], ProtocolError> {
    let msg = build_pkce_pop_message(instance_id, gw_pub_key, challenge)?;
    Ok(identity_key.sign(&msg).to_bytes())
}

pub fn verify_pkce_pop(
    identity_pub: &VerifyingKey,
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    challenge: &str,
    sig_bytes: &[u8],
) -> Result<(), ProtocolError> {
    let msg = build_pkce_pop_message(instance_id, gw_pub_key, challenge)?;
    let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ProtocolError::InvalidSignature)?;
    let sig = Signature::from_bytes(&arr);
    identity_pub.verify(&msg, &sig).map_err(|_| ProtocolError::InvalidSignature)
}

pub fn build_gw_auth_pop_message(
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    timestamp_ms: u64,
    nonce: &str,
) -> Result<Vec<u8>, ProtocolError> {
    if instance_id.is_empty() {
        return Err(ProtocolError::InvalidPrologue("instance_id empty"));
    }
    if nonce.is_empty() {
        return Err(ProtocolError::InvalidPrologue("nonce empty"));
    }
    let inst = instance_id.as_bytes();
    let nonce_bytes = nonce.as_bytes();
    let inst_len = u16::try_from(inst.len()).map_err(|_| ProtocolError::InvalidPrologue("instance_id too long"))?;
    let nonce_len = u16::try_from(nonce_bytes.len()).map_err(|_| ProtocolError::InvalidPrologue("nonce too long"))?;
    let mut out = Vec::with_capacity(
        DOMAIN_GW_AUTH.len() + 2 + inst.len() + 2 + 32 + 8 + 2 + nonce_bytes.len(),
    );
    out.extend_from_slice(DOMAIN_GW_AUTH);
    out.extend_from_slice(&inst_len.to_be_bytes());
    out.extend_from_slice(inst);
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(gw_pub_key);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&nonce_len.to_be_bytes());
    out.extend_from_slice(nonce_bytes);
    Ok(out)
}

pub fn sign_gw_auth_pop(
    identity_key: &SigningKey,
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    timestamp_ms: u64,
    nonce: &str,
) -> Result<[u8; 64], ProtocolError> {
    let msg = build_gw_auth_pop_message(instance_id, gw_pub_key, timestamp_ms, nonce)?;
    Ok(identity_key.sign(&msg).to_bytes())
}

pub fn verify_gw_auth_pop(
    identity_pub: &VerifyingKey,
    instance_id: &str,
    gw_pub_key: &[u8; 32],
    timestamp_ms: u64,
    nonce: &str,
    sig_bytes: &[u8],
) -> Result<(), ProtocolError> {
    let msg = build_gw_auth_pop_message(instance_id, gw_pub_key, timestamp_ms, nonce)?;
    let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ProtocolError::InvalidSignature)?;
    let sig = Signature::from_bytes(&arr);
    identity_pub.verify(&msg, &sig).map_err(|_| ProtocolError::InvalidSignature)
}
