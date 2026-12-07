use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    MAX_NOISE_PLAINTEXT_LEN, NOISE_PROTOCOL_NAME, ProtocolError, REKEY_BYTE_LIMIT,
    REKEY_FRAME_LIMIT, V2_SUBKEY_INFO,
};

fn noise_nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..12].copy_from_slice(&n.to_be_bytes());
    out
}

fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(ck), ikm);
    let mut okm = [0u8; 64];
    // Info is empty per Noise Rev 34 §4.3 HKDF(ck, ikm, 2)
    hk.expand(&[], &mut okm)
        .expect("64-byte HKDF-SHA256 output is always valid");
    let mut out1 = [0u8; 32];
    let mut out2 = [0u8; 32];
    out1.copy_from_slice(&okm[0..32]);
    out2.copy_from_slice(&okm[32..64]);
    (out1, out2)
}

fn aead_encrypt(key: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if n == u64::MAX {
        return Err(ProtocolError::NonceExhausted);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtocolError::InvalidKeyLength)?;
    let nonce_bytes = noise_nonce(n);
    cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: pt, aad: ad })
        .map_err(|_| ProtocolError::AeadFailed)
}

fn aead_decrypt(key: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if n == u64::MAX {
        return Err(ProtocolError::NonceExhausted);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtocolError::InvalidKeyLength)?;
    let nonce_bytes = noise_nonce(n);
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: ct, aad: ad })
        .map_err(|_| ProtocolError::AeadFailed)
}

pub fn rekey_aesgcm_256(key: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtocolError::InvalidKeyLength)?;
    let max_nonce = [0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let out = cipher
        .encrypt(
            Nonce::from_slice(&max_nonce),
            Payload {
                msg: &[0u8; 32],
                aad: &[],
            },
        )
        .map_err(|_| ProtocolError::AeadFailed)?;
    let mut next_key = [0u8; 32];
    next_key.copy_from_slice(&out[..32]);
    Ok(next_key)
}

pub fn derive_v2_epoch_subkey(session_key: &[u8; 32], transport_epoch: u64) -> [u8; 32] {
    let salt = transport_epoch.to_be_bytes();
    let hk = Hkdf::<Sha256>::new(Some(&salt), session_key);
    let mut out = [0u8; 32];
    hk.expand(V2_SUBKEY_INFO, &mut out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

#[derive(Debug, Clone)]
pub struct CipherState {
    key: [u8; 32],
    nonce: u64,
    frames_since_rekey: u64,
    bytes_since_rekey: u64,
}

impl CipherState {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            nonce: 0,
            frames_since_rekey: 0,
            bytes_since_rekey: 0,
        }
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    pub fn set_nonce_for_test(&mut self, n: u64) {
        self.nonce = n;
    }

    /// Rekey per Noise Rev 34 §4.2 without resetting `nonce`.
    pub fn rekey(&mut self) -> Result<(), ProtocolError> {
        self.key = rekey_aesgcm_256(&self.key)?;
        self.frames_since_rekey = 0;
        self.bytes_since_rekey = 0;
        Ok(())
    }

    fn maybe_auto_rekey(&mut self) -> Result<(), ProtocolError> {
        if self.frames_since_rekey >= REKEY_FRAME_LIMIT || self.bytes_since_rekey >= REKEY_BYTE_LIMIT {
            self.rekey()?;
        }
        Ok(())
    }

    pub fn encrypt_with_ad(&mut self, ad: &[u8], pt: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if pt.len() > MAX_NOISE_PLAINTEXT_LEN {
            return Err(ProtocolError::PlaintextTooLarge);
        }
        self.maybe_auto_rekey()?;
        let ct = aead_encrypt(&self.key, self.nonce, ad, pt)?;
        self.nonce = self.nonce.checked_add(1).ok_or(ProtocolError::NonceExhausted)?;
        self.frames_since_rekey += 1;
        self.bytes_since_rekey += pt.len() as u64;
        Ok(ct)
    }

    pub fn decrypt_with_ad(&mut self, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if ct.len() > crate::MAX_NOISE_MESSAGE_LEN {
            return Err(ProtocolError::PlaintextTooLarge);
        }
        self.maybe_auto_rekey()?;
        let pt = aead_decrypt(&self.key, self.nonce, ad, ct)?;
        self.nonce = self.nonce.checked_add(1).ok_or(ProtocolError::NonceExhausted)?;
        self.frames_since_rekey += 1;
        self.bytes_since_rekey += pt.len() as u64;
        Ok(pt)
    }
}

pub struct TransportState {
    pub send: CipherState,
    pub recv: CipherState,
    pub handshake_hash: [u8; 32],
    pub remote_static: [u8; 32],
}

fn init_symmetric(prologue: &[u8], responder_static_pub: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h = [0u8; 32];
    h[..NOISE_PROTOCOL_NAME.len()].copy_from_slice(NOISE_PROTOCOL_NAME);
    let ck = h;
    mix_hash(&mut h, prologue);
    mix_hash(&mut h, responder_static_pub);
    (ck, h)
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(&*h);
    hasher.update(data);
    *h = hasher.finalize().into();
}

pub struct InitiatorHandshake {
    s_i: StaticSecret,
    e_i: StaticSecret,
    s_r_pub: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
}

impl InitiatorHandshake {
    pub fn new(
        s_i_priv: [u8; 32],
        s_r_pub: [u8; 32],
        prologue: &[u8],
        deterministic_e_i: Option<[u8; 32]>,
    ) -> Self {
        let s_i = StaticSecret::from(s_i_priv);
        let e_i = match deterministic_e_i {
            Some(seed) => StaticSecret::from(seed),
            None => StaticSecret::random_from_rng(OsRng),
        };
        let (ck, h) = init_symmetric(prologue, &s_r_pub);
        Self { s_i, e_i, s_r_pub, ck, h }
    }

    pub fn write_msg1(&mut self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if !payload.is_empty() {
            return Err(ProtocolError::NonEmptyHandshakePayload);
        }
        let e_i_pub = PublicKey::from(&self.e_i).to_bytes();
        let s_i_pub = PublicKey::from(&self.s_i).to_bytes();
        let s_r = PublicKey::from(self.s_r_pub);

        mix_hash(&mut self.h, &e_i_pub);
        let dh1 = self.e_i.diffie_hellman(&s_r);
        let (ck1, k1) = hkdf2(&self.ck, dh1.as_bytes());
        self.ck = ck1;

        let enc_s = aead_encrypt(&k1, 0, &self.h, &s_i_pub)?;
        mix_hash(&mut self.h, &enc_s);

        let dh2 = self.s_i.diffie_hellman(&s_r);
        let (ck2, k2) = hkdf2(&self.ck, dh2.as_bytes());
        self.ck = ck2;

        let enc_p1 = aead_encrypt(&k2, 0, &self.h, b"")?;
        mix_hash(&mut self.h, &enc_p1);

        let mut msg1 = Vec::with_capacity(96);
        msg1.extend_from_slice(&e_i_pub);
        msg1.extend_from_slice(&enc_s);
        msg1.extend_from_slice(&enc_p1);
        Ok(msg1)
    }

    pub fn read_msg2(mut self, msg2: &[u8]) -> Result<TransportState, ProtocolError> {
        if msg2.len() != 48 {
            return Err(ProtocolError::InvalidHandshakeLength);
        }
        let mut re_bytes = [0u8; 32];
        re_bytes.copy_from_slice(&msg2[0..32]);
        let enc_p2 = &msg2[32..48];
        let re = PublicKey::from(re_bytes);

        mix_hash(&mut self.h, &re_bytes);
        let (ck1, _) = hkdf2(&self.ck, self.e_i.diffie_hellman(&re).as_bytes());
        let (ck2, k2) = hkdf2(&ck1, self.s_i.diffie_hellman(&re).as_bytes());
        self.ck = ck2;

        let pt2 = aead_decrypt(&k2, 0, &self.h, enc_p2)?;
        if !pt2.is_empty() {
            return Err(ProtocolError::NonEmptyHandshakePayload);
        }
        mix_hash(&mut self.h, enc_p2);

        let (c_i2r, c_r2i) = hkdf2(&self.ck, b"");
        Ok(TransportState {
            send: CipherState::new(c_i2r),
            recv: CipherState::new(c_r2i),
            handshake_hash: self.h,
            remote_static: self.s_r_pub,
        })
    }
}

pub struct ResponderHandshake {
    s_r: StaticSecret,
    e_r: StaticSecret,
    ck: [u8; 32],
    h: [u8; 32],
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
}

impl ResponderHandshake {
    pub fn new(
        s_r_priv: [u8; 32],
        prologue: &[u8],
        deterministic_e_r: Option<[u8; 32]>,
    ) -> Self {
        let s_r = StaticSecret::from(s_r_priv);
        let s_r_pub = PublicKey::from(&s_r).to_bytes();
        let e_r = match deterministic_e_r {
            Some(seed) => StaticSecret::from(seed),
            None => StaticSecret::random_from_rng(OsRng),
        };
        let (ck, h) = init_symmetric(prologue, &s_r_pub);
        Self { s_r, e_r, ck, h, re: None, rs: None }
    }

    pub fn read_msg1(&mut self, msg1: &[u8]) -> Result<[u8; 32], ProtocolError> {
        if msg1.len() != 96 {
            return Err(ProtocolError::InvalidHandshakeLength);
        }
        let mut re_bytes = [0u8; 32];
        re_bytes.copy_from_slice(&msg1[0..32]);
        let enc_s = &msg1[32..80];
        let enc_p1 = &msg1[80..96];
        let re = PublicKey::from(re_bytes);

        mix_hash(&mut self.h, &re_bytes);
        let (ck1, k1) = hkdf2(&self.ck, self.s_r.diffie_hellman(&re).as_bytes());
        self.ck = ck1;

        let rs_vec = aead_decrypt(&k1, 0, &self.h, enc_s)?;
        if rs_vec.len() != 32 {
            return Err(ProtocolError::InvalidKeyLength);
        }
        let mut rs_bytes = [0u8; 32];
        rs_bytes.copy_from_slice(&rs_vec);
        let rs = PublicKey::from(rs_bytes);
        mix_hash(&mut self.h, enc_s);

        let (ck2, k2) = hkdf2(&self.ck, self.s_r.diffie_hellman(&rs).as_bytes());
        self.ck = ck2;

        let pt1 = aead_decrypt(&k2, 0, &self.h, enc_p1)?;
        if !pt1.is_empty() {
            return Err(ProtocolError::NonEmptyHandshakePayload);
        }
        mix_hash(&mut self.h, enc_p1);

        self.re = Some(re_bytes);
        self.rs = Some(rs_bytes);
        Ok(rs_bytes)
    }

    pub fn write_msg2(mut self, payload: &[u8]) -> Result<(Vec<u8>, TransportState), ProtocolError> {
        if !payload.is_empty() {
            return Err(ProtocolError::NonEmptyHandshakePayload);
        }
        let re_bytes = self.re.ok_or(ProtocolError::InvalidHandshakeLength)?;
        let rs_bytes = self.rs.ok_or(ProtocolError::InvalidHandshakeLength)?;
        let re = PublicKey::from(re_bytes);
        let rs = PublicKey::from(rs_bytes);
        let e_r_pub = PublicKey::from(&self.e_r).to_bytes();

        mix_hash(&mut self.h, &e_r_pub);
        let (ck1, _) = hkdf2(&self.ck, self.e_r.diffie_hellman(&re).as_bytes());
        let (ck2, k2) = hkdf2(&ck1, self.e_r.diffie_hellman(&rs).as_bytes());
        self.ck = ck2;

        let enc_p2 = aead_encrypt(&k2, 0, &self.h, b"")?;
        mix_hash(&mut self.h, &enc_p2);

        let mut msg2 = Vec::with_capacity(48);
        msg2.extend_from_slice(&e_r_pub);
        msg2.extend_from_slice(&enc_p2);

        let (c_i2r, c_r2i) = hkdf2(&self.ck, b"");
        let transport = TransportState {
            send: CipherState::new(c_r2i),
            recv: CipherState::new(c_i2r),
            handshake_hash: self.h,
            remote_static: rs_bytes,
        };
        Ok((msg2, transport))
    }
}
