use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + count)?;
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    let total_tlv = input.get(..end)?;
    let rest = input.get(end..)?;
    Some((tag, total_tlv, rest))
}

fn read_der_sequence_body(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, tlv, rest) = read_der_tlv(input)?;
    if tag != 0x30 {
        return None;
    }
    let len_byte = *tlv.get(1)?;
    let hdr_len = if len_byte & 0x80 == 0 {
        2usize
    } else {
        2usize + ((len_byte & 0x7f) as usize)
    };
    Some((tlv.get(hdr_len..)?, rest))
}

pub fn extract_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (cert_body, _) = read_der_sequence_body(cert_der)?;
    let (mut cursor, _) = read_der_sequence_body(cert_body)?;

    if cursor.first().copied() == Some(0xA0) {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }

    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }

    let (spki_tag, spki_tlv, _) = read_der_tlv(cursor)?;
    (spki_tag == 0x30).then_some(spki_tlv)
}

pub fn spki_sha256_digest(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_spki_der(cert_der)?;
    let digest = Sha256::digest(spki);
    digest.as_slice().try_into().ok()
}

pub fn encode_spki_pin_sha256(cert_der: &[u8]) -> Option<String> {
    let digest = spki_sha256_digest(cert_der)?;
    Some(STANDARD.encode(digest))
}

pub fn decode_spki_pin_sha256(pin: &str) -> Option<[u8; 32]> {
    let clean: String = pin.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let decoded = if clean.len() == 43 {
        STANDARD.decode(format!("{clean}=")).ok()?
    } else {
        STANDARD.decode(&clean).ok()?
    };
    decoded.as_slice().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn extracts_v3_spki_and_matches_base64_pin() {
        let spki = wrap_der(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x05, 0x00, 1, 2, 3, 4]);
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&wrap_der(0xA0, &[0x02, 0x01, 0x02]));
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs.extend_from_slice(&wrap_der(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]));
        tbs.extend_from_slice(&wrap_der(0x30, &[]));
        tbs.extend_from_slice(&wrap_der(0x30, &[]));
        tbs.extend_from_slice(&wrap_der(0x30, &[]));
        tbs.extend_from_slice(&spki);

        let mut cert_body = wrap_der(0x30, &tbs);
        cert_body.extend_from_slice(&wrap_der(0x30, &[]));
        cert_body.extend_from_slice(&[0x03, 0x02, 0x00, 0xff]);
        let cert = wrap_der(0x30, &cert_body);

        assert_eq!(extract_spki_der(&cert), Some(spki.as_slice()));
        let pin = encode_spki_pin_sha256(&cert).unwrap();
        let expected: [u8; 32] = Sha256::digest(&spki).into();
        assert_eq!(decode_spki_pin_sha256(&pin), Some(expected));
        assert_eq!(decode_spki_pin_sha256(pin.trim_end_matches('=')), Some(expected));
    }
}
