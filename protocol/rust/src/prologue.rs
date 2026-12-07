use crate::{ProtocolError, DOMAIN_PROLOGUE};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrologueFields<'a> {
    pub version: &'a str,
    pub instance_id: &'a str,
    pub client_pub_key: [u8; 32],
    pub gw_pub_key: [u8; 32],
    pub tunnel_kind: &'a str,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::InvalidPrologue("empty field"));
    }
    let len = u16::try_from(bytes.len())
        .map_err(|_| ProtocolError::InvalidPrologue("field exceeds u16"))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

pub fn encode_prologue(fields: &PrologueFields<'_>) -> Result<Vec<u8>, ProtocolError> {
    if fields.tunnel_kind != "client_admin" && fields.tunnel_kind != "peer_roomlink" {
        return Err(ProtocolError::InvalidPrologue("unsupported tunnel_kind"));
    }
    let mut out = Vec::with_capacity(
        DOMAIN_PROLOGUE.len()
            + 2
            + fields.version.len()
            + 2
            + fields.instance_id.len()
            + 34
            + 34
            + 2
            + fields.tunnel_kind.len(),
    );
    out.extend_from_slice(DOMAIN_PROLOGUE);
    push_len_prefixed(&mut out, fields.version.as_bytes())?;
    push_len_prefixed(&mut out, fields.instance_id.as_bytes())?;
    push_len_prefixed(&mut out, &fields.client_pub_key)?;
    push_len_prefixed(&mut out, &fields.gw_pub_key)?;
    push_len_prefixed(&mut out, fields.tunnel_kind.as_bytes())?;
    Ok(out)
}
