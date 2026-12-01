pub mod buffer;
pub mod error;
pub mod protocol;

use std::net::SocketAddr;

use anyhow::{Result, anyhow};

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        anyhow::bail!(anyhow!(
            "hex str length should be even; received length={}",
            s.len()
        ))
    } else {
        let mut v: Vec<u8> = vec![];
        for i in (0..s.len()).step_by(2) {
            let u = u8::from_str_radix(&s[i..i + 2], 16)?;
            v.push(u);
        }
        Ok(v)
    }
}

/// A datagram together with the remote address it came from / goes to.
#[derive(Debug, Clone)]
pub struct TransportMessage {
    pub peer_addr: SocketAddr,
    pub data: Vec<u8>,
}

/// Returns the earlier of two optional deadlines.
pub fn earliest(a: Option<std::time::Instant>, b: Option<std::time::Instant>) -> Option<std::time::Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}
