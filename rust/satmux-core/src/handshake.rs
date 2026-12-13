//! The carrier handshake inside TLS, after the client has checked the relay certificate's
//! SHA-256 against the profile's pin.
//!
//! v5: the client speaks first: `SMX5 | 5 | flags | session id 16 | unix time u64 | nonce 16 |
//! HMAC-SHA256(psk, "satmux/5 client" | 5 | flags | session id | time | nonce | cert hash)`.
//! The relay answers `HMAC-SHA256(psk, "satmux/5 server" | nonce | session id | cert hash) |
//! info length u16 | info JSON`, or an HTTP 404 when it does not know the key.
//!
//! v4: the relay speaks first with `SMX4 | nonce 32`; the client answers `SMX4 | 4 | flags |
//! session id | HMAC(psk, "satmux/4 client" | nonce | 4 | flags | session id | cert hash)`.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const V4_MAGIC: &[u8; 4] = b"SMX4";
pub const V4_VERSION: u8 = 4;
pub const V4_ALPN: &str = "satmux/4";
pub const V5_MAGIC: &[u8; 4] = b"SMX5";
pub const V5_VERSION: u8 = 5;
pub const V5_ALPN: &str = "http/1.1";
pub const V5_CLIENT_HELLO_LEN: usize = 4 + 1 + 1 + 16 + 8 + 16 + 32;
/// The relay's answer before the info JSON: server MAC + info length.
pub const SERVER_REPLY_LEN: usize = 34;
pub const FLAG_PACKET: u8 = 0x01;

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Constant-time comparison.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn v5_client_mac(
    psk: &[u8],
    flags: u8,
    sess_id: &[u8; 16],
    ts: u64,
    cnonce: &[u8; 16],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    mac(
        psk,
        &[
            b"satmux/5 client",
            &[V5_VERSION, flags],
            sess_id,
            &ts.to_be_bytes(),
            cnonce,
            cert_hash,
        ],
    )
}

pub fn v5_server_mac(
    psk: &[u8],
    cnonce: &[u8; 16],
    sess_id: &[u8; 16],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    mac(psk, &[b"satmux/5 server", cnonce, sess_id, cert_hash])
}

pub fn v5_client_hello(
    psk: &[u8],
    flags: u8,
    sess_id: &[u8; 16],
    cert_hash: &[u8; 32],
    ts: u64,
    cnonce: &[u8; 16],
) -> Vec<u8> {
    let mut h = Vec::with_capacity(V5_CLIENT_HELLO_LEN);
    h.extend_from_slice(V5_MAGIC);
    h.extend_from_slice(&[V5_VERSION, flags]);
    h.extend_from_slice(sess_id);
    h.extend_from_slice(&ts.to_be_bytes());
    h.extend_from_slice(cnonce);
    h.extend_from_slice(&v5_client_mac(psk, flags, sess_id, ts, cnonce, cert_hash));
    h
}

pub fn v4_client_mac(
    psk: &[u8],
    nonce: &[u8; 32],
    flags: u8,
    sess_id: &[u8; 16],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    mac(
        psk,
        &[
            b"satmux/4 client",
            nonce,
            &[V4_VERSION, flags],
            sess_id,
            cert_hash,
        ],
    )
}

pub fn v4_server_mac(
    psk: &[u8],
    nonce: &[u8; 32],
    sess_id: &[u8; 16],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    mac(psk, &[b"satmux/4 server", nonce, sess_id, cert_hash])
}

pub fn v4_client_hello(
    psk: &[u8],
    nonce: &[u8; 32],
    flags: u8,
    sess_id: &[u8; 16],
    cert_hash: &[u8; 32],
) -> Vec<u8> {
    let mut h = Vec::with_capacity(54);
    h.extend_from_slice(V4_MAGIC);
    h.extend_from_slice(&[V4_VERSION, flags]);
    h.extend_from_slice(sess_id);
    h.extend_from_slice(&v4_client_mac(psk, nonce, flags, sess_id, cert_hash));
    h
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplyError {
    /// The relay answered like a web server: unknown or revoked key, or the clock is off.
    Refused,
    BadMac,
}

/// Checks the relay's 34-byte answer; returns the length of the info JSON that follows.
pub fn check_server_reply(
    reply: &[u8; SERVER_REPLY_LEN],
    expected: &[u8; 32],
) -> Result<usize, ReplyError> {
    if reply.starts_with(b"HTTP/") {
        return Err(ReplyError::Refused);
    }
    if !same(&reply[..32], expected) {
        return Err(ReplyError::BadMac);
    }
    Ok(u16::from_be_bytes([reply[32], reply[33]]) as usize)
}

/// The key a device uses with one relay when its profile says `kd=1`:
/// HMAC-SHA256(device key, "satmux/relay-key|" + relay host, lower-cased, without a final dot).
pub fn relay_key(device_key: &[u8], relay_name: &str) -> [u8; 32] {
    let name = relay_name.trim().to_lowercase();
    mac(
        device_key,
        &[b"satmux/relay-key|", name.trim_end_matches('.').as_bytes()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_check() {
        let exp = [7u8; 32];
        let mut r = [0u8; 34];
        r[..32].copy_from_slice(&exp);
        r[32..].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(check_server_reply(&r, &exp), Ok(5));
        assert_eq!(check_server_reply(&r, &[8u8; 32]), Err(ReplyError::BadMac));
        let mut http = [0u8; 34];
        http[..9].copy_from_slice(b"HTTP/1.1 ");
        assert_eq!(check_server_reply(&http, &exp), Err(ReplyError::Refused));
    }
}
