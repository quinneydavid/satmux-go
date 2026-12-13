//! Frames on a carrier: `type u8 | stream id u32 | length u16 | payload`, big-endian.

use std::fmt;

pub const HDR_LEN: usize = 7;
pub const MAX_CHUNK: usize = 16384;
pub const MAX_PAYLOAD: usize = 65535;
/// Largest stream data a relay or client will inflate from one zlib frame.
pub const INFLATE_LIMIT: usize = 1 << 20;

pub const FT_OPEN: u8 = 1;
pub const FT_DATA_RAW: u8 = 4;
pub const FT_DATA_ZLIB: u8 = 5;
pub const FT_FIN: u8 = 6;
pub const FT_RST: u8 = 7;
pub const FT_PING: u8 = 8;
pub const FT_PONG: u8 = 9;
pub const FT_FETCH: u8 = 10;
pub const FT_TUN_OPEN: u8 = 12;
pub const FT_TUN_CONFIG: u8 = 13;
pub const FT_IP: u8 = 14;
pub const FT_GOAWAY: u8 = 15;

pub const RST_CONNECT_FAILED: u8 = 1;
pub const RST_POLICY: u8 = 2;
pub const RST_LIMIT: u8 = 3;
pub const RST_PROTOCOL: u8 = 4;
pub const RST_UNSUPPORTED: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Open,
    Data,
    Fin,
    Rst,
    Ping,
    Pong,
    Fetch,
    TunOpen,
    TunConfig,
    Ip,
    GoAway,
    Unknown(u8),
}

impl FrameKind {
    pub fn of(t: u8) -> Self {
        match t {
            FT_OPEN => Self::Open,
            FT_DATA_RAW | FT_DATA_ZLIB => Self::Data,
            FT_FIN => Self::Fin,
            FT_RST => Self::Rst,
            FT_PING => Self::Ping,
            FT_PONG => Self::Pong,
            FT_FETCH => Self::Fetch,
            FT_TUN_OPEN => Self::TunOpen,
            FT_TUN_CONFIG => Self::TunConfig,
            FT_IP => Self::Ip,
            FT_GOAWAY => Self::GoAway,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub ftype: u8,
    pub sid: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    TooLarge(usize),
    BadZlib,
    InflateLimit,
    NotData(u8),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "payload of {n} bytes is too large for one frame"),
            Self::BadZlib => write!(f, "bad zlib data"),
            Self::InflateLimit => write!(f, "zlib payload expands beyond limit"),
            Self::NotData(t) => write!(f, "frame type {t} is not stream data"),
        }
    }
}

impl std::error::Error for FrameError {}

impl Frame {
    pub fn new(ftype: u8, sid: u32, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            ftype,
            sid,
            payload: payload.into(),
        }
    }

    pub fn kind(&self) -> FrameKind {
        FrameKind::of(self.ftype)
    }

    /// `FT_OPEN`: host, a zero byte, the port as u16.
    pub fn open(sid: u32, host: &str, port: u16) -> Self {
        let mut p = Vec::with_capacity(host.len() + 3);
        p.extend_from_slice(host.as_bytes());
        p.push(0);
        p.extend_from_slice(&port.to_be_bytes());
        Self::new(FT_OPEN, sid, p)
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let mut out = Vec::with_capacity(HDR_LEN + self.payload.len());
        encode_into(&mut out, self.ftype, self.sid, &self.payload)?;
        Ok(out)
    }

    /// Stream bytes of an `FT_DATA_RAW` or `FT_DATA_ZLIB` frame.
    pub fn data(&self) -> Result<Vec<u8>, FrameError> {
        payload_data(self.ftype, &self.payload)
    }
}

/// Stream bytes of a data frame's payload, read in place (one copy for raw data).
pub fn payload_data(ftype: u8, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    match ftype {
        FT_DATA_RAW => Ok(payload.to_vec()),
        FT_DATA_ZLIB => inflate(payload, INFLATE_LIMIT),
        t => Err(FrameError::NotData(t)),
    }
}

/// The complete frame at the start of `buf`, if there is one: type, stream id and its length
/// with the header. The payload is `buf[HDR_LEN..len]`.
pub fn peek(buf: &[u8]) -> Option<(u8, u32, usize)> {
    if buf.len() < HDR_LEN {
        return None;
    }
    let len = HDR_LEN + u16::from_be_bytes([buf[5], buf[6]]) as usize;
    if buf.len() < len {
        return None;
    }
    Some((
        buf[0],
        u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
        len,
    ))
}

/// Appends one frame to `out` without building a `Frame`.
pub fn encode_into(
    out: &mut Vec<u8>,
    ftype: u8,
    sid: u32,
    payload: &[u8],
) -> Result<(), FrameError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(FrameError::TooLarge(payload.len()));
    }
    out.push(ftype);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Splits complete frames off the front of `buf`; what remains is a partial frame.
pub fn decode_all(buf: &mut Vec<u8>) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some((ftype, sid, len)) = peek(&buf[at..]) {
        out.push(Frame::new(ftype, sid, buf[at + HDR_LEN..at + len].to_vec()));
        at += len;
    }
    buf.drain(..at);
    out
}

/// zlib (RFC 1950) inflate that refuses output larger than `limit` (decompression bombs).
pub fn inflate(data: &[u8], limit: usize) -> Result<Vec<u8>, FrameError> {
    use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};
    decompress_to_vec_zlib_with_limit(data, limit).map_err(|e| match e.status {
        TINFLStatus::HasMoreOutput => FrameError::InflateLimit,
        _ => FrameError::BadZlib,
    })
}

/// zlib at `level` (1 = fast); used only when it saves more than 8 bytes, like `satmux.py`.
pub fn data_frame(sid: u32, data: &[u8], level: u8) -> Frame {
    if data.len() >= 128 && level > 0 {
        let comp = miniz_oxide::deflate::compress_to_vec_zlib(data, level);
        if comp.len() + 8 < data.len() {
            return Frame::new(FT_DATA_ZLIB, sid, comp);
        }
    }
    Frame::new(FT_DATA_RAW, sid, data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_keeps_partial_tail() {
        let mut buf = Frame::open(3, "example.com", 443).encode().unwrap();
        buf.extend_from_slice(&Frame::new(FT_PING, 0, vec![1, 2]).encode().unwrap()[..4]);
        let frames = decode_all(&mut buf);
        assert_eq!(frames, vec![Frame::open(3, "example.com", 443)]);
        assert_eq!(buf.len(), 4);
    }

    #[test]
    fn zlib_round_trip_and_limit() {
        let text = b"satmux ".repeat(200);
        let f = data_frame(1, &text, 1);
        assert_eq!(f.ftype, FT_DATA_ZLIB);
        assert_eq!(f.data().unwrap(), text);
        assert_eq!(inflate(&f.payload, 100), Err(FrameError::InflateLimit));
        assert_eq!(data_frame(1, b"short", 1).ftype, FT_DATA_RAW);
        assert_eq!(inflate(b"not zlib", 100), Err(FrameError::BadZlib));
    }

    #[test]
    fn oversize_payload_refused() {
        assert_eq!(
            Frame::new(FT_IP, 0, vec![0; MAX_PAYLOAD + 1]).encode(),
            Err(FrameError::TooLarge(MAX_PAYLOAD + 1))
        );
    }
}
