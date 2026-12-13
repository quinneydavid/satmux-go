//! The local HTTPS proxy (Fast Web): on 127.0.0.1, set as the system HTTPS proxy. It answers
//! `CONNECT host:port` at once and carries the connection as a satmux stream, so no DNS, TCP or
//! proxy round trip crosses the satellite before the app's TLS ClientHello leaves.

use std::sync::Arc;

use satmux_core::frame::{self, FT_DATA_RAW, FT_FIN, FT_OPEN, FT_RST, HDR_LEN, MAX_CHUNK};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::engine::{Inner, StreamEvent};

/// Bytes a stream's carrier may hold before the app is read again (the satellite is the limit).
const HIGH_WATER: usize = 256 * 1024;

/// Listens on 127.0.0.1 (a free port) and returns the port.
pub async fn start(inner: Arc<Inner>) -> std::io::Result<(u16, tokio::task::JoinHandle<()>)> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let port = l.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let inner = inner.clone();
            tokio::spawn(async move {
                let _ = handle(inner, s).await;
            });
        }
    });
    Ok((port, task))
}

/// "CONNECT host:port HTTP/1.1" -> (host, port); IPv6 literals in brackets.
pub fn parse_connect(head: &str) -> Option<(String, u16)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let target = parts.next()?;
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

async fn handle(inner: Arc<Inner>, mut s: TcpStream) -> std::io::Result<()> {
    let _ = s.set_nodelay(true);
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > 8192 {
            return Ok(());
        }
    };
    let Some((host, port)) = parse_connect(&String::from_utf8_lossy(&head[..end])) else {
        s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let initial = head[end..].to_vec();
    let Some(c) = inner.carrier_for_stream() else {
        s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let (sid, mut events) = c.open_stream();
    let mut open = host.as_bytes().to_vec();
    open.push(0);
    open.extend_from_slice(&port.to_be_bytes());
    let mut burst = Vec::with_capacity(HDR_LEN * 2 + open.len() + initial.len());
    let _ = frame::encode_into(&mut burst, FT_OPEN, sid, &open);
    for piece in initial.chunks(MAX_CHUNK) {
        let _ = frame::encode_into(&mut burst, FT_DATA_RAW, sid, piece);
    }
    if !c.send_frame_bytes(burst) {
        c.forget_stream(sid);
        s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }
    inner.stream_opened();
    // 0-RTT: the app gets its 200 now and sends its ClientHello right behind the OPEN
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    let (mut lr, mut lw) = s.into_split();
    let up_c = c.clone();
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            while up_c.queued() > HIGH_WATER {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            match lr.read(&mut buf).await {
                Ok(0) => {
                    up_c.send_frame(FT_FIN, sid, &[]);
                    return;
                }
                Ok(n) => {
                    if !up_c.send_frame(FT_DATA_RAW, sid, &buf[..n]) {
                        return;
                    }
                }
                Err(_) => {
                    up_c.send_frame(FT_RST, sid, &[]);
                    return;
                }
            }
        }
    });
    while let Some(ev) = events.recv().await {
        match ev {
            StreamEvent::Data(d) => {
                if lw.write_all(&d).await.is_err() {
                    c.send_frame(FT_RST, sid, &[]);
                    break;
                }
            }
            StreamEvent::End => break,
        }
    }
    let _ = lw.shutdown().await;
    up.abort();
    c.forget_stream(sid);
    inner.stream_closed();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_connect;

    #[test]
    fn connect_lines() {
        assert_eq!(
            parse_connect("CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_connect("connect [2001:db8::1]:8443 HTTP/1.1"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert_eq!(parse_connect("GET / HTTP/1.1"), None);
        assert_eq!(parse_connect("CONNECT example.com HTTP/1.1"), None);
    }
}
