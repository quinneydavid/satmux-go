//! A small HTTP/1.1 client over plain TCP or verified TLS: location lookups and ground fetches.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub type Conn = Box<dyn Stream>;

/// Connects to the first address that answers, then TLS (`tls`: verified for `host`) if asked.
pub async fn connect(
    addrs: &[SocketAddr],
    host: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    timeout: Duration,
) -> Result<Conn, String> {
    let mut last = String::from("no address");
    for addr in addrs.iter().take(4) {
        let attempt = async {
            let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            match tls {
                None => Ok::<Conn, String>(Box::new(tcp)),
                Some(cfg) => {
                    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
                    let s = TlsConnector::from(cfg.clone())
                        .connect(name, tcp)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(Box::new(s) as Conn)
                }
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Ok(Ok(c)) => return Ok(c),
            Ok(Err(e)) => last = e,
            Err(_) => last = "timed out".into(),
        }
    }
    Err(format!("connect {host}: {last}"))
}

/// GET `url` (http or https) and return the body, at most `limit` bytes. For the location service.
pub async fn get(
    url: &str,
    tls: &Arc<rustls::ClientConfig>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let u = url::Url::parse(url).map_err(|e| e.to_string())?;
    let host = u
        .host_str()
        .ok_or("no host")?
        .trim_matches(['[', ']'])
        .to_string();
    let https = match u.scheme() {
        "https" => true,
        "http" => false,
        s => return Err(format!("unsupported scheme {s}")),
    };
    let port = u
        .port_or_known_default()
        .unwrap_or(if https { 443 } else { 80 });
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| e.to_string())?
        .collect();
    let mut c = connect(&addrs, &host, https.then_some(tls), Duration::from_secs(6)).await?;
    let path = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: satmux-relay\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let body = async {
        c.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![];
        let _ = (&mut c)
            .take(limit as u64 + 16384)
            .read_to_end(&mut buf)
            .await;
        Ok::<_, String>(buf)
    };
    let raw = tokio::time::timeout(Duration::from_secs(6), body)
        .await
        .map_err(|_| "timed out".to_string())??;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no HTTP header")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
    let status_ok = head.split_whitespace().nth(1) == Some("200");
    if !status_ok {
        return Err("HTTP status not 200".into());
    }
    let mut body = raw[split + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    body.truncate(limit);
    Ok(body)
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(nl) = b.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&b[..nl])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok());
        let Some(size) = size else { break };
        if size == 0 || b.len() < nl + 2 + size {
            break;
        }
        out.extend_from_slice(&b[nl + 2..nl + 2 + size]);
        b = &b[(nl + 4 + size).min(b.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn dechunk() {
        assert_eq!(
            super::dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"),
            b"abcde"
        );
    }
}
