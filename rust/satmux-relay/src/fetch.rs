//! 1-RTT ground fetch: DNS, verified TLS and redirects on the ground, zlib on the way back.

use std::sync::Arc;
use std::time::{Duration, Instant};

use satmux_core::frame::{self, FT_FIN, INFLATE_LIMIT, MAX_CHUNK};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::carrier::{send_data, Carrier};
use crate::httpc;
use crate::policy::ResolveError;
use crate::server::Relay;

const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];
const DROPPED: &[&str] = &[
    "host",
    "connection",
    "accept-encoding",
    "proxy-connection",
    "user-agent",
    "accept",
];

enum Fail {
    Forbidden(String),
    Bad(String),
    Gone,
}

pub async fn run(relay: Arc<Relay>, c: Arc<Carrier>, sid: u32, payload: Vec<u8>) {
    relay
        .metrics
        .fetches
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match fetch(&relay, &c, sid, &payload).await {
        Ok(redirects) => {
            c.send_ctrl(&relay, FT_FIN, sid, &[]);
            let mut st = relay.stats.lock().unwrap();
            st.add("fetches", 1, &c.key_name);
            st.add("redirects", redirects, "");
            st.add("rtt_saved", 3 + redirects, &c.key_name);
        }
        Err(Fail::Gone) => {}
        Err(f) => {
            let (status, e) = match f {
                Fail::Forbidden(e) => ("403 Forbidden", e),
                Fail::Bad(e) => ("502 Bad Gateway", e),
                Fail::Gone => unreachable!(),
            };
            let err = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nsatmux fetch error: {e}\n"
            );
            send_data(&relay, &c, sid, err.as_bytes(), 6).await;
            c.send_ctrl(&relay, FT_FIN, sid, &[]);
        }
    }
    c.streams_remove(sid);
}

fn bad<E: std::fmt::Display>(e: E) -> Fail {
    Fail::Bad(e.to_string())
}

async fn line<R: AsyncBufReadExt + Unpin>(r: &mut R, secs: u64) -> Result<Vec<u8>, Fail> {
    let mut l = vec![];
    tokio::time::timeout(Duration::from_secs(secs), r.read_until(b'\n', &mut l))
        .await
        .map_err(|_| bad("timed out"))?
        .map_err(bad)?;
    Ok(l)
}

async fn fetch(relay: &Relay, c: &Carrier, sid: u32, payload: &[u8]) -> Result<u64, Fail> {
    let req = frame::inflate(payload, INFLATE_LIMIT).map_err(bad)?;
    let text = String::from_utf8_lossy(&req).to_string();
    let lines: Vec<&str> = text.lines().collect();
    let mut method = lines
        .first()
        .map(|s| s.trim().to_uppercase())
        .unwrap_or_else(|| "GET".into());
    if !METHODS.contains(&method.as_str()) {
        return Err(bad(format!("method {method} not allowed")));
    }
    let mut cur = url::Url::parse(lines.get(1).map(|s| s.trim()).unwrap_or("")).map_err(bad)?;
    let extra: Vec<&str> = lines
        .iter()
        .skip(2)
        .copied()
        .filter(|h| !h.is_empty() && !h.contains('\r'))
        .collect();
    let mut redirects = 0u64;
    for hop in 0..6 {
        let scheme = cur.scheme().to_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(bad(format!("unsupported scheme: {scheme}")));
        }
        let host = cur
            .host_str()
            .ok_or_else(|| bad("no host in url"))?
            .trim_matches(['[', ']'])
            .to_string();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = cur.port().unwrap_or(default_port);
        let path = match cur.query() {
            Some(q) => format!(
                "{}?{q}",
                if cur.path().is_empty() {
                    "/"
                } else {
                    cur.path()
                }
            ),
            None => (if cur.path().is_empty() {
                "/"
            } else {
                cur.path()
            })
            .to_string(),
        };
        let t0 = Instant::now();
        let addrs = relay
            .policy
            .resolve(&host, port)
            .await
            .map_err(|e| match e {
                ResolveError::Policy(m) => Fail::Forbidden(m),
                ResolveError::Failed(m) => Fail::Bad(m),
            })?;
        let tls = (scheme == "https").then_some(&relay.upstream_tls);
        let conn = httpc::connect(&addrs, &host, tls, relay.connect_timeout())
            .await
            .map_err(bad)?;
        if hop == 0 {
            relay
                .stats
                .lock()
                .unwrap()
                .sample("connect", t0.elapsed().as_secs_f64() * 1000.0);
        }
        let mut hdr = vec![
            format!("{method} {path} HTTP/1.1"),
            format!(
                "Host: {host}{}",
                if port != default_port {
                    format!(":{port}")
                } else {
                    String::new()
                }
            ),
            "User-Agent: curl/8.7.1".into(),
            "Accept: */*".into(),
            "Accept-Encoding: identity".into(),
            "Connection: close".into(),
        ];
        for eh in &extra {
            let k = eh.split(':').next().unwrap_or("").trim().to_lowercase();
            if !k.is_empty() && !DROPPED.contains(&k.as_str()) {
                hdr.push(eh.to_string());
            }
        }
        let mut r = BufReader::new(conn);
        let head: Vec<u8> = (hdr.join("\r\n") + "\r\n\r\n")
            .chars()
            .filter(|ch| (*ch as u32) < 256)
            .map(|ch| ch as u8)
            .collect();
        r.get_mut().write_all(&head).await.map_err(bad)?;
        let status_line = line(&mut r, 8).await?;
        if status_line.is_empty() {
            return Err(bad("empty upstream status"));
        }
        let sl = String::from_utf8_lossy(&status_line);
        let parts: Vec<&str> = sl.trim().splitn(3, ' ').collect();
        let code: u16 = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(502);
        let (mut resp, mut location, mut chunked, mut clen) =
            (Vec::new(), None, false, None::<u64>);
        for _ in 0..200 {
            let hl = line(&mut r, 8).await?;
            if hl.is_empty() || hl == b"\r\n" || hl == b"\n" {
                break;
            }
            let low = String::from_utf8_lossy(&hl).to_lowercase();
            let value = || {
                String::from_utf8_lossy(&hl)
                    .split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            if low.starts_with("location:") {
                location = Some(value());
            }
            if low.starts_with("transfer-encoding:") && low.contains("chunked") {
                chunked = true;
                continue;
            }
            if low.starts_with("content-length:") {
                clen = value().parse().ok();
                continue;
            }
            if low.starts_with("connection:") {
                continue;
            }
            resp.extend_from_slice(&hl);
        }
        if matches!(code, 301 | 302 | 303 | 307 | 308) && hop < 5 {
            if let Some(loc) = location {
                redirects += 1;
                cur = cur.join(&loc).map_err(bad)?;
                if code == 303 {
                    method = "GET".into();
                }
                continue;
            }
        }
        let mut buf = status_line.clone();
        buf.extend_from_slice(&resp);
        if let (Some(n), false) = (clen, chunked) {
            buf.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        buf.extend_from_slice(b"Connection: close\r\nX-Satmux: 1-RTT-Ground-TLS\r\n\r\n");
        let alive = || c.alive.load(std::sync::atomic::Ordering::Relaxed);
        if method == "HEAD" || code == 204 || code == 304 || clen == Some(0) {
        } else if chunked {
            while alive() {
                let sz = line(&mut r, 10).await?;
                if sz.is_empty() {
                    break;
                }
                let s = String::from_utf8_lossy(&sz);
                let s = s.trim().split(';').next().unwrap_or("").trim().to_string();
                if s.is_empty() {
                    continue;
                }
                let n = usize::from_str_radix(&s, 16).map_err(bad)?;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0u8; n];
                tokio::time::timeout(Duration::from_secs(10), r.read_exact(&mut chunk))
                    .await
                    .map_err(|_| bad("timed out"))?
                    .map_err(bad)?;
                let mut crlf = [0u8; 2];
                tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut crlf))
                    .await
                    .map_err(|_| bad("timed out"))?
                    .map_err(bad)?;
                buf.extend_from_slice(&chunk);
                flush_full(relay, c, sid, &mut buf).await?;
            }
        } else {
            let mut rem = clen;
            let mut chunk = vec![0u8; MAX_CHUNK];
            while rem.is_none_or(|r| r > 0) && alive() {
                let want = rem.map_or(MAX_CHUNK, |r| (r as usize).min(MAX_CHUNK));
                let n = tokio::time::timeout(Duration::from_secs(10), r.read(&mut chunk[..want]))
                    .await
                    .map_err(|_| bad("timed out"))?
                    .map_err(bad)?;
                if n == 0 {
                    break;
                }
                if let Some(r) = rem.as_mut() {
                    *r -= n as u64;
                }
                buf.extend_from_slice(&chunk[..n]);
                flush_full(relay, c, sid, &mut buf).await?;
            }
        }
        if !buf.is_empty() && alive() {
            send_data(relay, c, sid, &buf, 6).await;
        }
        return Ok(redirects);
    }
    Err(bad("too many redirects"))
}

async fn flush_full(relay: &Relay, c: &Carrier, sid: u32, buf: &mut Vec<u8>) -> Result<(), Fail> {
    while buf.len() >= MAX_CHUNK {
        let piece: Vec<u8> = buf.drain(..MAX_CHUNK).collect();
        if !send_data(relay, c, sid, &piece, 6).await.0 {
            return Err(Fail::Gone);
        }
    }
    Ok(())
}
