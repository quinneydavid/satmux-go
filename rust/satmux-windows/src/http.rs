//! Just enough HTTP/1.1 for the tunnel gateway (`vpn.json`, `vpn/select`, `regions.json`) and the
//! network check. Plain HTTP, one request per connection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// `http://host:port/path` split into ("host:port", "/path"); the port defaults to 80.
pub fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let authority = if authority
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        || authority.ends_with(']')
    {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Some((authority, path.to_string()))
}

/// The same address with another path: `http://192.0.2.1:8445/` + "/vpn.json".
pub fn with_path(url: &str, path: &str) -> Option<String> {
    let (authority, _) = split_url(url)?;
    Some(format!("http://{authority}{path}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

/// GET (no body) or POST (a JSON body). Errors are "no answer".
pub fn request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<Response, String> {
    let (authority, path) = split_url(url).ok_or("bad address")?;
    let addrs: Vec<SocketAddr> = authority
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    let addr = addrs.first().ok_or("no address")?;
    let mut s = TcpStream::connect_timeout(addr, timeout).map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let host = authority.strip_suffix(":80").unwrap_or(&authority);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: satmux-windows/{}\r\nConnection: close\r\n",
        crate::VERSION
    );
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body.unwrap_or(""));
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 1 << 20 {
                    break;
                }
            }
            Err(_) if !raw.is_empty() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    parse_response(&raw).ok_or_else(|| "bad answer".into())
}

/// Status and body of a raw answer (Content-Length, chunked, or until close).
pub fn parse_response(raw: &[u8]) -> Option<Response> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut chunked = false;
    let mut length: Option<usize> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if k == "content-length" {
                length = v.parse().ok();
            }
        }
    }
    let mut body = raw[end + 4..].to_vec();
    if chunked {
        body = dechunk(&body)?;
    } else if let Some(n) = length {
        body.truncate(n);
    }
    Some(Response {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&b[..eol]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..).unwrap_or(&[]);
    }
}

/// What the network check says when no relay answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkCheck {
    /// The internet answers.
    Online,
    /// A login page is in the way.
    Portal,
    /// Nothing answers.
    Offline,
}

/// Windows' own connectivity check: it answers exactly "Microsoft Connect Test".
pub const CHECK_URL: &str = "http://www.msftconnecttest.com/connecttest.txt";

pub fn classify(answer: &Result<Response, String>) -> NetworkCheck {
    match answer {
        Ok(r) if r.status == 200 && r.body.trim() == "Microsoft Connect Test" => {
            NetworkCheck::Online
        }
        Ok(_) => NetworkCheck::Portal,
        Err(_) => NetworkCheck::Offline,
    }
}

pub fn check_network() -> NetworkCheck {
    classify(&request("GET", CHECK_URL, None, Duration::from_secs(6)))
}

/// Satmux can't connect here: the internet works, no login page, and no relay answered on any of
/// its ports.
pub fn cant_connect(relay_answered: bool, check: NetworkCheck) -> bool {
    !relay_answered && check == NetworkCheck::Online
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn urls() {
        assert_eq!(
            split_url("http://192.0.2.1:8445/").unwrap(),
            ("192.0.2.1:8445".into(), "/".into())
        );
        assert_eq!(
            split_url("http://www.example.com/a?b").unwrap(),
            ("www.example.com:80".into(), "/a?b".into())
        );
        assert_eq!(
            with_path("http://192.0.2.1:8445/stats", "/vpn.json").unwrap(),
            "http://192.0.2.1:8445/vpn.json"
        );
        assert!(split_url("https://example.com/").is_none());
        assert!(split_url("http:///x").is_none());
    }

    #[test]
    fn answers() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA").unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "ok"));
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, "abcde");
        assert_eq!(
            parse_response(b"HTTP/1.0 404 Not Found\r\n\r\n")
                .unwrap()
                .status,
            404
        );
        assert!(parse_response(b"garbage").is_none());
    }

    #[test]
    fn network_check() {
        let ok = |status, body: &str| {
            Ok(Response {
                status,
                body: body.into(),
            })
        };
        assert_eq!(
            classify(&ok(200, "Microsoft Connect Test")),
            NetworkCheck::Online
        );
        assert_eq!(
            classify(&ok(200, "<html>Sign in</html>")),
            NetworkCheck::Portal
        );
        assert_eq!(classify(&ok(302, "")), NetworkCheck::Portal);
        assert_eq!(classify(&Err("timeout".into())), NetworkCheck::Offline);
        assert!(cant_connect(false, NetworkCheck::Online));
        assert!(!cant_connect(false, NetworkCheck::Portal));
        assert!(!cant_connect(true, NetworkCheck::Online));
    }

    #[test]
    fn a_real_round_trip() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{\"a\"")
                .unwrap();
            req
        });
        let r = request(
            "POST",
            &format!("http://127.0.0.1:{port}/vpn/select"),
            Some("{}"),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "{\"a\""));
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /vpn/select HTTP/1.1\r\n"));
        assert!(req.contains("Content-Length: 2\r\n"));
        assert!(req.ends_with("\r\n\r\n{}"));
    }
}
