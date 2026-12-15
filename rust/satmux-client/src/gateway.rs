//! A VPN on the server as this client's exit (docs/PROTOCOL.md 3.5): `POST /vpn/select
//! {"exit": "<id>"}` on the server's tunnel gateway (`stats_url`, port 8445), sent through the TUN
//! device so the gateway knows the device by its tunnel address. Sent when the device comes up (a
//! new session or carriers back) or gets a new address, again every few minutes, and every few
//! seconds until the server answers.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use serde_json::{json, Value};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::log;

pub const PORT: u16 = 8445;
const TIMEOUT: Duration = Duration::from_secs(8);
const RETRY: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(10)
};
const REFRESH: Duration = Duration::from_secs(300);
const MAX_ANSWER: usize = 65536;

/// The gateway's address from a TUN_CONFIG: its `stats_url` (http://192.0.2.1:8445/), else its
/// `gateway` on port 8445.
pub fn target(cfg: &Value) -> Option<SocketAddr> {
    if let Some(url) = cfg["stats_url"].as_str() {
        let hostport = url.strip_prefix("http://")?.split('/').next()?;
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (hostport, 80),
        };
        let ip: Ipv4Addr = host.parse().ok()?;
        return Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
    }
    let ip: Ipv4Addr = cfg["gateway"].as_str()?.parse().ok()?;
    Some(SocketAddr::V4(SocketAddrV4::new(ip, PORT)))
}

/// What an answer to `POST /vpn/select` means.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// The server took the choice.
    Chosen,
    /// 404: a server without VPNs (an older relay).
    Unsupported,
    /// 400: an unknown VPN, or one that is not an exit.
    Refused(String),
    /// No answer, or an answer that says nothing yet: send it again soon.
    Retry(String),
}

pub fn outcome(status: u16, body: &str, id: &str) -> Outcome {
    let doc: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match status {
        200 if doc["exit"].as_str() == Some(id) => Outcome::Chosen,
        200 => Outcome::Retry("not chosen".into()),
        404 => Outcome::Unsupported,
        400 => Outcome::Refused(doc["error"].as_str().unwrap_or("refused").to_string()),
        s => Outcome::Retry(format!("HTTP {s}")),
    }
}

/// One HTTP request, from `device` when given (SO_BINDTODEVICE: the TUN device), answered with
/// (status, body).
pub fn post(
    to: SocketAddr,
    device: Option<&str>,
    path: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    if let Some(dev) = device {
        s.bind_device(Some(dev.as_bytes()))?;
    }
    s.connect_timeout(&SockAddr::from(to), TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let mut s = std::net::TcpStream::from(s);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {to}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes())?;
    let mut answer = Vec::new();
    s.take(MAX_ANSWER as u64).read_to_end(&mut answer)?;
    parse_answer(&answer)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "not an HTTP answer"))
}

/// "HTTP/1.1 200 OK\r\n...\r\n\r\n<body>" -> (200, body).
pub fn parse_answer(a: &[u8]) -> Option<(u16, String)> {
    let text = String::from_utf8_lossy(a);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

/// Sends the choice on its own thread; `send` names the gateway to send it to now.
pub struct Selector {
    tx: mpsc::Sender<SocketAddr>,
}

impl Selector {
    pub fn start(id: String, device: Option<String>) -> Result<Selector, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("satmux-vpn".into())
            .spawn(move || run(&id, device.as_deref(), &rx))
            .map_err(|e| e.to_string())?;
        Ok(Selector { tx })
    }

    pub fn send(&self, to: SocketAddr) {
        let _ = self.tx.send(to);
    }
}

fn run(id: &str, device: Option<&str>, rx: &mpsc::Receiver<SocketAddr>) {
    let body = json!({ "exit": id }).to_string();
    let mut to: Option<SocketAddr> = None;
    let mut wait: Option<Duration> = None;
    let mut last = String::new();
    loop {
        let got = match wait {
            None => match rx.recv() {
                Ok(a) => Some(a),
                Err(_) => return,
            },
            Some(d) => match rx.recv_timeout(d) {
                Ok(a) => Some(a),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            },
        };
        to = got.or(to);
        while let Ok(a) = rx.try_recv() {
            to = Some(a);
        }
        let Some(addr) = to else { continue };
        let out = match post(addr, device, "/vpn/select", &body) {
            Ok((status, answer)) => outcome(status, &answer, id),
            Err(e) => Outcome::Retry(e.to_string()),
        };
        let (msg, next) = match out {
            Outcome::Chosen => (format!("vpn: {id} is the exit"), REFRESH),
            Outcome::Unsupported => ("vpn: the server has no VPNs".to_string(), REFRESH),
            Outcome::Refused(e) => (format!("vpn: {id} refused: {e}"), REFRESH),
            Outcome::Retry(e) => (format!("vpn: {id}: {e}; trying again"), RETRY),
        };
        if msg != last {
            log(&msg);
            last = msg;
        }
        wait = Some(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn gateway_from_the_tunnel_config() {
        let t = |v: Value| target(&v).map(|a| a.to_string());
        assert_eq!(
            t(json!({"stats_url": "http://192.0.2.1:8445/", "gateway": "192.0.2.9"})),
            Some("192.0.2.1:8445".into())
        );
        assert_eq!(
            t(json!({"stats_url": "http://192.0.2.1/"})),
            Some("192.0.2.1:80".into())
        );
        assert_eq!(
            t(json!({"gateway": "192.0.2.1"})),
            Some("192.0.2.1:8445".into())
        );
        assert_eq!(t(json!({"stats_url": "https://192.0.2.1:8445/"})), None);
        assert_eq!(t(json!({"ipv4": "192.0.2.2"})), None);
    }

    #[test]
    fn answers() {
        let id = "7c2e9a41";
        let doc = json!({"vpns": [], "exit": id, "on": []}).to_string();
        assert_eq!(outcome(200, &doc, id), Outcome::Chosen);
        assert_eq!(
            outcome(200, r#"{"exit": null}"#, id),
            Outcome::Retry("not chosen".into())
        );
        assert_eq!(outcome(404, "", id), Outcome::Unsupported);
        assert_eq!(
            outcome(400, r#"{"error": "unknown VPN"}"#, id),
            Outcome::Refused("unknown VPN".into())
        );
        assert_eq!(outcome(403, "", id), Outcome::Retry("HTTP 403".into()));
        assert_eq!(
            parse_answer(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
            Some((200, "{}".into()))
        );
        assert_eq!(parse_answer(b"garbage"), None);
    }

    /// A gateway that answers each request with `status` and `body`, handing over what it got.
    fn gateway(answers: Vec<(u16, String)>) -> (SocketAddr, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (mut c, _) = l.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                // the request ends with its body (Content-Length)
                loop {
                    let n = c.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let t = String::from_utf8_lossy(&got).to_string();
                    if let Some((head, b)) = t.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        if b.len() >= len || n == 0 {
                            break;
                        }
                    }
                }
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
                tx.send(String::from_utf8_lossy(&got).to_string()).unwrap();
            }
        });
        (addr, rx)
    }

    #[test]
    fn post_sends_json_and_reads_the_answer() {
        let (addr, got) = gateway(vec![(200, r#"{"exit": "abc"}"#.into())]);
        let (status, body) = post(addr, None, "/vpn/select", r#"{"exit": "abc"}"#).unwrap();
        assert_eq!((status, body.as_str()), (200, r#"{"exit": "abc"}"#));
        let req = got.recv().unwrap();
        assert!(req.starts_with("POST /vpn/select HTTP/1.1\r\n"));
        assert!(req.ends_with("\r\n\r\n{\"exit\": \"abc\"}"), "{req}");
    }

    #[test]
    fn selector_sends_again_until_the_server_takes_it() {
        let (addr, got) = gateway(vec![
            (503, String::new()),
            (200, r#"{"exit": "abc"}"#.into()),
            (200, r#"{"exit": "abc"}"#.into()),
        ]);
        let sel = Selector::start("abc".into(), None).unwrap();
        sel.send(addr);
        let first = got.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.ends_with(r#"{"exit":"abc"}"#), "{first}");
        // 503: again after RETRY
        let again = got.recv_timeout(RETRY + Duration::from_secs(5)).unwrap();
        assert!(again.contains("/vpn/select"));
        // a new session: sent at once
        sel.send(addr);
        assert!(got.recv_timeout(Duration::from_secs(5)).is_ok());
    }
}
