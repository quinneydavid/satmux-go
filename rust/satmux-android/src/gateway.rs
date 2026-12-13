//! One HTTP request to the relay's tunnel gateway (`stats_url`, e.g. `http://192.0.2.1:8445/`)
//! from inside the tunnel. The app is outside its own VPN (its carriers must not loop), so it can't
//! open a socket into the tunnel; instead this speaks just enough TCP over raw IPv4 packets: the
//! packets go to the relay like the device's own, and the answers are taken out of the stream to
//! the TUN before the system sees them. One short request, one short answer (`/vpn.json`,
//! `/vpn/select`, `regions.json`): lost segments are sent again every second, segments that arrive
//! out of order are dropped and asked for again.

use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const FIN: u8 = 0x01;
const MSS: usize = 1200;
const RESEND: Duration = Duration::from_millis(1000);

/// Where the answers to one request come from: the gateway's address and port, to our port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub local: Ipv4Addr,
    pub local_port: u16,
    pub remote: Ipv4Addr,
    pub remote_port: u16,
}

impl Flow {
    /// True for a TCP packet from the gateway to this flow.
    pub fn matches(&self, pkt: &[u8]) -> bool {
        match Segment::parse(pkt) {
            Some(s) => {
                s.src == self.remote
                    && s.dst == self.local
                    && s.src_port == self.remote_port
                    && s.dst_port == self.local_port
            }
            None => false,
        }
    }
}

/// A parsed TCP segment (IPv4 only).
#[derive(Debug)]
pub struct Segment<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    pub fn parse(pkt: &'a [u8]) -> Option<Self> {
        if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
        if ihl < 20 || total < ihl + 20 {
            return None;
        }
        let t = &pkt[ihl..total];
        let off = ((t[12] >> 4) as usize) * 4;
        if off < 20 || off > t.len() {
            return None;
        }
        Some(Segment {
            src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            src_port: u16::from_be_bytes([t[0], t[1]]),
            dst_port: u16::from_be_bytes([t[2], t[3]]),
            seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
            ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
            flags: t[13],
            payload: &t[off..],
        })
    }
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in part.iter() {
            match odd.take() {
                Some(hi) => sum += u16::from_be_bytes([hi, b]) as u32,
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u16::from_be_bytes([hi, 0]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4 TCP packet of the flow, from us to the gateway.
pub fn packet(flow: &Flow, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let opts: &[u8] = if flags & SYN != 0 {
        &[2, 4, (MSS >> 8) as u8, (MSS & 0xff) as u8] // MSS
    } else {
        &[]
    };
    let tcp_len = 20 + opts.len() + payload.len();
    let total = 20 + tcp_len;
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
    p.extend_from_slice(&flow.local.octets());
    p.extend_from_slice(&flow.remote.octets());
    let ip_sum = checksum(&[&p[..20]]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let t0 = p.len();
    p.extend_from_slice(&flow.local_port.to_be_bytes());
    p.extend_from_slice(&flow.remote_port.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ack.to_be_bytes());
    p.push((((20 + opts.len()) / 4) as u8) << 4);
    p.push(flags);
    p.extend_from_slice(&65535u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(opts);
    p.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(&flow.local.octets());
    pseudo.extend_from_slice(&flow.remote.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    let sum = checksum(&[&pseudo, &p[t0..]]);
    p[t0 + 16..t0 + 18].copy_from_slice(&sum.to_be_bytes());
    p
}

/// A number that differs per request (ports and sequence numbers).
pub fn noise() -> u32 {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let x = (n as u64) ^ ((std::process::id() as u64) << 32);
    let x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x >> 32) as u32 ^ x as u32
}

/// Sends `request` (a whole HTTP request) on `flow` and returns everything the gateway sent back
/// until it closed, or until `complete` says the answer is all there.
pub fn exchange(
    flow: &Flow,
    request: &[u8],
    send: &dyn Fn(Vec<u8>),
    recv: &Receiver<Vec<u8>>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let isn = noise();
    let mut snd_una = isn; // oldest unacknowledged
    let data_start = isn.wrapping_add(1);
    let mut rcv_nxt: Option<u32> = None;
    let mut answer: Vec<u8> = Vec::new();
    let mut last_sent = Instant::now() - RESEND;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("timed out".into());
        }
        if now.duration_since(last_sent) >= RESEND {
            last_sent = now;
            match rcv_nxt {
                None => send(packet(flow, isn, 0, SYN, &[])),
                Some(ack) => {
                    // everything not yet acknowledged, in segments
                    let acked = snd_una.wrapping_sub(data_start) as usize;
                    let mut at = acked.min(request.len());
                    while at < request.len() {
                        let end = (at + MSS).min(request.len());
                        let seq = data_start.wrapping_add(at as u32);
                        send(packet(flow, seq, ack, ACK | PSH, &request[at..end]));
                        at = end;
                    }
                    if at == request.len() && acked >= request.len() {
                        send(packet(
                            flow,
                            data_start.wrapping_add(request.len() as u32),
                            ack,
                            ACK,
                            &[],
                        ));
                    }
                }
            }
        }
        let wait = RESEND
            .saturating_sub(now.duration_since(last_sent))
            .min(deadline.saturating_duration_since(now))
            .max(Duration::from_millis(1));
        let pkt = match recv.recv_timeout(wait) {
            Ok(p) => p,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Err("stopped".into()),
        };
        let Some(seg) = Segment::parse(&pkt) else {
            continue;
        };
        if seg.flags & RST != 0 {
            return Err("refused".into());
        }
        let our_end = data_start.wrapping_add(request.len() as u32);
        match rcv_nxt {
            None => {
                if seg.flags & (SYN | ACK) == SYN | ACK && seg.ack == data_start {
                    let ack = seg.seq.wrapping_add(1);
                    rcv_nxt = Some(ack);
                    snd_una = data_start;
                    last_sent = Instant::now() - RESEND; // send the request now
                }
                continue;
            }
            Some(expected) => {
                if seg.flags & ACK != 0 {
                    let ahead = seg.ack.wrapping_sub(snd_una);
                    if ahead > 0 && ahead <= our_end.wrapping_sub(snd_una) {
                        snd_una = seg.ack;
                    }
                }
                if seg.flags & SYN != 0 {
                    // our ACK of the SYN-ACK was lost: say it again
                    send(packet(flow, snd_una, expected, ACK, &[]));
                    continue;
                }
                let mut next = expected;
                if seg.seq == expected {
                    answer.extend_from_slice(seg.payload);
                    next = expected.wrapping_add(seg.payload.len() as u32);
                    if seg.flags & FIN != 0 {
                        next = next.wrapping_add(1);
                        send(packet(flow, our_end, next, ACK | FIN, &[]));
                        return Ok(answer);
                    }
                }
                rcv_nxt = Some(next);
                if !seg.payload.is_empty() || seg.flags & FIN != 0 {
                    send(packet(flow, our_end, next, ACK, &[]));
                }
                if complete(&answer) {
                    send(packet(flow, our_end, next, ACK | FIN, &[]));
                    send(packet(flow, our_end.wrapping_add(1), next, RST | ACK, &[]));
                    return Ok(answer);
                }
            }
        }
    }
}

/// The HTTP answer is complete: headers and Content-Length bytes, or the last chunk.
pub fn complete(answer: &[u8]) -> bool {
    let Some(head_end) = find(answer, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&answer[..head_end]).to_ascii_lowercase();
    let body = &answer[head_end + 4..];
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("content-length:") {
            return v.trim().parse::<usize>().is_ok_and(|n| body.len() >= n);
        }
        if line.starts_with("transfer-encoding:") && line.contains("chunked") {
            return find(body, b"0\r\n\r\n")
                .is_some_and(|i| i == 0 || body[..i].ends_with(b"\r\n"));
        }
    }
    head.starts_with("http/1.1 204") || head.starts_with("http/1.1 304")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// (status, body) of an HTTP/1.x answer; the body de-chunked.
pub fn parse_response(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let head_end = find(answer, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&answer[..head_end]).into_owned();
    let status: u16 = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let mut body = answer[head_end + 4..].to_vec();
    let lower = head.to_ascii_lowercase();
    if lower.contains("transfer-encoding:") && lower.contains("chunked") {
        let mut out = Vec::new();
        let mut rest = &body[..];
        while let Some(eol) = find(rest, b"\r\n") {
            let size_text = String::from_utf8_lossy(&rest[..eol]);
            let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
            rest = &rest[eol + 2..];
            if size == 0 || rest.len() < size {
                break;
            }
            out.extend_from_slice(&rest[..size]);
            rest = rest.get(size + 2..).unwrap_or(&[]);
        }
        body = out;
    } else if let Some(n) = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        body.truncate(n);
    }
    Some((status, body))
}

/// "http://192.0.2.1:8445/" + path -> (address, port, path).
pub fn target(stats_url: &str, path: &str) -> Option<(Ipv4Addr, u16, String)> {
    let rest = stats_url.strip_prefix("http://")?;
    let (hostport, base) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (hostport, 80),
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        let mut b = base.to_string();
        if !b.ends_with('/') {
            b.push('/');
        }
        b + path
    };
    Some((ip, port, full))
}

/// The request bytes.
pub fn request(method: &str, host: &str, path: &str, body: Option<&str>) -> Vec<u8> {
    let mut r = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n");
    if let Some(b) = body {
        r += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        );
    } else {
        r += "\r\n";
    }
    r.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    fn flow() -> Flow {
        Flow {
            local: Ipv4Addr::new(192, 0, 2, 5),
            local_port: 40000,
            remote: Ipv4Addr::new(192, 0, 2, 1),
            remote_port: 8445,
        }
    }

    /// The same packet, as the gateway would send it.
    fn reply(f: &Flow, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let back = Flow {
            local: f.remote,
            local_port: f.remote_port,
            remote: f.local,
            remote_port: f.local_port,
        };
        packet(&back, seq, ack, flags, payload)
    }

    #[test]
    fn checksums_verify() {
        let p = packet(&flow(), 7, 9, ACK | PSH, b"hello");
        assert_eq!(checksum(&[&p[..20]]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&p[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((p.len() - 20) as u16).to_be_bytes());
        assert_eq!(checksum(&[&pseudo, &p[20..]]), 0);
        let s = Segment::parse(&p).unwrap();
        assert_eq!((s.seq, s.ack, s.payload), (7, 9, &b"hello"[..]));
        assert!(!flow().matches(&p));
        assert!(flow().matches(&reply(&flow(), 1, 2, ACK, b"")));
    }

    #[test]
    fn answers_and_targets() {
        let a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert!(complete(a));
        assert!(!complete(&a[..a.len() - 1]));
        assert_eq!(parse_response(a), Some((200, b"{}".to_vec())));
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(complete(c));
        assert_eq!(parse_response(c), Some((200, b"{}".to_vec())));
        assert_eq!(
            parse_response(b"HTTP/1.0 404 Not Found\r\n\r\n").unwrap().0,
            404
        );
        assert_eq!(
            target("http://192.0.2.1:8445/", "vpn.json"),
            Some((Ipv4Addr::new(192, 0, 2, 1), 8445, "/vpn.json".into()))
        );
        assert_eq!(
            target("http://192.0.2.1:8445/s/", "/vpn/select").unwrap().2,
            "/vpn/select"
        );
        assert_eq!(
            target("http://192.0.2.1/s", "regions.json").unwrap().2,
            "/s/regions.json"
        );
        assert!(target("https://relay.example/", "x").is_none());
    }

    /// A gateway that drops the first SYN and the first data segment, then answers in two segments
    /// sent out of order.
    #[test]
    fn exchange_survives_loss_and_reordering() {
        let f = flow();
        let (to_client, from_gateway) = mpsc::channel::<Vec<u8>>();
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let log = sent.clone();
        let state = Arc::new(Mutex::new((0u32, 0u32, false))); // syns seen, data seen, answered
        let tx = to_client.clone();
        let send = move |p: Vec<u8>| {
            log.lock().unwrap().push(p.clone());
            let s = Segment::parse(&p).unwrap();
            let mut st = state.lock().unwrap();
            let server_isn = 5000u32;
            if s.flags & SYN != 0 {
                st.0 += 1;
                if st.0 >= 2 {
                    tx.send(reply(&f, server_isn, s.seq + 1, SYN | ACK, b""))
                        .unwrap();
                }
                return;
            }
            if !s.payload.is_empty() {
                st.1 += 1;
                if st.1 < 2 || st.2 {
                    return;
                }
                st.2 = true;
                let body = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"vpns\":[]}";
                let ack = s.seq + s.payload.len() as u32;
                let (a, b) = body.split_at(20);
                let first = server_isn + 1;
                tx.send(reply(&f, first + 20, ack, ACK | PSH, b)).unwrap(); // early: dropped
                tx.send(reply(&f, first, ack, ACK, a)).unwrap();
                tx.send(reply(&f, first + 20, ack, ACK | PSH, b)).unwrap(); // again
            }
        };
        let req = request("GET", "192.0.2.1:8445", "/vpn.json", None);
        let got = exchange(&f, &req, &send, &from_gateway, Duration::from_secs(10)).unwrap();
        assert_eq!(parse_response(&got), Some((200, b"{\"vpns\":[]}".to_vec())));
        assert!(sent.lock().unwrap().len() >= 4);
    }

    #[test]
    fn exchange_reports_refusal_and_timeout() {
        let f = flow();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let send = move |p: Vec<u8>| {
            let s = Segment::parse(&p).unwrap();
            tx.send(reply(&f, 0, s.seq + 1, RST | ACK, b"")).unwrap();
        };
        let req = request("GET", "h", "/", None);
        assert_eq!(
            exchange(&f, &req, &send, &rx, Duration::from_secs(3)),
            Err("refused".into())
        );
        let (_tx2, rx2) = mpsc::channel::<Vec<u8>>();
        let quiet = |_: Vec<u8>| {};
        assert_eq!(
            exchange(&f, &req, &quiet, &rx2, Duration::from_millis(300)),
            Err("timed out".into())
        );
    }
}
