//! The bits of IPv4, UDP and DNS the VPNs on this device need: addresses, readdressing a packet
//! (checksums fixed up), UDP datagrams to and from Satmux's tunnel, and a DNS question's name.

use std::net::Ipv4Addr;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// An IPv4 packet's addresses and protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    /// Header length in bytes.
    pub ihl: usize,
    /// Not the first fragment (no transport header).
    pub later_fragment: bool,
}

impl Header {
    pub fn parse(p: &[u8]) -> Option<Self> {
        if p.len() < 20 || p[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((p[0] & 0x0f) as usize) * 4;
        if ihl < 20 || p.len() < ihl {
            return None;
        }
        Some(Self {
            src: Ipv4Addr::new(p[12], p[13], p[14], p[15]),
            dst: Ipv4Addr::new(p[16], p[17], p[18], p[19]),
            proto: p[9],
            ihl,
            later_fragment: u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0,
        })
    }
}

/// The destination of an IPv4 packet.
pub fn destination(p: &[u8]) -> Option<Ipv4Addr> {
    Header::parse(p).map(|h| h.dst)
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// RFC 1624: the checksum at `at` after the 16-bit words `old` became `new`.
fn adjust(p: &mut [u8], at: usize, old: [u8; 4], new: [u8; 4]) {
    let hc = u16::from_be_bytes([p[at], p[at + 1]]);
    let mut sum = (!hc) as u32;
    for i in [0, 2] {
        sum += (!u16::from_be_bytes([old[i], old[i + 1]])) as u32;
        sum += u16::from_be_bytes([new[i], new[i + 1]]) as u32;
    }
    let v = !fold(sum);
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

/// Readdresses an IPv4 packet in place (source and/or destination), fixing the IP checksum and the
/// TCP or UDP checksum (their pseudo-header holds the addresses).
pub fn readdress(p: &mut [u8], src: Option<Ipv4Addr>, dst: Option<Ipv4Addr>) -> bool {
    let Some(h) = Header::parse(p) else {
        return false;
    };
    let transport = match h.proto {
        TCP if !h.later_fragment && p.len() >= h.ihl + 18 => Some(h.ihl + 16),
        UDP if !h.later_fragment && p.len() >= h.ihl + 8 => {
            // checksum 0: none was computed, and none is added
            (p[h.ihl + 6] != 0 || p[h.ihl + 7] != 0).then_some(h.ihl + 6)
        }
        _ => None,
    };
    for (new, at) in [(src, 12usize), (dst, 16usize)] {
        let Some(new) = new else { continue };
        let old: [u8; 4] = p[at..at + 4].try_into().unwrap();
        let new = new.octets();
        if old == new {
            continue;
        }
        p[at..at + 4].copy_from_slice(&new);
        adjust(p, 10, old, new);
        if let Some(t) = transport {
            adjust(p, t, old, new);
            if h.proto == UDP && p[t] == 0 && p[t + 1] == 0 {
                p[t..t + 2].copy_from_slice(&[0xff, 0xff]);
            }
        }
    }
    true
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        // each part but the last has an even length
        for c in part.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
    }
    !fold(sum)
}

/// An IPv4 UDP packet with checksums.
pub fn udp_packet(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, UDP, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let ip_sum = checksum(&[&p[..20]]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = UDP;
    pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let mut sum = checksum(&[&pseudo, &p[20..]]);
    if sum == 0 {
        sum = 0xffff;
    }
    p[26..28].copy_from_slice(&sum.to_be_bytes());
    p
}

/// A UDP datagram inside an IPv4 packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
    pub payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub fn parse(p: &'a [u8]) -> Option<Self> {
        let h = Header::parse(p)?;
        if h.proto != UDP || h.later_fragment || p.len() < h.ihl + 8 {
            return None;
        }
        let total = (u16::from_be_bytes([p[2], p[3]]) as usize).min(p.len());
        let u = &p[h.ihl..total.max(h.ihl + 8)];
        let len = (u16::from_be_bytes([u[4], u[5]]) as usize).clamp(8, u.len());
        Some(Self {
            src: h.src,
            sport: u16::from_be_bytes([u[0], u[1]]),
            dst: h.dst,
            dport: u16::from_be_bytes([u[2], u[3]]),
            payload: &u[8..len],
        })
    }
}

/// A DNS message's id.
pub fn dns_id(msg: &[u8]) -> Option<u16> {
    (msg.len() >= 12).then(|| u16::from_be_bytes([msg[0], msg[1]]))
}

/// The name a DNS query asks about ("host.corp.example"); None for answers and odd messages.
pub fn dns_query_name(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut at = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(at)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // no compression in a question
        }
        let label = msg.get(at + 1..at + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
    Some(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(p: &[u8]) -> bool {
        let h = Header::parse(p).unwrap();
        if checksum(&[&p[..h.ihl]]) != 0 {
            return false;
        }
        let t = &p[h.ihl..];
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&p[12..16]);
        pseudo[4..8].copy_from_slice(&p[16..20]);
        pseudo[9] = h.proto;
        pseudo[10..12].copy_from_slice(&(t.len() as u16).to_be_bytes());
        checksum(&[&pseudo, t]) == 0
    }

    #[test]
    fn udp_round_trip_and_readdress() {
        let a = Ipv4Addr::new(192, 0, 2, 7);
        let b = Ipv4Addr::new(198, 51, 100, 9);
        let c = Ipv4Addr::new(203, 0, 113, 200);
        let mut p = udp_packet(a, 5353, b, 53, b"question");
        assert!(valid(&p));
        let d = Datagram::parse(&p).unwrap();
        assert_eq!(
            (d.src, d.sport, d.dst, d.dport, d.payload),
            (a, 5353, b, 53, &b"question"[..])
        );
        assert!(readdress(&mut p, Some(c), None));
        assert!(valid(&p));
        assert_eq!(Header::parse(&p).unwrap().src, c);
        assert!(readdress(&mut p, None, Some(a)));
        assert!(valid(&p));
        assert_eq!(destination(&p), Some(a));
    }

    #[test]
    fn readdress_tcp_keeps_checksums() {
        // a TCP SYN built by hand, checksum computed here
        let src = Ipv4Addr::new(192, 0, 2, 7);
        let dst = Ipv4Addr::new(198, 51, 100, 9);
        let mut p = vec![0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, TCP, 0, 0];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        let s = checksum(&[&p[..20]]);
        p[10..12].copy_from_slice(&s.to_be_bytes());
        let mut tcp = vec![
            0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        tcp.extend_from_slice(&[2, 4, 5, 0xb4]);
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&src.octets());
        pseudo[4..8].copy_from_slice(&dst.octets());
        pseudo[9] = TCP;
        pseudo[10..12].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        let s = checksum(&[&pseudo, &tcp]);
        tcp[16..18].copy_from_slice(&s.to_be_bytes());
        p.extend_from_slice(&tcp);
        assert!(valid(&p));
        readdress(
            &mut p,
            Some(Ipv4Addr::new(10, 9, 8, 7)),
            Some(Ipv4Addr::new(203, 0, 113, 1)),
        );
        assert!(valid(&p));
    }

    #[test]
    fn dns_names() {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["NAS", "corp", "example"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(dns_query_name(&q).as_deref(), Some("nas.corp.example"));
        assert_eq!(dns_id(&q), Some(0x1234));
        q[2] |= 0x80; // an answer
        assert_eq!(dns_query_name(&q), None);
        assert_eq!(dns_query_name(&[0; 5]), None);
    }
}
