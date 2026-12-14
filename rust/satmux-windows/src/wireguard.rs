//! A WireGuard or AmneziaWG client config as it runs (keys, endpoint, addresses), and AmneziaWG's
//! obfuscation around the WireGuard messages: junk and signature packets before each handshake,
//! random padding in front of each message, and its own message type values.

use std::net::Ipv4Addr;

use base64::Engine as _;

use crate::settings::ipv4_prefix;

/// What a VPN needs to run, from its `.conf` (the first `[Peer]` only).
#[derive(Clone, PartialEq, Eq)]
pub struct RunConfig {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    /// The IPv4 `Address` entries.
    pub addresses: Vec<(Ipv4Addr, u8)>,
    /// `DNS` entries that are IPv4 addresses.
    pub dns: Vec<Ipv4Addr>,
    /// `DNS` entries that are names: the domains its resolvers answer (wg-quick's search domains).
    pub domains: Vec<String>,
    pub mtu: Option<u32>,
    pub keepalive: Option<u16>,
    /// The IPv4 AllowedIPs.
    pub allowed: Vec<(u32, u8)>,
    pub obfuscation: Obfuscation,
}

impl std::fmt::Debug for RunConfig {
    // keys stay out of logs
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunConfig")
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("addresses", &self.addresses)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

fn key(v: &str) -> Option<[u8; 32]> {
    base64::engine::general_purpose::STANDARD
        .decode(v.trim())
        .ok()?
        .try_into()
        .ok()
}

/// "host:port" or "[v6]:port".
fn endpoint(v: &str) -> Option<(String, u16)> {
    let v = v.trim();
    let (host, port) = if let Some(rest) = v.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        v.rsplit_once(':')?
    };
    Some((host.to_string(), port.parse().ok().filter(|p| *p != 0)?))
}

impl RunConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || "Not a WireGuard configuration.".to_string();
        let (mut section, mut peers) = (String::new(), 0);
        let (mut private, mut public, mut psk, mut ep) = (None, None, None, None);
        let mut c = RunConfig {
            private_key: [0; 32],
            public_key: [0; 32],
            preshared_key: None,
            endpoint_host: String::new(),
            endpoint_port: 0,
            addresses: vec![],
            dns: vec![],
            domains: vec![],
            mtu: None,
            keepalive: None,
            allowed: vec![],
            obfuscation: Obfuscation::default(),
        };
        for raw in text.lines() {
            // `#` starts a comment; I1..I5 hold `<b 0x..>` tags, which never contain one
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') {
                section = line
                    .trim_matches(|ch| ch == '[' || ch == ']' || ch == ' ')
                    .to_lowercase();
                if section == "peer" {
                    peers += 1;
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim().to_lowercase(), v.trim());
            let list = || v.split(',').map(str::trim).filter(|x| !x.is_empty());
            match (section.as_str(), k.as_str()) {
                ("interface", "privatekey") => private = key(v),
                ("interface", "address") => c.addresses.extend(list().filter_map(|a| {
                    let (ip, len) = a.split_once('/').unwrap_or((a, "32"));
                    Some((ip.parse().ok()?, len.parse().ok().filter(|l| *l <= 32)?))
                })),
                ("interface", "dns") => {
                    for d in list() {
                        match d.parse::<std::net::IpAddr>() {
                            Ok(std::net::IpAddr::V4(a)) => c.dns.push(a),
                            Ok(_) => {}
                            Err(_) => c.domains.push(d.trim_matches('.').to_lowercase()),
                        }
                    }
                }
                ("interface", "mtu") => c.mtu = v.parse().ok().filter(|m| (576..=9000).contains(m)),
                ("interface", k) => c.obfuscation.set(k, v),
                ("peer", _) if peers > 1 => {}
                ("peer", "publickey") => public = key(v),
                ("peer", "presharedkey") => psk = key(v),
                ("peer", "endpoint") => ep = endpoint(v),
                ("peer", "persistentkeepalive") => c.keepalive = v.parse().ok().filter(|k| *k > 0),
                ("peer", "allowedips") => c.allowed.extend(list().filter_map(ipv4_prefix)),
                _ => {}
            }
        }
        c.private_key = private.ok_or_else(bad)?;
        c.public_key = public.ok_or_else(bad)?;
        c.preshared_key = psk;
        let (host, port) = ep.ok_or("This VPN has no server.")?;
        c.endpoint_host = host;
        c.endpoint_port = port;
        c.obfuscation.settle();
        Ok(c)
    }

    /// The address the VPN's server knows this PC by.
    pub fn own_address(&self) -> Option<Ipv4Addr> {
        self.addresses.first().map(|(a, _)| *a)
    }

    /// The tunnel MTU: the config's, else WireGuard's usual 1420.
    pub fn mtu(&self) -> u32 {
        self.mtu.unwrap_or(1420)
    }
}

/// AmneziaWG's settings; the defaults are plain WireGuard (no junk, no padding, types 1 to 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obfuscation {
    /// Junk packets before each handshake, each `jmin..=jmax` random bytes.
    pub jc: u8,
    pub jmin: u16,
    pub jmax: u16,
    /// Random bytes in front of the handshake initiation, response, cookie reply and data.
    pub s: [u16; 4],
    /// The message type values (H1..H4); a range picks a new one for each message.
    pub h: [(u32, u32); 4],
    /// Signature packets (I1..I5) sent before the junk, as tags: `<b 0x..>` bytes, `<r n>` random
    /// bytes, `<rc n>` random letters, `<rd n>` random digits, `<c>` a counter, `<t>` the time.
    pub i: [Option<String>; 5],
}

impl Default for Obfuscation {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s: [0; 4],
            h: [(1, 1), (2, 2), (3, 3), (4, 4)],
            i: Default::default(),
        }
    }
}

/// The plain WireGuard message sizes: initiation, response, cookie reply, and the smallest data.
const SIZES: [usize; 4] = [148, 92, 64, 32];
const MAX_PADDING: u16 = 1280;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let _ = getrandom::getrandom(&mut b);
    b
}

fn random_u32() -> u32 {
    let b = random_bytes(4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn pick(lo: u32, hi: u32) -> u32 {
    if hi <= lo {
        lo
    } else {
        lo + random_u32() % (hi - lo).saturating_add(1).max(1)
    }
}

impl Obfuscation {
    fn set(&mut self, k: &str, v: &str) {
        let n = || v.parse::<u32>().ok();
        let range = || match v.split_once('-') {
            Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
            None => n().map(|x| (x, x)),
        };
        match k {
            "jc" => self.jc = n().unwrap_or(0).min(128) as u8,
            "jmin" => self.jmin = n().unwrap_or(0).min(MAX_PADDING as u32) as u16,
            "jmax" => self.jmax = n().unwrap_or(0).min(MAX_PADDING as u32) as u16,
            "s1" | "s2" | "s3" | "s4" => {
                let i = (k.as_bytes()[1] - b'1') as usize;
                self.s[i] = n().unwrap_or(0).min(MAX_PADDING as u32) as u16;
            }
            "h1" | "h2" | "h3" | "h4" => {
                let i = (k.as_bytes()[1] - b'1') as usize;
                if let Some((a, b)) = range() {
                    self.h[i] = (a.min(b), a.max(b));
                }
            }
            "i1" | "i2" | "i3" | "i4" | "i5" => {
                let i = (k.as_bytes()[1] - b'1') as usize;
                self.i[i] = Some(v.to_string()).filter(|s| !s.is_empty());
            }
            _ => {}
        }
    }

    fn settle(&mut self) {
        if self.jmax < self.jmin {
            self.jmax = self.jmin;
        }
    }

    pub fn is_plain(&self) -> bool {
        self == &Self::default()
    }

    /// A WireGuard message as it goes out: padding, then the message with its type replaced.
    pub fn wrap(&self, msg: &[u8]) -> Vec<u8> {
        if self.is_plain() || msg.len() < 4 {
            return msg.to_vec();
        }
        let t = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
        if !(1..=4).contains(&t) {
            return msg.to_vec();
        }
        let i = t as usize - 1;
        let mut out = random_bytes(self.s[i] as usize);
        out.extend_from_slice(&pick(self.h[i].0, self.h[i].1).to_le_bytes());
        out.extend_from_slice(&msg[4..]);
        out
    }

    fn header_at(&self, d: &[u8], at: usize, i: usize) -> bool {
        let Some(b) = d.get(at..at + 4) else {
            return false;
        };
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        (self.h[i].0..=self.h[i].1).contains(&v)
    }

    /// A datagram from the server as plain WireGuard; None for junk or anything else.
    pub fn unwrap(&self, d: &[u8]) -> Option<Vec<u8>> {
        if self.is_plain() {
            return Some(d.to_vec());
        }
        let found = (0..4).find(|&i| {
            let pad = self.s[i] as usize;
            let size_ok = if i == 3 {
                d.len() >= pad + SIZES[3]
            } else {
                d.len() == pad + SIZES[i]
            };
            size_ok && self.header_at(d, pad, i)
        })?;
        let pad = self.s[found] as usize;
        let mut out = ((found + 1) as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&d[pad + 4..]);
        Some(out)
    }

    /// What goes out before each handshake initiation: the signature packets, then the junk.
    pub fn prelude(&self, counter: u32) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .i
            .iter()
            .flatten()
            .filter_map(|spec| signature(spec, counter))
            .filter(|p| !p.is_empty())
            .collect();
        for _ in 0..self.jc {
            let n = pick(self.jmin as u32, self.jmax as u32) as usize;
            if n > 0 {
                out.push(random_bytes(n));
            }
        }
        out
    }
}

/// One signature packet from its tags; None when a tag is not understood.
pub fn signature(spec: &str, counter: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = spec.trim();
    while !rest.is_empty() {
        let body;
        (body, rest) = rest.strip_prefix('<')?.split_once('>')?;
        rest = rest.trim_start();
        let mut f = body.split_whitespace();
        let tag = f.next()?.to_lowercase();
        let arg = f.next();
        let count = || arg?.parse::<usize>().ok().filter(|n| *n <= 1500);
        match tag.as_str() {
            "b" => {
                let h = arg?.trim_start_matches("0x").trim_start_matches("0X");
                out.extend(hex::decode(h).ok()?);
            }
            "c" => out.extend_from_slice(&counter.to_be_bytes()),
            "t" => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&now.to_be_bytes());
            }
            "r" => out.extend(random_bytes(count()?)),
            "rc" => out.extend(random_bytes(count()?).iter().map(|b| {
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[*b as usize % 52]
            })),
            "rd" => out.extend(random_bytes(count()?).iter().map(|b| b'0' + b % 10)),
            _ => return None,
        }
    }
    (out.len() <= 1500).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(b: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([b; 32])
    }

    fn conf(extra: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 192.0.2.2/32, fd00::2/128\nDNS = 192.0.2.1, corp.example.com, 2001:db8::53\nMTU = 1380\n{extra}\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 198.51.100.0/24, 192.0.2.0/24, fd00::/64\nPersistentKeepalive = 25\n[Peer]\nPublicKey = {}\nAllowedIPs = 203.0.113.0/24\n",
            b64(1),
            b64(2),
            b64(3),
            b64(4)
        )
    }

    #[test]
    fn a_config_as_it_runs() {
        let c = RunConfig::parse(&conf("")).unwrap();
        assert_eq!(c.private_key, [1; 32]);
        assert_eq!(c.public_key, [2; 32]);
        assert_eq!(c.preshared_key, Some([3; 32]));
        assert_eq!(
            (c.endpoint_host.as_str(), c.endpoint_port),
            ("vpn.example.com", 51820)
        );
        assert_eq!(c.own_address(), Some(Ipv4Addr::new(192, 0, 2, 2)));
        assert_eq!(c.dns, vec![Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(c.domains, vec!["corp.example.com"]);
        assert_eq!((c.mtu(), c.keepalive), (1380, Some(25)));
        // the first peer's ranges only
        assert_eq!(c.allowed, vec![(0xc633_6400, 24), (0xc000_0200, 24)]);
        assert!(c.obfuscation.is_plain());
        assert!(!format!("{c:?}").contains("PrivateKey"));
        let v6 = conf("").replace("vpn.example.com:51820", "[2001:db8::1]:51820");
        assert_eq!(RunConfig::parse(&v6).unwrap().endpoint_host, "2001:db8::1");
        let no_server = conf("").replace("Endpoint = vpn.example.com:51820\n", "");
        assert_eq!(
            RunConfig::parse(&no_server).unwrap_err(),
            "This VPN has no server."
        );
        assert!(RunConfig::parse("[Interface]\nPrivateKey = short\n").is_err());
    }

    #[test]
    fn amneziawg_settings() {
        let c = RunConfig::parse(&conf(
            "Jc = 3\nJmin = 40\nJmax = 30\nS1 = 15\nS2 = 18\nS3 = 7\nS4 = 4\nH1 = 1020325451\nH2 = 3288052141\nH3 = 100-200\nH4 = 900-800\nI1 = <b 0xc0ffee><c><t><r 4>\n",
        ))
        .unwrap();
        let o = &c.obfuscation;
        assert_eq!((o.jc, o.jmin, o.jmax), (3, 40, 40));
        assert_eq!(o.s, [15, 18, 7, 4]);
        assert_eq!(o.h[2], (100, 200));
        assert_eq!(o.h[3], (800, 900));
        let pre = o.prelude(9);
        assert_eq!(pre.len(), 4);
        assert_eq!(&pre[0][..3], &[0xc0, 0xff, 0xee]);
        assert_eq!(&pre[0][3..7], &9u32.to_be_bytes());
        assert_eq!(pre[0].len(), 3 + 4 + 4 + 4);
        assert!(pre[1..].iter().all(|j| j.len() == 40));
    }

    #[test]
    fn messages_round_trip_through_the_obfuscation() {
        let mut o = Obfuscation {
            s: [15, 18, 7, 4],
            h: [
                (1020325451, 1020325451),
                (3288052141, 3288052141),
                (100, 200),
                (800, 900),
            ],
            ..Default::default()
        };
        for (t, size) in [(1u8, 148usize), (2, 92), (3, 64), (4, 32), (4, 1400)] {
            let mut msg = vec![t, 0, 0, 0];
            msg.extend((4..size).map(|i| i as u8));
            let w = o.wrap(&msg);
            assert_eq!(w.len(), size + o.s[t as usize - 1] as usize);
            assert_ne!(w, msg);
            assert_eq!(o.unwrap(&w).unwrap(), msg);
        }
        // junk is not a message
        assert!(o.unwrap(&random_bytes(40)).is_none());
        // plain WireGuard passes as it is
        o = Obfuscation::default();
        assert_eq!(o.wrap(&[1, 0, 0, 0, 9]), vec![1, 0, 0, 0, 9]);
        assert!(o.prelude(1).is_empty());
    }

    #[test]
    fn signature_tags() {
        assert_eq!(signature("<b 0x0102>", 0).unwrap(), vec![1, 2]);
        assert_eq!(signature("<rd 5>", 0).unwrap().len(), 5);
        assert!(signature("<rd 5>", 0)
            .unwrap()
            .iter()
            .all(u8::is_ascii_digit));
        assert!(signature("<rc 8>", 0)
            .unwrap()
            .iter()
            .all(u8::is_ascii_alphabetic));
        assert!(signature("<x 1>", 0).is_none());
        assert!(signature("<b 0xzz>", 0).is_none());
        assert!(signature("<r 99999>", 0).is_none());
    }
}
