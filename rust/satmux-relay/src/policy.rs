//! Where the relay may connect (only globally routable addresses unless told otherwise), the
//! keyring, and the per-address handshake guard.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::config::{Args, Net};

const fn v4_net(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> (u32, u32) {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    };
    (u32::from_be_bytes([a, b, c, d]) & mask, mask)
}

const fn v6_net(segs: [u16; 8], prefix: u8) -> (u128, u128) {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    };
    let addr = ((segs[0] as u128) << 112)
        | ((segs[1] as u128) << 96)
        | ((segs[2] as u128) << 80)
        | ((segs[3] as u128) << 64)
        | ((segs[4] as u128) << 48)
        | ((segs[5] as u128) << 32)
        | ((segs[6] as u128) << 16)
        | (segs[7] as u128);
    (addr & mask, mask)
}

const V4_NOT_GLOBAL: &[(u32, u32)] = &[
    v4_net(0, 0, 0, 0, 8),
    v4_net(10, 0, 0, 0, 8),
    v4_net(100, 64, 0, 0, 10),
    v4_net(127, 0, 0, 0, 8),
    v4_net(169, 254, 0, 0, 16),
    v4_net(172, 16, 0, 0, 12),
    v4_net(192, 0, 0, 0, 24),
    v4_net(192, 0, 2, 0, 24),
    v4_net(192, 168, 0, 0, 16),
    v4_net(198, 18, 0, 0, 15),
    v4_net(198, 51, 100, 0, 24),
    v4_net(203, 0, 113, 0, 24),
    v4_net(240, 0, 0, 0, 4),
];

const V6_NOT_GLOBAL: &[(u128, u128)] = &[
    v6_net([0, 0, 0, 0, 0, 0, 0, 0], 128),
    v6_net([0, 0, 0, 0, 0, 0, 0, 1], 128),
    v6_net([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    v6_net([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
    v6_net([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
    v6_net([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),
    v6_net([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
    v6_net([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
    v6_net([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    v6_net([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
];

/// Python's `ipaddress.is_global`, close enough for egress decisions.
#[inline]
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            // 192.0.0.9 and .10 are global anycast inside 192.0.0.0/24
            if n == u32::from_be_bytes([192, 0, 0, 9]) || n == u32::from_be_bytes([192, 0, 0, 10]) {
                return true;
            }
            !V4_NOT_GLOBAL.iter().any(|&(net, mask)| (n & mask) == net)
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            !V6_NOT_GLOBAL.iter().any(|&(net, mask)| (n & mask) == net)
        }
    }
}

pub fn unmap(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return IpAddr::V4(v4);
        }
    }
    ip
}

pub struct EgressPolicy {
    allow_private: bool,
    allow: Vec<Net>,
    deny: Vec<Net>,
    deny_ports: Vec<u16>,
}

#[derive(Debug)]
pub enum ResolveError {
    Policy(String),
    Failed(String),
}

impl EgressPolicy {
    pub fn new(a: &Args) -> Result<Self, String> {
        let nets = |v: &Vec<String>| {
            v.iter()
                .map(|c| Net::parse(c))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            allow_private: a.allow_private,
            allow: nets(&a.allow_cidr)?,
            deny: nets(&a.deny_cidr)?,
            deny_ports: a.deny_port.clone(),
        })
    }

    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        if self.deny.iter().any(|n| n.contains(ip)) {
            return false;
        }
        if self.allow.iter().any(|n| n.contains(ip)) {
            return true;
        }
        let multicast_or_unspec = match ip {
            IpAddr::V4(v) => v.is_multicast() || v.is_unspecified(),
            IpAddr::V6(v) => v.is_multicast() || v.is_unspecified(),
        };
        if multicast_or_unspec {
            return false;
        }
        self.allow_private || is_global(ip)
    }

    pub fn port_allowed(&self, port: u16) -> bool {
        port != 0 && !self.deny_ports.contains(&port)
    }

    /// Resolves and keeps only allowed addresses; connect to these and never re-resolve.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
        if !self.port_allowed(port) {
            return Err(ResolveError::Policy(format!("port {port} not allowed")));
        }
        let found: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| ResolveError::Failed(format!("resolve {host}: {e}")))?
                .collect(),
        };
        let mut out: Vec<SocketAddr> = vec![];
        for sa in found {
            if !out.iter().any(|o| o.ip() == sa.ip()) && self.ip_allowed(sa.ip()) {
                out.push(sa);
            }
        }
        if out.is_empty() {
            return Err(ResolveError::Policy(format!(
                "{host} resolves only to addresses the relay may not reach"
            )));
        }
        Ok(out)
    }
}

pub fn now_s() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------------- keyring ----------------

#[derive(Clone)]
pub struct Key {
    pub name: String,
    pub psk: Vec<u8>,
    pub expires: Option<f64>,
}

/// `<name> <hex psk> [expires=YYYY-MM-DD]` per line; `#` starts a comment.
pub fn parse_keyring(text: &str) -> Result<Vec<Key>, String> {
    let mut keys: Vec<Key> = vec![];
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(format!("keyring line {}: need '<name> <hex>'", n + 1));
        }
        let psk = hex::decode(parts[1]).map_err(|_| format!("keyring line {}: bad hex", n + 1))?;
        if psk.len() < 16 {
            return Err(format!("keyring line {}: psk shorter than 16 bytes", n + 1));
        }
        let mut expires = None;
        for extra in &parts[2..] {
            if let Some(d) = extra.strip_prefix("expires=") {
                expires = Some(
                    local_midnight(d).ok_or_else(|| format!("keyring line {}: bad date", n + 1))?,
                );
            }
        }
        keys.retain(|k| k.name != parts[0]);
        keys.push(Key {
            name: parts[0].to_string(),
            psk,
            expires,
        });
    }
    Ok(keys)
}

/// Midnight of a YYYY-MM-DD date in local time (Python's time.mktime(strptime(...))).
fn local_midnight(d: &str) -> Option<f64> {
    let mut it = d.split('-');
    let y: i32 = it.next()?.parse().ok()?;
    let m: i32 = it.next()?.parse().ok()?;
    let day: i32 = it.next()?.parse().ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = day;
    tm.tm_isdst = -1;
    let t = unsafe { libc::mktime(&mut tm) };
    if t == -1 {
        None
    } else {
        Some(t as f64)
    }
}

pub struct Keyring {
    pub path: String,
    single_hex: String,
    pub keys: Vec<Key>,
}

impl Keyring {
    pub fn new(path: &str, single_hex: &str) -> Result<Self, String> {
        let mut k = Self {
            path: path.into(),
            single_hex: single_hex.into(),
            keys: vec![],
        };
        k.reload()?;
        Ok(k)
    }

    pub fn reload(&mut self) -> Result<(), String> {
        let mut keys = vec![];
        if !self.path.is_empty() {
            let text =
                std::fs::read_to_string(&self.path).map_err(|e| format!("{}: {e}", self.path))?;
            keys = parse_keyring(&text)?;
        }
        if !self.single_hex.is_empty() {
            let psk = hex::decode(&self.single_hex).map_err(|_| "bad psk hex".to_string())?;
            if psk.len() < 16 {
                return Err("psk shorter than 16 bytes".into());
            }
            if !keys.iter().any(|k: &Key| k.name == "default") {
                keys.push(Key {
                    name: "default".into(),
                    psk,
                    expires: None,
                });
            }
        }
        if keys.is_empty() {
            return Err("no PSK configured (--keyring or --psk-hex / SATMUX_PSK)".into());
        }
        self.keys = keys;
        Ok(())
    }

    pub fn active(&self) -> Vec<Key> {
        let now = now_s();
        self.keys
            .iter()
            .filter(|k| k.expires.is_none_or(|e| e > now))
            .cloned()
            .collect()
    }

    pub fn is_active(&self, name: &str) -> bool {
        self.active().iter().any(|k| k.name == name)
    }
}

// ---------------- limits ----------------

pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    ts: Instant,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst,
            tokens: burst,
            ts: Instant::now(),
        }
    }

    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.ts).as_secs_f64() * self.rate).min(self.burst);
        self.ts = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per source address: a handshake rate limit and a ban after repeated auth failures.
pub struct Guard {
    rate: f64,
    burst: f64,
    max_failures: usize,
    window: f64,
    ban_s: f64,
    buckets: HashMap<IpAddr, TokenBucket>,
    failures: HashMap<IpAddr, Vec<Instant>>,
    banned: HashMap<IpAddr, Instant>,
}

impl Guard {
    pub fn new(rate: f64, burst: f64, max_failures: usize, ban_s: f64) -> Self {
        Self {
            rate,
            burst,
            max_failures,
            window: 60.0,
            ban_s,
            buckets: HashMap::new(),
            failures: HashMap::new(),
            banned: HashMap::new(),
        }
    }

    pub fn allow(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.banned.get(&ip).is_some_and(|t| *t > now) {
            return false;
        }
        if self.buckets.len() > 10000 {
            self.buckets.clear();
        }
        let (rate, burst) = (self.rate, self.burst);
        self.buckets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(rate, burst))
            .take()
    }

    /// Records a failure; true when it led to a ban.
    pub fn fail(&mut self, ip: IpAddr) -> bool {
        if self.max_failures == 0 {
            return false;
        }
        let now = Instant::now();
        let window = self.window;
        let lst = self.failures.entry(ip).or_default();
        lst.retain(|t| now.duration_since(*t).as_secs_f64() < window);
        lst.push(now);
        if lst.len() >= self.max_failures {
            self.banned
                .insert(ip, now + std::time::Duration::from_secs_f64(self.ban_s));
            self.failures.remove(&ip);
            return true;
        }
        false
    }
}

/// Client nonces of accepted v5 hellos, kept while their timestamp is inside the window.
pub struct ReplayCache {
    window: f64,
    limit: usize,
    seen: HashMap<[u8; 16], f64>,
}

impl ReplayCache {
    pub fn new(window: f64) -> Self {
        Self {
            window,
            limit: 200_000,
            seen: HashMap::new(),
        }
    }

    pub fn add(&mut self, cnonce: [u8; 16], ts: u64) -> bool {
        let now = now_s();
        if self.seen.len() > self.limit / 2 {
            self.seen.retain(|_, v| *v > now);
        }
        if self.seen.contains_key(&cnonce) || self.seen.len() >= self.limit {
            return false;
        }
        self.seen.insert(cnonce, ts as f64 + 2.0 * self.window);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_like_python() {
        for (ip, g) in [
            ("8.8.8.8", true),
            ("10.1.2.3", false),
            ("100.64.1.1", false),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("172.20.0.1", false),
            ("192.168.1.1", false),
            ("2606:4700::1111", true),
            ("fd00::1", false),
            ("fe80::1", false),
            ("::1", false),
        ] {
            assert_eq!(is_global(ip.parse().unwrap()), g, "{ip}");
        }
    }

    #[test]
    fn keyring_lines() {
        let k = parse_keyring("# c\nalice 00112233445566778899aabbccddeeff\nbob 00112233445566778899aabbccddeeff expires=2000-01-01\n").unwrap();
        assert_eq!(k.len(), 2);
        assert!(k[1].expires.unwrap() < now_s());
        assert!(parse_keyring("x 0011").is_err());
        assert!(parse_keyring("x").is_err());
    }

    #[test]
    fn guard_bans_after_failures() {
        let mut g = Guard::new(100.0, 100.0, 2, 60.0);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(g.allow(ip));
        assert!(!g.fail(ip));
        assert!(g.fail(ip));
        assert!(!g.allow(ip));
    }

    #[test]
    fn replay_refused() {
        let mut r = ReplayCache::new(300.0);
        assert!(r.add([1; 16], now_s() as u64));
        assert!(!r.add([1; 16], now_s() as u64));
    }
}
