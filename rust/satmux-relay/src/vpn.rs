//! VPNs on this server (docs/PROTOCOL.md 3.5), like `satmux.py`'s VpnManager.
//!
//! satmuxctl sends the WireGuard / AmneziaWG / OpenVPN profiles that run on this server with each
//! push, signed on their own (satmux/vpns/1). The private keys stay in memory: they go to the
//! WireGuard process (wireguard-go, or amneziawg-go) over its control socket (OpenVPN: its config
//! through a pipe, the username and password over its management socket) and nowhere else, and are
//! dropped when a push no longer lists the VPN. Devices choose a VPN as their exit, or turn on one that
//! reaches only some ranges, through the tunnel gateway (GET /vpn.json, POST /vpn/select). Routing:
//! one table per device address holding the routes of its choice (the kernel picks the longest
//! prefix), reached by an `ip rule from <device address>`; the relay's NAT rule masquerades onto the
//! VPN's own address.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::policy::now_s;

pub const VPNS_LABEL: &str = "satmux/vpns/1\n";
const VPN_MAX: usize = 16;
const AWG_INTS: [&str; 11] = [
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
];
pub const RULE_PRIORITY: u32 = 5200;
pub const TABLE_BASE: u32 = 1_000_000;
/// WireGuard re-keys every 2 minutes on a live tunnel.
const HANDSHAKE_FRESH: f64 = 180.0;
/// Under every VPN route sits a blackhole for the same range with this metric: when the VPN's
/// interface goes away (its process ended), the kernel drops the route through it and the packets
/// hit the blackhole instead of leaving the usual way.
const FALLBACK_METRIC: &str = "4096";
const SOCK_DIRS: [&str; 2] = ["/var/run/wireguard", "/var/run/amneziawg"];
/// OpenVPN: the options a config may hold (satmuxctl.py OVPN_OPTIONS keeps only these), certificates
/// inline only. Anything else (scripts, plugins, files, other management sockets) refuses the VPN.
const OVPN_CONF_MAX: usize = 32768;
const OVPN_CRED_MAX: usize = 256;
const OVPN_OPTIONS: &[&str] = &[
    "client",
    "tls-client",
    "pull",
    "nobind",
    "float",
    "remote",
    "proto",
    "port",
    "rport",
    "lport",
    "bind",
    "resolv-retry",
    "remote-random",
    "remote-random-hostname",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "persist-key",
    "persist-tun",
    "persist-remote-ip",
    "remote-cert-tls",
    "remote-cert-ku",
    "remote-cert-eku",
    "ns-cert-type",
    "verify-x509-name",
    "peer-fingerprint",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "ncp-disable",
    "auth",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "ecdh-curve",
    "key-direction",
    "tls-timeout",
    "hand-window",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "tran-window",
    "replay-window",
    "mute-replay-warnings",
    "tls-exit",
    "comp-lzo",
    "compress",
    "allow-compression",
    "comp-noadapt",
    "tun-mtu",
    "tun-mtu-extra",
    "link-mtu",
    "mssfix",
    "fragment",
    "mtu-disc",
    "sndbuf",
    "rcvbuf",
    "txqueuelen",
    "fast-io",
    "ping",
    "ping-restart",
    "ping-exit",
    "ping-timer-rem",
    "keepalive",
    "inactive",
    "explicit-exit-notify",
    "single-session",
    "auth-nocache",
    "auth-retry",
    "auth-user-pass",
    "push-peer-info",
    "route",
    "route-ipv6",
    "route-gateway",
    "route-metric",
    "route-nopull",
    "redirect-gateway",
    "redirect-private",
    "dhcp-option",
    "pull-filter",
    "topology",
    "ifconfig-nowarn",
];
const OVPN_INLINE: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "pkcs12",
];

fn log(msg: &str) {
    crate::server::log_line(&format!("[satmux-server] {msg}"));
}

// ---------------- address ranges ----------------

/// A network like Python's `ipaddress.ip_network(s, strict=False)`: host bits are cleared.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4(u32, u8),
    V6(u128, u8),
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || format!("bad range {s}");
        let (a, p) = match s.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = a.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| bad())?
            }
            Some(_) => return Err(bad()),
            None => max,
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(match addr {
            IpAddr::V4(v) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix as u32)
                };
                Cidr::V4(u32::from(v) & mask, prefix)
            }
            IpAddr::V6(v) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix as u32)
                };
                Cidr::V6(u128::from(v) & mask, prefix)
            }
        })
    }

    pub fn prefix(&self) -> u8 {
        match *self {
            Cidr::V4(_, p) | Cidr::V6(_, p) => p,
        }
    }

    pub fn is_v4(&self) -> bool {
        matches!(self, Cidr::V4(..))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        match *self {
            Cidr::V4(n, p) => {
                let mask = if p == 0 {
                    0
                } else {
                    u32::MAX << (32 - p as u32)
                };
                u32::from(ip) & mask == n
            }
            Cidr::V6(..) => false,
        }
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        match (*self, *other) {
            (Cidr::V4(a, pa), Cidr::V4(b, pb)) => {
                let p = pa.min(pb);
                let mask = if p == 0 {
                    0
                } else {
                    u32::MAX << (32 - p as u32)
                };
                a & mask == b & mask
            }
            (Cidr::V6(a, pa), Cidr::V6(b, pb)) => {
                let p = pa.min(pb);
                let mask = if p == 0 {
                    0
                } else {
                    u128::MAX << (128 - p as u32)
                };
                a & mask == b & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Cidr::V4(n, p) => write!(f, "{}/{p}", Ipv4Addr::from(n)),
            Cidr::V6(n, p) => write!(f, "{}/{p}", Ipv6Addr::from(n)),
        }
    }
}

/// "198.51.100.2/32" or "198.51.100.2" (Python's `ip_interface`): the address and its prefix.
fn parse_interface(s: &str) -> Result<(IpAddr, u8), String> {
    let bad = || format!("bad address {s}");
    let (a, p) = match s.trim().split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s.trim(), None),
    };
    let addr: IpAddr = a.parse().map_err(|_| bad())?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match p {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u8>().map_err(|_| bad())?
        }
        Some(_) => return Err(bad()),
        None => max,
    };
    if prefix > max {
        return Err(bad());
    }
    Ok((addr, prefix))
}

// ---------------- one VPN, from a push ----------------

/// A VPN as satmuxctl sent it, checked and normalised. Holds its keys: never logged, never written.
#[derive(Clone, PartialEq)]
pub struct Vpn {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub devices: Vec<String>,
    private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub domains: Vec<String>,
    pub mtu: i64,
    awg: Vec<(&'static str, i64)>,
    public_key: String,
    preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<Cidr>,
    pub keepalive: i64,
    /// OpenVPN: the config and its sign-in.
    ovpn: Option<Ovpn>,
    /// OpenVPN: what its server pushed when it connected (left out of comparisons with a push).
    learned: Learned,
}

#[derive(Clone, PartialEq)]
struct Ovpn {
    config: String,
    username: Option<String>,
    password: Option<String>,
}

/// What an OpenVPN server set at connect time: routes through the VPN, DNS servers and domains.
#[derive(Clone, Default, PartialEq)]
pub struct Pushed {
    pub routes: Vec<Cidr>,
    pub dns: Vec<String>,
    pub domains: Vec<String>,
}

/// Learned on this server, never sent by satmuxctl: equal to any other, so a push compares the same.
#[derive(Clone, Default)]
struct Learned(Option<Pushed>);

impl PartialEq for Learned {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Vpn {
    /// What the tunnel itself depends on; a new label or device list keeps it up.
    fn same_connection(&self, o: &Vpn) -> bool {
        self.kind == o.kind
            && self.private_key == o.private_key
            && self.addresses == o.addresses
            && self.dns == o.dns
            && self.domains == o.domains
            && self.mtu == o.mtu
            && self.awg == o.awg
            && self.public_key == o.public_key
            && self.preshared_key == o.preshared_key
            && self.endpoint == o.endpoint
            && self.allowed_ips == o.allowed_ips
            && self.keepalive == o.keepalive
            && self.ovpn == o.ovpn
    }

    /// Every range a VPN reaches: its profile's, and for OpenVPN the routes its server pushed.
    pub fn all_cidrs(&self) -> Vec<Cidr> {
        let mut out = self.allowed_ips.clone();
        for c in self.learned.0.iter().flat_map(|p| p.routes.iter()) {
            if !out.contains(c) {
                out.push(*c);
            }
        }
        out
    }

    fn all_of(&self, mine: &[String], pushed: impl Fn(&Pushed) -> &Vec<String>) -> Vec<String> {
        let mut out = mine.to_vec();
        for d in self.learned.0.iter().flat_map(|p| pushed(p).iter()) {
            if !out.contains(d) {
                out.push(d.clone());
            }
        }
        out
    }

    /// A VPN that reaches everything (0.0.0.0/0 or ::/0) is offered as an exit; any other never is.
    pub fn is_exit(&self) -> bool {
        self.all_cidrs().iter().any(|c| c.prefix() == 0)
    }

    /// The IPv4 ranges a VPN reaches (the relay is IPv4-only).
    pub fn cidrs(&self) -> impl Iterator<Item = Cidr> {
        self.all_cidrs().into_iter().filter(Cidr::is_v4)
    }

    fn ifname(&self) -> String {
        format!("smxv{}", &self.id[..self.id.len().min(8)])
    }
}

/// A WireGuard key (base64 of 32 bytes) in the hex the control socket takes.
fn wg_key_hex(b64: &str) -> Result<String, String> {
    let b = b64.as_bytes();
    let valid = !b.is_empty()
        && b.len() % 4 == 0
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='));
    let raw = if valid {
        crate::tls::base64_decode(b64).ok_or("key is not base64")?
    } else {
        return Err("key is not base64".into());
    };
    if raw.len() != 32 {
        return Err("key is not 32 bytes".into());
    }
    Ok(hex::encode(raw))
}

fn as_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(*b as i64),
        _ => None,
    }
}

fn strings(v: Option<&Value>) -> Vec<&Value> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Checks one VPN from a push and returns it normalised (Err when it is not usable).
pub fn parse_vpn(v: &Value) -> Result<Vpn, String> {
    let o = v.as_object().ok_or("bad id")?;
    let id = match o.get("id") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    if id.is_empty()
        || id.len() > 16
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err("bad id".into());
    }
    let kind = o.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(kind, "wireguard" | "amneziawg" | "openvpn") {
        return Err("bad type".into());
    }
    let (Some(i), Some(p)) = (
        o.get("interface").and_then(Value::as_object),
        o.get("peer").and_then(Value::as_object),
    ) else {
        return Err("bad fields".into());
    };
    if kind == "openvpn" {
        return parse_openvpn(o, id, i, p);
    }
    let text = |m: &Map<String, Value>, k: &str| -> String {
        m.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let private_key = text(i, "private_key");
    let public_key = text(p, "public_key");
    wg_key_hex(&private_key)?;
    wg_key_hex(&public_key)?;
    let preshared_key = match p.get("preshared_key") {
        Some(Value::String(s)) if !s.is_empty() => {
            wg_key_hex(s)?;
            Some(s.clone())
        }
        Some(Value::Null) | None => None,
        Some(Value::String(_)) => None,
        Some(_) => return Err("bad preshared key".into()),
    };
    let endpoint = text(p, "endpoint");
    let (host, port) = endpoint.rsplit_once(':').unwrap_or(("", ""));
    let port_n = if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
        port.parse::<u32>().unwrap_or(0)
    } else {
        0
    };
    if host.is_empty() || !(1..65536).contains(&port_n) {
        return Err("bad endpoint".into());
    }
    let mut allowed = vec![];
    for c in strings(p.get("allowed_ips")) {
        allowed.push(Cidr::parse(c.as_str().ok_or("bad range")?)?);
    }
    let mut addrs = vec![];
    for a in strings(i.get("addresses")) {
        addrs.push(parse_interface(a.as_str().ok_or("bad address")?)?);
    }
    if allowed.is_empty() || !addrs.iter().any(|(a, _)| a.is_ipv4()) {
        return Err("needs allowed ranges and an IPv4 address".into());
    }
    let mut dns = vec![];
    for d in strings(i.get("dns")) {
        let ip: IpAddr = d
            .as_str()
            .and_then(|s| s.trim().parse().ok())
            .ok_or("bad DNS server")?;
        dns.push(ip.to_string());
    }
    let mut awg = vec![];
    if let Some(m) = i.get("awg").and_then(Value::as_object) {
        for k in AWG_INTS {
            if let Some(x) = m.get(k) {
                awg.push((k, as_int(x).ok_or("bad AmneziaWG settings")?));
            }
        }
    }
    let label = match o.get("label") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Null) | None => id.clone(),
        Some(Value::String(_)) => id.clone(),
        Some(x) => x.to_string(),
    };
    let int_in = |x: Option<&Value>, lo: i64, hi: i64, dflt: i64| {
        x.and_then(Value::as_i64)
            .filter(|n| (lo..=hi).contains(n))
            .unwrap_or(dflt)
    };
    Ok(Vpn {
        label: label.chars().take(40).collect(),
        kind: kind.to_string(),
        devices: strings(o.get("devices"))
            .into_iter()
            .filter_map(|d| d.as_str().map(str::to_string))
            .collect(),
        private_key,
        addresses: addrs.iter().map(|(a, p)| format!("{a}/{p}")).collect(),
        dns,
        domains: strings(i.get("domains"))
            .into_iter()
            .filter_map(Value::as_str)
            .map(|d| d.to_lowercase().trim_matches('.').to_string())
            .collect(),
        mtu: int_in(i.get("mtu"), 1280, 9000, 1420),
        awg,
        public_key,
        preshared_key,
        endpoint: format!("{host}:{port_n}"),
        allowed_ips: allowed,
        keepalive: int_in(p.get("keepalive"), 0, 65535, 25),
        ovpn: None,
        learned: Learned::default(),
        id,
    })
}

fn endpoint_of(p: &Map<String, Value>) -> Result<String, String> {
    let endpoint = p
        .get("endpoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (host, port) = endpoint.rsplit_once(':').unwrap_or(("", ""));
    let port_n = if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
        port.parse::<u32>().unwrap_or(0)
    } else {
        0
    };
    if host.is_empty() || !(1..65536).contains(&port_n) {
        return Err("bad endpoint".into());
    }
    Ok(format!("{host}:{port_n}"))
}

/// Refuses an OpenVPN config with anything but the options on the list: no scripts, plugins,
/// files or other devices. Names are checked as written (OpenVPN would read a quoted name).
pub fn ovpn_check(config: &str) -> Result<(), String> {
    if config.is_empty() || config.len() > OVPN_CONF_MAX || config.contains('\0') {
        return Err("bad openvpn config".into());
    }
    let mut block: Option<&str> = None;
    for raw in config.split('\n') {
        let line = raw.trim();
        if let Some(b) = block {
            if line.strip_prefix("</").and_then(|l| l.strip_suffix('>')) == Some(b) {
                block = None;
            } else if line.starts_with('<') {
                return Err("bad openvpn block".into());
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|l| l.strip_suffix('>')) {
            if !OVPN_INLINE.contains(&tag) {
                return Err("openvpn block not allowed".into());
            }
            block = Some(tag);
            continue;
        }
        let name = line.split_whitespace().next().unwrap_or_default();
        let plain = name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !plain || !OVPN_OPTIONS.contains(&name) {
            let shown: String = name.chars().take(20).collect();
            return Err(format!("openvpn option not allowed: {shown}"));
        }
        if name == "auth-user-pass" && line != name {
            return Err("openvpn auth-user-pass takes no file".into());
        }
    }
    if block.is_some() {
        return Err("openvpn block not closed".into());
    }
    Ok(())
}

fn parse_openvpn(
    o: &Map<String, Value>,
    id: String,
    i: &Map<String, Value>,
    p: &Map<String, Value>,
) -> Result<Vpn, String> {
    let ov = o
        .get("openvpn")
        .and_then(Value::as_object)
        .ok_or("bad fields")?;
    let config = ov
        .get("config")
        .and_then(Value::as_str)
        .ok_or("bad openvpn config")?
        .to_string();
    ovpn_check(&config)?;
    let cred = |k: &str| -> Result<Option<String>, String> {
        match ov.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s))
                if s.len() <= OVPN_CRED_MAX && !s.contains(['\r', '\n', '\0']) =>
            {
                Ok((!s.is_empty()).then(|| s.clone()))
            }
            Some(_) => Err(format!("bad {k}")),
        }
    };
    let (username, password) = (cred("username")?, cred("password")?);
    let endpoint = endpoint_of(p)?;
    let mut allowed = vec![];
    for c in strings(p.get("allowed_ips")) {
        allowed.push(Cidr::parse(c.as_str().ok_or("bad range")?)?);
    }
    let mut dns = vec![];
    for d in strings(i.get("dns")) {
        let ip: IpAddr = d
            .as_str()
            .and_then(|s| s.trim().parse().ok())
            .ok_or("bad DNS server")?;
        dns.push(ip.to_string());
    }
    let label = match o.get("label") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Null) | None | Some(Value::String(_)) => id.clone(),
        Some(x) => x.to_string(),
    };
    Ok(Vpn {
        label: label.chars().take(40).collect(),
        kind: "openvpn".into(),
        devices: strings(o.get("devices"))
            .into_iter()
            .filter_map(|d| d.as_str().map(str::to_string))
            .collect(),
        private_key: String::new(),
        addresses: vec![],
        dns,
        domains: strings(i.get("domains"))
            .into_iter()
            .filter_map(Value::as_str)
            .map(|d| d.to_lowercase().trim_matches('.').to_string())
            .collect(),
        mtu: 1500,
        awg: vec![],
        public_key: String::new(),
        preshared_key: None,
        endpoint,
        allowed_ips: allowed,
        keepalive: 0,
        ovpn: Some(Ovpn {
            config,
            username,
            password,
        }),
        learned: Learned::default(),
        id,
    })
}

// ---------------- routing decisions ----------------

pub type Routes = Vec<(Cidr, String)>;

/// One device's routes for its choice, longest prefix first. A range two VPNs both reach goes to
/// the one listed first (satmuxctl's order); `overlaps` names it.
pub fn routes(vpns: &[Vpn], exit: Option<&str>, on: &[String]) -> Routes {
    let mut seen = HashSet::new();
    let mut out: Routes = vec![];
    for v in vpns {
        if exit != Some(v.id.as_str()) && !on.contains(&v.id) {
            continue;
        }
        for net in v.cidrs() {
            if seen.insert(net) {
                out.push((net, v.id.clone()));
            }
        }
    }
    // stable: on equal prefixes the earlier VPN stays first
    out.sort_by_key(|r| std::cmp::Reverse(r.0.prefix()));
    out
}

/// The VPN a destination goes to (longest prefix match), or None for the usual way out.
pub fn lookup(routes: &[(Cidr, String)], dst: Ipv4Addr) -> Option<&str> {
    routes
        .iter()
        .find(|(n, _)| n.contains(dst))
        .map(|(_, v)| v.as_str())
}

/// Pairs of VPNs whose ranges overlap, (id a, id b, range a, range b). Exits (0.0.0.0/0) are left
/// out: they overlap everything by design.
pub fn overlaps(vpns: &[&Vpn]) -> Vec<(String, String, String, String)> {
    let items: Vec<(&str, Cidr)> = vpns
        .iter()
        .flat_map(|v| {
            v.all_cidrs()
                .into_iter()
                .filter(|n| n.prefix() > 0)
                .map(move |n| (v.id.as_str(), n))
        })
        .collect();
    let mut out = vec![];
    for (x, (a, na)) in items.iter().enumerate() {
        for (b, nb) in &items[x + 1..] {
            if a != b && na.overlaps(nb) {
                out.push((a.to_string(), b.to_string(), na.to_string(), nb.to_string()));
            }
        }
    }
    out
}

// ---------------- the WireGuard process ----------------

/// The WireGuard control-socket ("UAPI") request that configures one VPN. AmneziaWG's parameters
/// go over the same socket (amneziawg-go). `endpoint` is the resolved ip:port.
pub fn uapi_set(v: &Vpn, endpoint: &str) -> Result<String, String> {
    let mut lines = vec![
        "set=1".to_string(),
        format!("private_key={}", wg_key_hex(&v.private_key)?),
        "replace_peers=true".to_string(),
    ];
    if v.kind == "amneziawg" {
        lines.extend(v.awg.iter().map(|(k, x)| format!("{k}={x}")));
    }
    lines.push(format!("public_key={}", wg_key_hex(&v.public_key)?));
    if let Some(psk) = &v.preshared_key {
        lines.push(format!("preshared_key={}", wg_key_hex(psk)?));
    }
    lines.push(format!("endpoint={endpoint}"));
    lines.push(format!("persistent_keepalive_interval={}", v.keepalive));
    lines.push("replace_allowed_ips=true".to_string());
    lines.extend(v.allowed_ips.iter().map(|c| format!("allowed_ip={c}")));
    Ok(lines.join("\n") + "\n\n")
}

/// "vpn.example.com:51820" -> "198.51.100.7:51820" (IPv4 first; the control socket wants an address).
pub fn resolve_endpoint(endpoint: &str) -> Result<String, String> {
    let (host, port) = endpoint.rsplit_once(':').ok_or("bad endpoint")?;
    let port: u16 = port.parse().map_err(|_| "bad endpoint")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let mut addrs: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .map(|a| a.ip())
        .collect();
    addrs.sort_by_key(|a| !a.is_ipv4());
    let ip = addrs.first().ok_or("no address")?;
    Ok(match ip {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    })
}

/// A link's status: up (handshake in the last 180 s; OpenVPN: connected), connecting, or error.
/// OpenVPN also: what its server pushed, and whether its interface is there yet.
pub struct LinkStatus {
    pub state: &'static str,
    pub handshake: Option<i64>,
    pub rx: u64,
    pub tx: u64,
    pub error: Option<String>,
    pub pushed: Option<Pushed>,
    pub ready: bool,
}

impl LinkStatus {
    fn error(e: impl Into<String>) -> Self {
        Self {
            state: "error",
            handshake: None,
            rx: 0,
            tx: 0,
            error: Some(e.into()),
            pushed: None,
            ready: false,
        }
    }
}

pub trait Link: Send {
    fn up(&mut self) -> Result<(), String>;
    fn status(&mut self) -> LinkStatus;
    fn down(&mut self);
    fn ifname(&self) -> &str;
}

pub type MakeLink = Box<dyn Fn(&Vpn, &str) -> Result<Box<dyn Link>, String> + Send + Sync>;
pub type Run = Box<dyn Fn(&[&str]) + Send + Sync>;

fn which(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let exec = |p: &Path| {
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        return exec(&p).then_some(p);
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| exec(p))
    })
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// One VPN as a userspace WireGuard process (wireguard-go, or amneziawg-go for AmneziaWG) with
/// its own TUN interface: no kernel module needed. The key goes over the process's control socket
/// only.
pub struct WgGoLink {
    v: Vpn,
    ifname: String,
    binary: PathBuf,
    child: Option<Child>,
}

impl WgGoLink {
    pub fn new(v: &Vpn, ifname: &str, wg_go: &str, awg_go: &str) -> Result<Self, String> {
        let names: Vec<&str> = if v.kind == "amneziawg" {
            vec![awg_go]
        } else {
            vec![wg_go, awg_go]
        };
        let binary = names
            .iter()
            .find_map(|n| which(n))
            .ok_or_else(|| format!("{} is not installed", basename(names[0])))?;
        Ok(Self {
            v: v.clone(),
            ifname: ifname.to_string(),
            binary,
            child: None,
        })
    }

    fn name(&self) -> String {
        self.binary
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    fn sock(&self) -> Option<PathBuf> {
        SOCK_DIRS
            .iter()
            .map(|d| Path::new(d).join(format!("{}.sock", self.ifname)))
            .find(|p| p.exists())
    }

    fn uapi(&self, request: &str, timeout: Duration) -> Result<String, String> {
        let path = self.sock().ok_or("control socket missing")?;
        let mut s = UnixStream::connect(path).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(timeout))
            .and_then(|_| s.set_write_timeout(Some(timeout)))
            .map_err(|e| e.to_string())?;
        s.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
        let mut out = vec![];
        let mut buf = [0u8; 65536];
        while !out.ends_with(b"\n\n") {
            let n = s.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn fail(&mut self, e: String) -> Result<(), String> {
        self.down();
        Err(e)
    }
}

impl Link for WgGoLink {
    fn up(&mut self) -> Result<(), String> {
        let child = Command::new(&self.binary)
            .arg("-f")
            .arg(&self.ifname)
            .env("WG_PROCESS_FOREGROUND", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| format!("{} did not start", self.name()))?;
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.sock().is_none() {
            let ended = self
                .child
                .as_mut()
                .is_none_or(|c| !matches!(c.try_wait(), Ok(None)));
            if ended || Instant::now() > deadline {
                let e = format!("{} did not start", self.name());
                return self.fail(e);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let request = match resolve_endpoint(&self.v.endpoint).and_then(|ep| uapi_set(&self.v, &ep))
        {
            Ok(r) => r,
            Err(e) => return self.fail(format!("endpoint not reached: {e}")),
        };
        let answer = match self.uapi(&request, Duration::from_secs(3)) {
            Ok(a) => a,
            Err(e) => return self.fail(format!("endpoint not reached: {e}")),
        };
        drop(request);
        if !answer.contains("errno=0") {
            return self.fail("configuration refused".into());
        }
        let mtu = self.v.mtu.to_string();
        let rp = format!("net.ipv4.conf.{}.rp_filter=2", self.ifname);
        let mut cmds: Vec<Vec<&str>> = self
            .v
            .addresses
            .iter()
            .filter(|a| parse_interface(a).is_ok_and(|(ip, _)| ip.is_ipv4()))
            .map(|a| {
                vec![
                    "ip",
                    "addr",
                    "replace",
                    a.as_str(),
                    "dev",
                    self.ifname.as_str(),
                ]
            })
            .collect();
        cmds.push(vec![
            "ip",
            "link",
            "set",
            "dev",
            self.ifname.as_str(),
            "mtu",
            mtu.as_str(),
            "up",
        ]);
        // replies come back on this interface from anywhere: loose reverse-path check
        cmds.push(vec!["sysctl", "-qw", rp.as_str()]);
        for c in cmds {
            let out = Command::new(c[0]).args(&c[1..]).output();
            let failed = match &out {
                Ok(o) if o.status.success() => None,
                Ok(o) => Some(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                Err(e) => Some(e.to_string()),
            };
            if let Some(err) = failed {
                let err: String = err.chars().take(120).collect();
                let e = format!("{} failed: {err}", c[..3.min(c.len())].join(" "));
                return self.fail(e);
            }
        }
        Ok(())
    }

    fn status(&mut self) -> LinkStatus {
        let running = self
            .child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        if !running {
            return LinkStatus::error("WireGuard process ended");
        }
        let got = match self.uapi("get=1\n\n", Duration::from_secs(1)) {
            Ok(t) => t,
            Err(e) => return LinkStatus::error(e),
        };
        let field = |k: &str| -> i64 {
            got.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(a, _)| *a == k)
                .and_then(|(_, b)| b.trim().parse().ok())
                .unwrap_or(0)
        };
        let hs = field("last_handshake_time_sec");
        LinkStatus {
            state: if hs > 0 && now_s() - (hs as f64) < HANDSHAKE_FRESH {
                "up"
            } else {
                "connecting"
            },
            handshake: (hs > 0).then_some(hs),
            rx: field("rx_bytes").max(0) as u64,
            tx: field("tx_bytes").max(0) as u64,
            error: None,
            pushed: None,
            ready: true,
        }
    }

    fn down(&mut self) {
        if let Some(mut c) = self.child.take() {
            if matches!(c.try_wait(), Ok(None)) {
                // the TUN interface goes with the process
                unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) };
                let deadline = Instant::now() + Duration::from_secs(5);
                while matches!(c.try_wait(), Ok(None)) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                if matches!(c.try_wait(), Ok(None)) {
                    let _ = c.kill();
                }
            }
            let _ = c.wait();
        }
    }

    fn ifname(&self) -> &str {
        &self.ifname
    }
}

impl Drop for WgGoLink {
    fn drop(&mut self) {
        self.down();
    }
}

// ---------------- the OpenVPN process ----------------

/// A value for the OpenVPN management interface: double quotes, backslash escapes.
pub fn mgmt_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// What an OpenVPN server set at connect time, from the management interface's UPDOWN:UP env:
/// the IPv4 routes through the VPN (net_gateway ones are exceptions: left out), 0.0.0.0/0 when it
/// redirected the gateway, and its DNS servers and domains.
pub fn pushed_from_env(env: &HashMap<String, String>, redirect: bool) -> Pushed {
    let mut p = Pushed::default();
    let net_gw = env.get("route_net_gateway");
    let mut n = 1;
    while let Some(net) = env.get(&format!("route_network_{n}")) {
        let mask = env
            .get(&format!("route_netmask_{n}"))
            .map_or("255.255.255.255", String::as_str);
        let gw = env.get(&format!("route_gateway_{n}"));
        n += 1;
        if gw.is_some() && gw == net_gw {
            continue;
        }
        let (Ok(addr), Ok(m)) = (net.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>()) else {
            continue;
        };
        let bits = u32::from(m);
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            continue;
        }
        if let Ok(c) = Cidr::parse(&format!("{addr}/{}", bits.leading_ones())) {
            if !p.routes.contains(&c) && p.routes.len() < 64 {
                p.routes.push(c);
            }
        }
    }
    if redirect {
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        if !p.routes.contains(&all) {
            p.routes.push(all);
        }
    }
    let mut n = 1;
    while let Some(opt) = env.get(&format!("foreign_option_{n}")) {
        n += 1;
        let w: Vec<&str> = opt.split_whitespace().collect();
        if w.len() != 3 || w[0] != "dhcp-option" {
            continue;
        }
        if w[1] == "DNS" {
            if let Ok(ip) = w[2].parse::<IpAddr>() {
                let ip = ip.to_string();
                if !p.dns.contains(&ip) && p.dns.len() < 8 {
                    p.dns.push(ip);
                }
            }
        } else if matches!(w[1], "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX") {
            let d = w[2].trim_matches('.').to_lowercase();
            if !p.domains.contains(&d) && p.domains.len() < 8 {
                p.domains.push(d);
            }
        }
    }
    p
}

/// An OpenVPN process as its management socket tells it.
pub struct OvpnState {
    pub state: &'static str,
    pub connected_at: Option<i64>,
    pub rx: u64,
    pub tx: u64,
    pub error: Option<String>,
    pub ready: bool,
    pub pushed: Option<Pushed>,
    redirect: bool,
    env: Option<HashMap<String, String>>,
}

impl Default for OvpnState {
    fn default() -> Self {
        Self {
            state: "connecting",
            connected_at: None,
            rx: 0,
            tx: 0,
            error: None,
            ready: false,
            pushed: None,
            redirect: false,
            env: None,
        }
    }
}

impl OvpnState {
    /// One line from the management socket. Returns what to answer, and whether the interface
    /// just came up.
    pub fn line(
        &mut self,
        line: &str,
        username: Option<&str>,
        password: Option<&str>,
    ) -> (Option<String>, bool) {
        if let Some(kv) = line.strip_prefix(">UPDOWN:ENV,") {
            let Some(env) = self.env.as_mut() else {
                return (None, false);
            };
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            if k == "END" {
                let env = self.env.take().unwrap_or_default();
                self.pushed = Some(pushed_from_env(&env, self.redirect));
                self.ready = true;
                return (None, true);
            }
            env.insert(k.to_string(), v.to_string());
            return (None, false);
        }
        if line == ">UPDOWN:UP" {
            self.env = Some(HashMap::new());
        } else if line.starts_with(">HOLD:") {
            return (Some("hold release\n".into()), false); // after every restart too
        } else if line.starts_with(">PASSWORD:Need 'Auth'") {
            return match (username, password) {
                (Some(u), Some(p)) => (
                    Some(format!(
                        "username \"Auth\" {}\npassword \"Auth\" {}\n",
                        mgmt_quote(u),
                        mgmt_quote(p)
                    )),
                    false,
                ),
                _ => {
                    self.error = Some("Username and password needed.".into());
                    (Some("signal SIGTERM\n".into()), false)
                }
            };
        } else if line.starts_with(">PASSWORD:Need ") {
            self.error = Some("Key password needed.".into());
            return (Some("signal SIGTERM\n".into()), false);
        } else if line.starts_with(">PASSWORD:Verification Failed") {
            self.error = Some("Username or password not accepted.".into());
        } else if let Some(rest) = line.strip_prefix(">STATE:") {
            let f: Vec<&str> = rest.split(',').collect();
            if f.get(1) == Some(&"CONNECTED") {
                self.state = "up";
                self.error = None;
                self.connected_at = Some(f[0].parse().unwrap_or(now_s() as i64));
            } else {
                self.state = "connecting";
                self.connected_at = None;
                if f.get(1) == Some(&"GET_CONFIG") {
                    self.redirect = false; // a new push follows
                }
            }
        } else if let Some(rest) = line.strip_prefix(">BYTECOUNT:") {
            if let Some((a, b)) = rest.split_once(',') {
                if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                    (self.rx, self.tx) = (a, b);
                }
            }
        } else if let Some(rest) = line.strip_prefix(">LOG:") {
            let f: Vec<&str> = rest.splitn(3, ',').collect();
            let msg = f.get(2).copied().unwrap_or_default();
            if msg.contains("PUSH_REPLY")
                && msg
                    .split(',')
                    .any(|o| o.trim().starts_with("redirect-gateway"))
            {
                self.redirect = true;
            } else if msg.contains("AUTH_FAILED") {
                self.error = Some("Username or password not accepted.".into());
            } else if f.get(1) == Some(&"F") {
                self.error = Some(msg.trim().chars().take(150).collect());
            }
        }
        (None, false)
    }
}

/// One VPN as an `openvpn` process with its own TUN interface. The config reaches it through a
/// pipe (--config /dev/fd/N) and the username and password over its management socket when it
/// asks: none of it is written to disk. It sets its interface's address and MTU; the routes are
/// ours (--route-noexec): those it would add come back over the management socket as the VPN's
/// reaches.
pub struct OpenVpnLink {
    v: Vpn,
    ifname: String,
    binary: PathBuf,
    child: Option<Child>,
    dir: Option<PathBuf>,
    sock: Option<UnixStream>,
    shared: Arc<Mutex<OvpnState>>,
    tail: Arc<Mutex<VecDeque<String>>>,
}

impl OpenVpnLink {
    pub fn new(v: &Vpn, ifname: &str, binary: &str) -> Result<Self, String> {
        let binary =
            which(binary).ok_or_else(|| format!("{} is not installed", basename(binary)))?;
        Ok(Self {
            v: v.clone(),
            ifname: ifname.to_string(),
            binary,
            child: None,
            dir: None,
            sock: None,
            shared: Arc::new(Mutex::new(OvpnState::default())),
            tail: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    fn fail(&mut self, e: String) -> Result<(), String> {
        self.down();
        Err(e)
    }

    fn spawn(&mut self, sock: &Path) -> Result<(), String> {
        use std::os::unix::io::FromRawFd;
        use std::os::unix::process::CommandExt;
        let ovpn = self.v.ovpn.as_ref().ok_or("not an OpenVPN profile")?;
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err("openvpn did not start".into());
        }
        let (r, w) = (fds[0], fds[1]);
        let read_end = unsafe { std::fs::File::from_raw_fd(r) };
        {
            // fits the pipe's 64 KiB (OVPN_CONF_MAX); closed before openvpn reads it
            let mut write_end = unsafe { std::fs::File::from_raw_fd(w) };
            write_end
                .write_all(ovpn.config.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--config")
            .arg(format!("/dev/fd/{r}"))
            .args(["--dev", &self.ifname, "--dev-type", "tun", "--persist-tun"])
            .args(["--route-noexec", "--script-security", "1", "--auth-nocache"])
            .arg("--management")
            .arg(sock)
            .arg("unix")
            .args(["--management-hold", "--management-query-passwords"])
            .args(["--management-up-down", "--verb", "3"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // the read end, and only it, stays open in openvpn
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(r, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| "openvpn did not start".to_string())?;
        drop(read_end);
        if let Some(out) = child.stdout.take() {
            let tail = self.tail.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let mut t = tail.lock().unwrap();
                    if t.len() >= 20 {
                        t.pop_front();
                    }
                    t.push_back(line);
                }
            });
        }
        self.child = Some(child);
        Ok(())
    }

    fn why(&self) -> String {
        let tail = self.tail.lock().unwrap();
        tail.iter()
            .rev()
            .find_map(|t| {
                t.split_once("Options error:")
                    .map(|(_, e)| e.trim().to_string())
            })
            .map(|e| format!("openvpn: {}", e.chars().take(150).collect::<String>()))
            .unwrap_or_else(|| "openvpn did not start".into())
    }
}

fn ovpn_reader(
    stream: UnixStream,
    mut writer: UnixStream,
    shared: Arc<Mutex<OvpnState>>,
    creds: (Option<String>, Option<String>),
    ifname: String,
) {
    for line in BufReader::new(stream).lines().map_while(Result::ok) {
        let line = line.trim_end_matches('\r');
        let (answer, went_up) =
            shared
                .lock()
                .unwrap()
                .line(line, creds.0.as_deref(), creds.1.as_deref());
        if let Some(a) = answer {
            let _ = writer.write_all(a.as_bytes());
        }
        if went_up {
            // replies come back on this interface from anywhere: loose reverse-path check
            let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{ifname}/rp_filter"), "2");
        }
    }
}

impl Link for OpenVpnLink {
    fn up(&mut self) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!(
            "smxovpn-{}-{}-{nanos}",
            std::process::id(),
            self.ifname
        ));
        // 0700; holds the management socket only
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("openvpn did not start: {e}"))?;
        self.dir = Some(dir.clone());
        let sock = dir.join("m");
        if let Err(e) = self.spawn(&sock) {
            return self.fail(e);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() {
            let ended = self
                .child
                .as_mut()
                .is_none_or(|c| !matches!(c.try_wait(), Ok(None)));
            if ended || Instant::now() > deadline {
                std::thread::sleep(Duration::from_millis(100));
                let e = self.why();
                return self.fail(e);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let stream = match UnixStream::connect(&sock) {
            Ok(s) => s,
            Err(e) => return self.fail(format!("openvpn management: {e}")),
        };
        let (reader, mut writer) = match (stream.try_clone(), stream.try_clone()) {
            (Ok(r), Ok(w)) => (r, w),
            _ => return self.fail("openvpn management: no socket".into()),
        };
        if let Err(e) = writer.write_all(b"state on\nbytecount 5\nlog on\nhold release\n") {
            return self.fail(format!("openvpn management: {e}"));
        }
        let ovpn = self.v.ovpn.clone();
        let creds = ovpn.map(|o| (o.username, o.password)).unwrap_or_default();
        let (shared, ifname) = (self.shared.clone(), self.ifname.clone());
        std::thread::spawn(move || ovpn_reader(reader, writer, shared, creds, ifname));
        self.sock = Some(stream);
        Ok(())
    }

    fn status(&mut self) -> LinkStatus {
        let running = self
            .child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        let st = self.shared.lock().unwrap();
        if !running {
            return LinkStatus::error(
                st.error
                    .clone()
                    .unwrap_or_else(|| "OpenVPN process ended".into()),
            );
        }
        LinkStatus {
            state: if st.state == "up" { "up" } else { "connecting" },
            handshake: st.connected_at,
            rx: st.rx,
            tx: st.tx,
            error: None,
            pushed: st.pushed.clone(),
            ready: st.ready,
        }
    }

    fn down(&mut self) {
        if let Some(s) = self.sock.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        if let Some(mut c) = self.child.take() {
            if matches!(c.try_wait(), Ok(None)) {
                // the TUN interface goes with the process
                unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) };
                let deadline = Instant::now() + Duration::from_secs(5);
                while matches!(c.try_wait(), Ok(None)) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                if matches!(c.try_wait(), Ok(None)) {
                    let _ = c.kill();
                }
            }
            let _ = c.wait();
        }
        if let Some(d) = self.dir.take() {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    fn ifname(&self) -> &str {
        &self.ifname
    }
}

impl Drop for OpenVpnLink {
    fn drop(&mut self) {
        self.down();
    }
}

/// --vpn-backend test: a VPN that is "up" without any process, interface or route (for tests).
/// An OpenVPN one reports as pushed what its config's `#satmux-test-push` comments name.
pub struct TestLink {
    ifname: String,
    since: i64,
    pushed: Option<Pushed>,
}

impl TestLink {
    pub fn new(ifname: &str) -> Self {
        Self {
            ifname: ifname.to_string(),
            since: now_s() as i64,
            pushed: None,
        }
    }

    pub fn for_vpn(v: &Vpn, ifname: &str) -> Self {
        let mut link = Self::new(ifname);
        if let Some(o) = &v.ovpn {
            let (mut env, mut redirect, mut n, mut m) = (HashMap::new(), false, 0, 0);
            for line in o.config.lines() {
                let w: Vec<&str> = line.split_whitespace().collect();
                if w.first() != Some(&"#satmux-test-push") {
                    continue;
                }
                match w.get(1) {
                    Some(&"route") if w.len() >= 4 => {
                        n += 1;
                        env.insert(format!("route_network_{n}"), w[2].to_string());
                        env.insert(format!("route_netmask_{n}"), w[3].to_string());
                    }
                    Some(&"redirect-gateway") => redirect = true,
                    Some(&"dhcp-option") => {
                        m += 1;
                        env.insert(format!("foreign_option_{m}"), w[1..].join(" "));
                    }
                    _ => {}
                }
            }
            link.pushed = Some(pushed_from_env(&env, redirect));
        }
        link
    }
}

impl Link for TestLink {
    fn up(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn status(&mut self) -> LinkStatus {
        LinkStatus {
            state: "up",
            handshake: Some(self.since),
            rx: 0,
            tx: 0,
            error: None,
            pushed: self.pushed.clone(),
            ready: true,
        }
    }
    fn down(&mut self) {}
    fn ifname(&self) -> &str {
        &self.ifname
    }
}

pub fn run_quiet(cmd: &[&str]) {
    let _ = Command::new(cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

// ---------------- the VPNs of this server ----------------

#[derive(Clone, Default, PartialEq)]
struct Choice {
    exit: Option<String>,
    on: Vec<String>,
}

struct Running {
    link: Box<dyn Link>,
    /// Changes when the link is started again (a new interface: its routes go in again).
    seq: u64,
    /// Whether its interface is there (OpenVPN: only once it connected).
    ready: bool,
}

/// What is installed for one device address: (range, VPN id, link seq or 0 for a blackhole).
type Installed = Vec<(String, String, u64)>;

#[derive(Default)]
struct State {
    vpns: Vec<Vpn>,
    links: HashMap<String, Running>,
    errors: HashMap<String, String>,
    choice: HashMap<String, Choice>,
    routes: HashMap<String, Routes>,
    applied: HashMap<Ipv4Addr, Installed>,
    status_cached: HashMap<String, Value>,
    sync_gen: u64,
    link_seq: u64,
}

/// The VPNs that run on this server (in memory only), each device's choice, and the kernel routes
/// that carry it out. `run` runs an `ip` command, or is None when this relay does not set up
/// routing (loopback backend, --no-tun-setup, --vpn-backend test).
pub struct VpnManager {
    make_link: MakeLink,
    run: Option<Run>,
    tun_net: Option<Cidr>,
    unavailable: String,
    state: Mutex<State>,
    /// The push report's "vpns", kept current so the push answer never waits for a VPN to start.
    report: Mutex<Value>,
    /// Device address -> the routes installed in the kernel for it; read per packet.
    applied_nets: RwLock<HashMap<Ipv4Addr, Routes>>,
    any_applied: AtomicBool,
    any_vpn: AtomicBool,
    any_choice: AtomicBool,
    /// Set when what a VPN reaches or whether its interface is there changed: routes go in again.
    dirty: AtomicBool,
}

impl VpnManager {
    pub fn new(
        make_link: MakeLink,
        run: Option<Run>,
        tun_net: Option<Cidr>,
        unavailable: &str,
    ) -> Self {
        Self {
            make_link,
            run,
            tun_net,
            unavailable: unavailable.to_string(),
            state: Mutex::new(State::default()),
            report: Mutex::new(json!({})),
            applied_nets: RwLock::new(HashMap::new()),
            any_applied: AtomicBool::new(false),
            any_vpn: AtomicBool::new(false),
            any_choice: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
        }
    }

    /// Whether the routes must go in again since the last call (status() found a change).
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::Relaxed)
    }

    pub fn routing(&self) -> bool {
        self.run.is_some()
    }

    /// Whether this server runs any VPN (housekeeping checks them).
    pub fn active(&self) -> bool {
        self.any_vpn.load(Ordering::Relaxed)
    }

    /// Whether a new packet session may need routes (some device has a choice).
    pub fn wants_sync(&self) -> bool {
        self.run.is_some() && self.any_choice.load(Ordering::Relaxed)
    }

    fn run(&self, cmd: &[&str]) {
        if let Some(r) = &self.run {
            r(cmd);
        }
    }

    fn after_change(&self, st: &State) {
        self.any_vpn.store(!st.vpns.is_empty(), Ordering::Relaxed);
        self.any_choice
            .store(!st.choice.is_empty(), Ordering::Relaxed);
        let mut out = Map::new();
        for v in &st.vpns {
            let r = if let Some(e) = st.errors.get(&v.id) {
                json!({"state": "error", "error": e})
            } else {
                st.status_cached
                    .get(&v.id)
                    .cloned()
                    .unwrap_or_else(|| json!({"state": "connecting", "handshake_age": null}))
            };
            out.insert(v.id.clone(), r);
        }
        *self.report.lock().unwrap() = Value::Object(out);
    }

    // --- the push

    /// Brings the running VPNs in line with a push (blocking: run it off the event loop). Returns
    /// true when anything changed.
    pub fn configure(&self, items: &[Value]) -> bool {
        let mut want: Vec<Vpn> = vec![];
        for raw in items.iter().take(VPN_MAX) {
            match parse_vpn(raw) {
                Ok(v) => match want.iter_mut().find(|w| w.id == v.id) {
                    Some(w) => *w = v,
                    None => want.push(v),
                },
                Err(e) => log(&format!("VPN refused: {e}")),
            }
        }
        let mut st = self.state.lock().unwrap();
        if want == st.vpns {
            return false;
        }
        let old = std::mem::take(&mut st.vpns);
        for o in &old {
            let kept = want
                .iter_mut()
                .find(|w| w.id == o.id)
                .filter(|w| w.same_connection(o));
            let keep = kept.is_some();
            if let Some(w) = kept {
                w.learned = o.learned.clone(); // same tunnel: what it pushed still holds
            }
            if !keep {
                if let Some(mut r) = st.links.remove(&o.id) {
                    r.link.down();
                }
                st.errors.remove(&o.id);
                st.status_cached.remove(&o.id);
            }
        }
        drop(old); // removed VPNs (and their keys) are dropped here
        st.vpns = want;
        let start: Vec<Vpn> = st
            .vpns
            .iter()
            .filter(|v| !st.links.contains_key(&v.id) && !st.errors.contains_key(&v.id))
            .cloned()
            .collect();
        for v in &start {
            self.start(&mut st, v);
        }
        let devices: Vec<(String, Choice)> = st.choice.clone().into_iter().collect();
        for (d, c) in devices {
            set_choice(&mut st, &d, c.exit, c.on);
        }
        self.after_change(&st);
        true
    }

    fn start(&self, st: &mut State, v: &Vpn) {
        if !self.unavailable.is_empty() {
            st.errors.insert(v.id.clone(), self.unavailable.clone());
            return;
        }
        if let Some(x) = st.vpns.iter_mut().find(|x| x.id == v.id) {
            x.learned = Learned::default(); // a new tunnel: its server pushes again
        }
        let res = (self.make_link)(v, &v.ifname()).and_then(|mut link| link.up().map(|_| link));
        match res {
            Ok(link) => {
                st.link_seq += 1;
                let seq = st.link_seq;
                let ready = v.ovpn.is_none();
                st.links.insert(v.id.clone(), Running { link, seq, ready });
                st.errors.remove(&v.id);
                log(&format!("VPN {} up", v.label));
            }
            Err(e) => {
                let e: String = e.chars().take(200).collect();
                log(&format!("VPN {} not started: {e}", v.label));
                st.errors.insert(v.id.clone(), e);
            }
        }
    }

    /// Starts again the VPNs that failed or whose process ended (housekeeping, every minute).
    /// Some(true) when one came up; None when a push is being applied right now.
    pub fn retry(&self) -> Option<bool> {
        if !self.unavailable.is_empty() {
            return Some(false);
        }
        let mut st = self.state.try_lock().ok()?;
        let mut started = false;
        for v in st.vpns.clone() {
            if let Some(r) = st.links.get_mut(&v.id) {
                if r.link.status().state != "error" {
                    continue;
                }
                r.link.down();
                st.links.remove(&v.id);
            }
            self.start(&mut st, &v);
            started |= st.links.contains_key(&v.id);
        }
        self.after_change(&st);
        Some(started)
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap();
        for ip in st.applied.keys().copied().collect::<Vec<_>>() {
            self.clear(&mut st, ip);
        }
        for (_, mut r) in st.links.drain() {
            r.link.down();
        }
        *st = State::default();
        self.after_change(&st);
    }

    // --- devices

    /// POST /vpn/select {"exit": id or null, "on": [ids]}; a field left out stays as it is.
    pub fn select(&self, device: Option<&str>, body: &[u8]) -> (&'static str, Value) {
        let Some(device) = device else {
            return ("403 Forbidden", json!({"error": "only through the tunnel"}));
        };
        let req: Value = match serde_json::from_slice(if body.is_empty() { b"{}" } else { body }) {
            Ok(v @ Value::Object(_)) => v,
            _ => return ("400 Bad Request", json!({"error": "not JSON"})),
        };
        let mut st = self.state.lock().unwrap();
        let cur = st.choice.get(device).cloned().unwrap_or_default();
        let mine: Vec<&Vpn> = allowed(&st, device);
        let find = |id: &str| mine.iter().find(|v| v.id == id);
        let exit = match req.get("exit") {
            None => cur.exit.clone(),
            Some(Value::Null) => None,
            Some(Value::String(s)) if find(s).is_some_and(|v| v.is_exit()) => Some(s.clone()),
            Some(_) => {
                return (
                    "400 Bad Request",
                    json!({"error": "not an exit for this device"}),
                )
            }
        };
        let on = match req.get("on") {
            None => cur.on.clone(),
            Some(Value::Array(a)) => {
                let mut ids = vec![];
                for x in a {
                    match x.as_str() {
                        Some(s) if find(s).is_some_and(|v| !v.is_exit()) => ids.push(s.to_string()),
                        _ => return ("400 Bad Request", json!({"error": "unknown VPN"})),
                    }
                }
                ids
            }
            Some(_) => return ("400 Bad Request", json!({"error": "unknown VPN"})),
        };
        set_choice(&mut st, device, exit, on);
        self.after_change(&st);
        ("200 OK", device_doc(&st, device))
    }

    /// GET /vpn.json: the VPNs this device may use here (never a key), its choice and overlaps.
    pub fn device_doc(&self, device: &str) -> Value {
        device_doc(&self.state.lock().unwrap(), device)
    }

    /// Where a destination goes for a device by its current choice.
    #[cfg(test)]
    pub fn lookup(&self, device: &str, dst: Ipv4Addr) -> Option<String> {
        let st = self.state.lock().unwrap();
        lookup(st.routes.get(device)?, dst).map(str::to_string)
    }

    /// The same by the routes installed in the kernel for this device address (called per packet).
    /// Only these may widen the egress policy, so nothing private leaks out the usual way before
    /// the routes are in place.
    pub fn installed(&self, ip: Ipv4Addr, dst: Ipv4Addr) -> bool {
        if !self.any_applied.load(Ordering::Relaxed) {
            return false;
        }
        self.applied_nets
            .read()
            .unwrap()
            .get(&ip)
            .is_some_and(|r| lookup(r, dst).is_some())
    }

    pub fn is_applied(&self, ip: Ipv4Addr) -> bool {
        self.any_applied.load(Ordering::Relaxed)
            && self.applied_nets.read().unwrap().contains_key(&ip)
    }

    /// The push report's "vpns": the last status per VPN (no blocking).
    pub fn report(&self) -> Value {
        self.report.lock().unwrap().clone()
    }

    // --- status, for the push report

    /// id -> {state: up | connecting | error, handshake_age, rx, tx, error} (blocking). OpenVPN
    /// also: the routes, DNS servers and domains its server pushed, and handshake_age counts from
    /// when it connected. When what a VPN reaches or whether its interface is there changed, the
    /// devices' routes are worked out again (take_dirty). None when a push is being applied now.
    pub fn status(&self) -> Option<Value> {
        let mut st = self.state.try_lock().ok()?;
        let now = now_s();
        let mut out = HashMap::new();
        let mut doc = Map::new();
        let mut moved = false;
        for v in st.vpns.clone() {
            let mut pushed = None;
            let s = match st.links.get_mut(&v.id) {
                None => {
                    let e = st
                        .errors
                        .get(&v.id)
                        .cloned()
                        .unwrap_or_else(|| "not running".into());
                    json!({"state": "error", "error": e})
                }
                Some(r) => {
                    let s = r.link.status();
                    let ready = s.ready && s.state != "error";
                    if ready != r.ready {
                        r.ready = ready;
                        moved = true;
                    }
                    pushed = s.pushed;
                    let age = s.handshake.map(|h| (now - h as f64).max(0.0) as i64);
                    let mut o = json!({"state": s.state, "handshake_age": age});
                    match s.error {
                        Some(e) => o["error"] = json!(e),
                        None => {
                            o["rx"] = json!(s.rx);
                            o["tx"] = json!(s.tx);
                        }
                    }
                    o
                }
            };
            let mut s = s;
            if let Some(x) = st.vpns.iter_mut().find(|x| x.id == v.id) {
                if pushed.is_some() && pushed != x.learned.0 {
                    x.learned = Learned(pushed);
                    moved = true;
                }
                if let (Some(p), Some(o)) = (&x.learned.0, s.as_object_mut()) {
                    o.insert(
                        "routes".into(),
                        json!(p.routes.iter().map(Cidr::to_string).collect::<Vec<_>>()),
                    );
                    o.insert("dns".into(), json!(p.dns));
                    o.insert("domains".into(), json!(p.domains));
                }
            }
            doc.insert(v.id.clone(), s.clone());
            out.insert(v.id.clone(), s);
        }
        st.status_cached = out;
        if moved {
            // kept as chosen: a VPN may reach more now
            let choices: Vec<(String, Choice)> = st.choice.clone().into_iter().collect();
            for (d, c) in choices {
                let r = routes(&st.vpns, c.exit.as_deref(), &c.on);
                st.routes.insert(d, r);
            }
            self.dirty.store(true, Ordering::Relaxed);
        }
        self.after_change(&st);
        Some(Value::Object(doc))
    }

    // --- kernel routes, per device address

    fn table(&self, ip: Ipv4Addr) -> u32 {
        let base = match self.tun_net {
            Some(Cidr::V4(n, _)) => n,
            _ => 0,
        };
        TABLE_BASE.wrapping_add(u32::from(ip).wrapping_sub(base))
    }

    /// Installs each device address's routes (sessions: address -> device). Blocking; a snapshot
    /// older than one already applied is skipped.
    pub fn sync_sessions(&self, sessions: &HashMap<Ipv4Addr, String>, gen: u64) {
        if self.run.is_none() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        if gen < st.sync_gen {
            return;
        }
        st.sync_gen = gen;
        let mut want: HashMap<Ipv4Addr, Routes> = HashMap::new();
        for (ip, dev) in sessions {
            if let Some(r) = st.routes.get(dev).filter(|r| !r.is_empty()) {
                want.insert(*ip, r.clone());
            }
        }
        for ip in st.applied.keys().copied().collect::<Vec<_>>() {
            if !want.contains_key(&ip) {
                self.clear(&mut st, ip);
            }
        }
        let mut ips: Vec<&Ipv4Addr> = want.keys().collect();
        ips.sort();
        for ip in ips {
            let routes = &want[ip];
            let target: Installed = routes
                .iter()
                .map(|(n, vid)| {
                    let seq = st.links.get(vid).filter(|r| r.ready).map_or(0, |r| r.seq);
                    (n.to_string(), vid.clone(), seq)
                })
                .collect();
            // a blackholed VPN is installed again once it runs
            if st.applied.get(ip) != Some(&target) {
                self.install(&mut st, *ip, routes, target);
            }
        }
    }

    fn install(&self, st: &mut State, ip: Ipv4Addr, routes: &Routes, target: Installed) {
        let t = self.table(ip).to_string();
        let tun_net = self.tun_net.map(|n| n.to_string()).unwrap_or_default();
        let from = format!("{ip}/32");
        let prio = RULE_PRIORITY.to_string();
        self.run(&["ip", "route", "flush", "table", &t]);
        for (net, vid) in routes {
            let net = net.to_string();
            // A VPN that is not running drops its traffic rather than letting it out the usual way.
            self.run(&[
                "ip",
                "route",
                "replace",
                "blackhole",
                &net,
                "table",
                &t,
                "metric",
                FALLBACK_METRIC,
            ]);
            if let Some(r) = st.links.get(vid).filter(|r| r.ready) {
                self.run(&[
                    "ip",
                    "route",
                    "replace",
                    &net,
                    "dev",
                    r.link.ifname(),
                    "table",
                    &t,
                ]);
            }
        }
        self.run(&["ip", "route", "replace", "throw", &tun_net, "table", &t]);
        self.run(&["ip", "rule", "del", "from", &from, "lookup", &t]);
        self.run(&[
            "ip", "rule", "add", "from", &from, "lookup", &t, "priority", &prio,
        ]);
        st.applied.insert(ip, target);
        self.applied_nets
            .write()
            .unwrap()
            .insert(ip, routes.clone());
        self.any_applied.store(true, Ordering::Relaxed);
    }

    fn clear(&self, st: &mut State, ip: Ipv4Addr) {
        let t = self.table(ip).to_string();
        let from = format!("{ip}/32");
        self.run(&["ip", "rule", "del", "from", &from, "lookup", &t]);
        self.run(&["ip", "route", "flush", "table", &t]);
        st.applied.remove(&ip);
        let mut nets = self.applied_nets.write().unwrap();
        nets.remove(&ip);
        self.any_applied.store(!nets.is_empty(), Ordering::Relaxed);
    }
}

fn allowed<'a>(st: &'a State, device: &str) -> Vec<&'a Vpn> {
    st.vpns
        .iter()
        .filter(|v| v.devices.iter().any(|d| d == device))
        .collect()
}

fn set_choice(st: &mut State, device: &str, exit: Option<String>, on: Vec<String>) {
    let (exit, on) = {
        let mine = allowed(st, device);
        let find = |id: &str| mine.iter().find(|v| v.id == id).copied();
        let exit = exit.filter(|e| find(e).is_some_and(Vpn::is_exit));
        let mut seen = HashSet::new();
        let on: Vec<String> = on
            .into_iter()
            .filter(|i| seen.insert(i.clone()) && find(i).is_some_and(|v| !v.is_exit()))
            .collect();
        (exit, on)
    };
    if exit.is_none() && on.is_empty() {
        st.choice.remove(device);
        st.routes.remove(device);
        return;
    }
    let r = routes(&st.vpns, exit.as_deref(), &on);
    st.choice.insert(device.to_string(), Choice { exit, on });
    st.routes.insert(device.to_string(), r);
}

fn device_doc(st: &State, device: &str) -> Value {
    let mine = allowed(st, device);
    let choice = st.choice.get(device).cloned().unwrap_or_default();
    let chosen: Vec<&Vpn> = mine
        .iter()
        .copied()
        .filter(|v| choice.exit.as_deref() == Some(v.id.as_str()) || choice.on.contains(&v.id))
        .collect();
    let vpns: Vec<Value> = mine
        .iter()
        .map(|v| {
            let state = st
                .status_cached
                .get(&v.id)
                .and_then(|s| s.get("state"))
                .cloned()
                .unwrap_or_else(|| {
                    json!(if st.errors.contains_key(&v.id) {
                        "error"
                    } else {
                        "connecting"
                    })
                });
            json!({"id": v.id, "label": v.label, "exit": v.is_exit(),
                   "cidrs": v.all_cidrs().iter().map(Cidr::to_string).collect::<Vec<_>>(),
                   "dns": v.all_of(&v.dns, |p| &p.dns),
                   "domains": v.all_of(&v.domains, |p| &p.domains), "state": state})
        })
        .collect();
    let overlaps: Vec<Value> = overlaps(&chosen)
        .into_iter()
        .map(|(a, b, x, y)| json!({"a": a, "b": b, "cidr_a": x, "cidr_b": y}))
        .collect();
    json!({"vpns": vpns, "exit": choice.exit, "on": choice.on, "overlaps": overlaps})
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    pub fn b64(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// An obviously fake WireGuard key (32 equal bytes).
    pub fn fake_key(n: u8) -> String {
        b64(&[n; 32])
    }

    pub fn relay_vpn(id: &str, cidrs: &[&str], devices: &[&str], label: &str) -> Value {
        json!({"id": id, "label": label, "type": "wireguard", "devices": devices,
               "interface": {"private_key": fake_key(1), "addresses": ["198.51.100.2/32"],
                             "dns": ["198.51.100.1"], "domains": ["corp.example.com"]},
               "peer": {"public_key": fake_key(2), "endpoint": "198.51.100.7:51820",
                        "allowed_ips": cidrs}})
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    struct FakeLink {
        ifname: String,
        broken: bool,
        downs: Arc<Mutex<Vec<String>>>,
    }

    impl Link for FakeLink {
        fn up(&mut self) -> Result<(), String> {
            if self.broken {
                Err("amneziawg-go is not installed".into())
            } else {
                Ok(())
            }
        }
        fn status(&mut self) -> LinkStatus {
            LinkStatus {
                state: "up",
                handshake: Some(now_s() as i64 - 5),
                rx: 10,
                tx: 20,
                error: None,
                pushed: None,
                ready: true,
            }
        }
        fn down(&mut self) {
            self.downs.lock().unwrap().push(self.ifname.clone());
        }
        fn ifname(&self) -> &str {
            &self.ifname
        }
    }

    struct Fixture {
        m: VpnManager,
        cmds: Arc<Mutex<Vec<String>>>,
        downs: Arc<Mutex<Vec<String>>>,
    }

    fn manager() -> Fixture {
        let cmds = Arc::new(Mutex::new(vec![]));
        let downs = Arc::new(Mutex::new(vec![]));
        let (c2, d2) = (cmds.clone(), downs.clone());
        let make: MakeLink = Box::new(move |v, ifname| {
            Ok(Box::new(FakeLink {
                ifname: ifname.to_string(),
                broken: v.label == "broken",
                downs: d2.clone(),
            }) as Box<dyn Link>)
        });
        let run: Run = Box::new(move |c| c2.lock().unwrap().push(c.join(" ")));
        Fixture {
            m: VpnManager::new(
                make,
                Some(run),
                Some(Cidr::parse("192.0.2.0/24").unwrap()),
                "",
            ),
            cmds,
            downs,
        }
    }

    #[test]
    fn parse_like_python() {
        let mut raw = relay_vpn("office", &["198.51.100.5/24", "::/0"], &["phone", "x"], "");
        raw["devices"] = json!(["phone", 3]);
        raw["interface"]["domains"] = json!(["Corp.Example.com."]);
        raw["interface"]["mtu"] = json!(70000);
        raw["peer"]["keepalive"] = json!(21);
        let v = parse_vpn(&raw).unwrap();
        assert_eq!(v.label, "office");
        assert_eq!(v.devices, vec!["phone"]);
        assert_eq!(v.domains, vec!["corp.example.com"]);
        assert_eq!((v.mtu, v.keepalive), (1420, 21));
        assert_eq!(
            v.allowed_ips
                .iter()
                .map(Cidr::to_string)
                .collect::<Vec<_>>(),
            vec!["198.51.100.0/24", "::/0"]
        );
        assert!(v.is_exit());
        assert_eq!(v.cidrs().count(), 1);
        for (field, value, err) in [
            ("id", json!("bad id!"), "bad id"),
            ("id", json!("x".repeat(17)), "bad id"),
            ("type", json!("pptp"), "bad type"),
            ("type", json!("openvpn"), "bad fields"), // no config
        ] {
            let mut r = relay_vpn("office", &["198.51.100.0/24"], &[], "x");
            r[field] = value;
            assert_eq!(parse_vpn(&r).err().unwrap(), err);
        }
        let mut r = relay_vpn("office", &["198.51.100.0/24"], &[], "x");
        r["peer"]["endpoint"] = json!("198.51.100.7");
        assert_eq!(parse_vpn(&r).err().unwrap(), "bad endpoint");
        r["peer"]["endpoint"] = json!("198.51.100.7:70000");
        assert_eq!(parse_vpn(&r).err().unwrap(), "bad endpoint");
        let mut r = relay_vpn("office", &["198.51.100.0/24"], &[], "x");
        r["interface"]["private_key"] = json!(b64(&[1; 16]));
        assert_eq!(parse_vpn(&r).err().unwrap(), "key is not 32 bytes");
        r["interface"]["private_key"] = json!("nope");
        assert!(parse_vpn(&r).is_err());
        let mut r = relay_vpn("office", &[], &[], "x");
        assert!(parse_vpn(&r).err().unwrap().contains("IPv4"));
        r["peer"]["allowed_ips"] = json!(["198.51.100.0/24"]);
        r["interface"]["addresses"] = json!(["2001:db8::2/128"]);
        assert!(parse_vpn(&r).err().unwrap().contains("IPv4"));
    }

    #[test]
    fn longest_prefix_wins_and_equal_prefixes_go_to_the_first() {
        let vpns: Vec<Vpn> = [
            relay_vpn("exit", &["0.0.0.0/0", "::/0"], &["phone"], ""),
            relay_vpn("office", &["198.51.100.0/24"], &["phone"], ""),
            relay_vpn(
                "lab",
                &["198.51.100.128/25", "198.51.100.0/24"],
                &["phone"],
                "",
            ),
        ]
        .iter()
        .map(|v| parse_vpn(v).unwrap())
        .collect();
        let r = routes(&vpns, Some("exit"), &["office".into(), "lab".into()]);
        let shown: Vec<(String, &str)> =
            r.iter().map(|(n, v)| (n.to_string(), v.as_str())).collect();
        assert_eq!(
            shown,
            vec![
                ("198.51.100.128/25".to_string(), "lab"),
                ("198.51.100.0/24".to_string(), "office"),
                ("0.0.0.0/0".to_string(), "exit")
            ]
        );
        assert_eq!(lookup(&r, ip("198.51.100.130")), Some("lab"));
        assert_eq!(lookup(&r, ip("198.51.100.9")), Some("office"));
        assert_eq!(lookup(&r, ip("203.0.113.9")), Some("exit"));
        let split = routes(&vpns, None, &["lab".into()]);
        assert_eq!(lookup(&split, ip("203.0.113.9")), None);
        assert_eq!(lookup(&split, ip("198.51.100.200")), Some("lab"));
        assert!(routes(&vpns, None, &[]).is_empty());
        let all: Vec<&Vpn> = vpns.iter().collect();
        let o = overlaps(&all);
        assert!(o.contains(&(
            "office".into(),
            "lab".into(),
            "198.51.100.0/24".into(),
            "198.51.100.128/25".into()
        )));
        assert!(o.iter().all(|x| x.0 != "exit" && x.1 != "exit"));
        assert!(vpns[0].is_exit() && !vpns[2].is_exit());
    }

    #[test]
    fn configure_brings_vpns_up_and_down() {
        let f = manager();
        let m = &f.m;
        assert!(m.configure(&[
            relay_vpn("office", &["198.51.100.0/24"], &["phone"], "office"),
            relay_vpn("bad id!", &["198.51.100.0/24"], &["phone"], "x"),
            relay_vpn("broken", &["203.0.113.0/26"], &["phone"], "broken"),
        ]));
        {
            let st = m.state.lock().unwrap();
            assert_eq!(
                st.vpns.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
                ["office", "broken"]
            );
            assert_eq!(st.links["office"].link.ifname(), "smxvoffice");
            assert_eq!(st.errors["broken"], "amneziawg-go is not installed");
        }
        assert!(!m.configure(&[
            relay_vpn("office", &["198.51.100.0/24"], &["phone"], "office"),
            relay_vpn("broken", &["203.0.113.0/26"], &["phone"], "broken"),
        ]));
        let st = m.status().unwrap();
        assert_eq!(
            st["office"],
            json!({"state": "up", "handshake_age": 5, "rx": 10, "tx": 20})
        );
        assert_eq!(
            st["broken"],
            json!({"state": "error", "error": "amneziawg-go is not installed"})
        );
        assert_eq!(m.report(), st);
        let seq = m.state.lock().unwrap().links["office"].seq;
        assert!(m.configure(&[
            relay_vpn("office", &["198.51.100.0/24"], &["laptop"], "HQ"),
            relay_vpn("broken", &["203.0.113.0/26"], &["phone"], "broken"),
        ]));
        {
            let st = m.state.lock().unwrap();
            assert_eq!(
                st.links["office"].seq, seq,
                "a new label keeps the tunnel up"
            );
            assert_eq!(st.vpns[0].label, "HQ");
        }
        assert!(m.configure(&[relay_vpn(
            "office",
            &["198.51.100.0/25"],
            &["phone"],
            "office"
        )]));
        assert_eq!(
            *f.downs.lock().unwrap(),
            vec!["smxvoffice"],
            "a changed profile restarts"
        );
        assert!(m.state.lock().unwrap().links["office"].seq != seq);
        assert!(m.configure(&[]));
        assert_eq!(f.downs.lock().unwrap().len(), 2);
        let st = m.state.lock().unwrap();
        assert!(st.vpns.is_empty() && st.links.is_empty());
        drop(st);
        assert_eq!(m.report(), json!({}));
    }

    #[test]
    fn device_choice_through_the_gateway_api() {
        let f = manager();
        let m = &f.m;
        m.configure(&[
            relay_vpn("exit", &["0.0.0.0/0"], &["phone"], "exit"),
            relay_vpn(
                "office",
                &["198.51.100.0/24"],
                &["phone", "laptop"],
                "office",
            ),
            relay_vpn("lab", &["198.51.100.128/25"], &["phone"], "lab"),
        ]);
        let sel = |d: Option<&str>, b: &str| m.select(d, b.as_bytes());
        assert!(sel(None, r#"{"exit":"exit"}"#).0.starts_with("403"));
        assert!(sel(Some("phone"), "[1]").0.starts_with("400"));
        assert!(sel(Some("phone"), r#"{"exit":"office"}"#)
            .0
            .starts_with("400"));
        assert!(sel(Some("phone"), r#"{"on":["exit"]}"#)
            .0
            .starts_with("400"));
        assert!(sel(Some("laptop"), r#"{"on":["lab"]}"#)
            .0
            .starts_with("400"));
        assert!(sel(Some("phone"), r#"{"on":"office"}"#)
            .0
            .starts_with("400"));
        let (code, doc) = sel(Some("phone"), r#"{"exit":"exit","on":["office","lab"]}"#);
        assert_eq!(code, "200 OK");
        assert_eq!(
            (doc["exit"].clone(), doc["on"].clone()),
            (json!("exit"), json!(["office", "lab"]))
        );
        assert_eq!(
            doc["overlaps"],
            json!([{"a": "office", "b": "lab", "cidr_a": "198.51.100.0/24", "cidr_b": "198.51.100.128/25"}])
        );
        assert_eq!(doc["vpns"][0]["exit"], json!(true));
        assert_eq!(
            doc["vpns"][1],
            json!({"id": "office", "label": "office", "exit": false, "cidrs": ["198.51.100.0/24"],
                   "dns": ["198.51.100.1"], "domains": ["corp.example.com"], "state": "connecting"})
        );
        let text = doc.to_string();
        assert!(
            !text.contains(&fake_key(1)) && !text.contains(&fake_key(2)),
            "devices never see a key"
        );
        assert_eq!(
            m.lookup("phone", ip("198.51.100.130")).as_deref(),
            Some("lab")
        );
        assert_eq!(
            m.lookup("phone", ip("203.0.113.77")).as_deref(),
            Some("exit")
        );
        assert_eq!(
            sel(Some("phone"), r#"{"on":["office"]}"#).1["exit"],
            json!("exit"),
            "a field left out stays"
        );
        assert_eq!(m.lookup("laptop", ip("198.51.100.1")), None);
        assert_eq!(sel(Some("laptop"), r#"{"on":["office"]}"#).0, "200 OK");
        // the push takes the office VPN away from the phone: its choice follows
        m.configure(&[
            relay_vpn("exit", &["0.0.0.0/0"], &["phone"], "exit"),
            relay_vpn("office", &["198.51.100.0/24"], &["laptop"], "office"),
        ]);
        {
            let st = m.state.lock().unwrap();
            assert!(
                st.choice["phone"]
                    == Choice {
                        exit: Some("exit".into()),
                        on: vec![]
                    }
            );
            assert!(
                st.choice["laptop"]
                    == Choice {
                        exit: None,
                        on: vec!["office".into()]
                    }
            );
        }
        assert_eq!(
            sel(Some("phone"), r#"{"exit":null}"#).1["exit"],
            Value::Null
        );
        assert!(!m.state.lock().unwrap().choice.contains_key("phone"));
    }

    #[test]
    fn routes_per_device_address() {
        let f = manager();
        let m = &f.m;
        m.configure(&[
            relay_vpn("exit", &["0.0.0.0/0"], &["phone"], "exit"),
            relay_vpn("office", &["198.51.100.0/24"], &["phone"], "office"),
            relay_vpn("down", &["203.0.113.0/26"], &["phone"], "broken"),
        ]);
        m.select(
            Some("phone"),
            br#"{"exit": "exit", "on": ["office", "down"]}"#,
        );
        let sessions: HashMap<Ipv4Addr, String> = [
            (ip("192.0.2.5"), "phone".into()),
            (ip("192.0.2.6"), "laptop".into()),
        ]
        .into();
        m.sync_sessions(&sessions, 1);
        let t = TABLE_BASE + 5;
        let bh =
            |n: &str| format!("ip route replace blackhole {n} table {t} metric {FALLBACK_METRIC}");
        assert_eq!(
            *f.cmds.lock().unwrap(),
            vec![
                format!("ip route flush table {t}"),
                bh("203.0.113.0/26"), // not running: dropped, never out the usual way
                bh("198.51.100.0/24"),
                format!("ip route replace 198.51.100.0/24 dev smxvoffice table {t}"),
                bh("0.0.0.0/0"),
                format!("ip route replace 0.0.0.0/0 dev smxvexit table {t}"),
                format!("ip route replace throw 192.0.2.0/24 table {t}"),
                format!("ip rule del from 192.0.2.5/32 lookup {t}"),
                format!("ip rule add from 192.0.2.5/32 lookup {t} priority {RULE_PRIORITY}"),
            ]
        );
        assert!(m.installed(ip("192.0.2.5"), ip("198.51.100.7")));
        assert!(!m.installed(ip("192.0.2.6"), ip("198.51.100.7")));
        f.cmds.lock().unwrap().clear();
        m.sync_sessions(&sessions, 0);
        assert!(
            f.cmds.lock().unwrap().is_empty(),
            "an older snapshot is skipped"
        );
        m.sync_sessions(&sessions, 2);
        assert!(f.cmds.lock().unwrap().is_empty(), "nothing changed");
        // a VPN started again (new interface) gets its routes again
        m.configure(&[
            relay_vpn("exit", &["0.0.0.0/0"], &["phone"], "exit"),
            relay_vpn("office", &["198.51.100.0/23"], &["phone"], "office"),
            relay_vpn("down", &["203.0.113.0/26"], &["phone"], "broken"),
        ]);
        m.sync_sessions(&sessions, 3);
        assert!(f.cmds.lock().unwrap().contains(&format!(
            "ip route replace 198.51.100.0/23 dev smxvoffice table {t}"
        )));
        f.cmds.lock().unwrap().clear();
        m.select(Some("phone"), br#"{"exit": null, "on": []}"#);
        m.sync_sessions(&sessions, 4);
        assert_eq!(
            *f.cmds.lock().unwrap(),
            vec![
                format!("ip rule del from 192.0.2.5/32 lookup {t}"),
                format!("ip route flush table {t}")
            ]
        );
        assert!(!m.installed(ip("192.0.2.5"), ip("198.51.100.7")));
        assert!(!m.is_applied(ip("192.0.2.5")));
    }

    #[test]
    fn unavailable_says_why() {
        let make: MakeLink = Box::new(|_, n| Ok(Box::new(TestLink::new(n)) as Box<dyn Link>));
        let m = VpnManager::new(make, None, None, "packet mode is off on this server");
        assert!(m.configure(&[relay_vpn(
            "office",
            &["198.51.100.0/24"],
            &["phone"],
            "office"
        )]));
        assert_eq!(
            m.report(),
            json!({"office": {"state": "error", "error": "packet mode is off on this server"}})
        );
        assert_eq!(m.retry(), Some(false));
        assert_eq!(m.device_doc("phone")["vpns"][0]["state"], json!("error"));
    }

    #[test]
    fn uapi_request() {
        let mut raw = relay_vpn("office", &["198.51.100.0/24"], &[], "office");
        raw["peer"]["preshared_key"] = json!(fake_key(3));
        raw["peer"]["keepalive"] = json!(21);
        let wg = parse_vpn(&raw).unwrap();
        let text = uapi_set(&wg, "198.51.100.7:51820").unwrap();
        assert!(text.starts_with("set=1\n") && text.ends_with("\n\n"));
        assert!(text.contains(&format!("private_key={}", "01".repeat(32))));
        assert!(text.contains(&format!("public_key={}", "02".repeat(32))));
        assert!(text.contains(&format!("preshared_key={}", "03".repeat(32))));
        assert!(text.contains("endpoint=198.51.100.7:51820\npersistent_keepalive_interval=21\nreplace_allowed_ips=true\nallowed_ip=198.51.100.0/24"));
        assert!(!text.contains("jc="));
        let mut raw = relay_vpn("away", &["0.0.0.0/0", "::/0"], &[], "Away");
        raw["type"] = json!("amneziawg");
        raw["interface"]["awg"] = json!({"h4": 4567890, "jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 68,
                                         "h1": 1234567, "h2": 2345678, "h3": 3456789, "x": 1});
        let awg = parse_vpn(&raw).unwrap();
        let text = uapi_set(&awg, "[2001:db8::7]:443").unwrap();
        assert!(text.contains("\njc=4\njmin=40\njmax=70\ns1=15\ns2=68\nh1=1234567\nh2=2345678\nh3=3456789\nh4=4567890\npublic_key="));
        assert!(text.contains("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"));
        assert_eq!(
            resolve_endpoint("198.51.100.7:51820").unwrap(),
            "198.51.100.7:51820"
        );
        assert_eq!(
            resolve_endpoint("[2001:db8::7]:443").unwrap(),
            "[2001:db8::7]:443"
        );
    }

    #[test]
    fn missing_binary_is_named() {
        let v = parse_vpn(&relay_vpn("office", &["198.51.100.0/24"], &[], "office")).unwrap();
        let e = WgGoLink::new(
            &v,
            "smxvoffice",
            "/nonexistent/wireguard-go",
            "/nonexistent/amneziawg-go",
        )
        .err()
        .unwrap();
        assert_eq!(e, "wireguard-go is not installed");
    }

    /// A real wireguard-go: needs root, /dev/net/tun and wireguard-go in PATH (SATMUX_WG_TEST=1).
    #[test]
    fn real_wireguard_go() {
        if std::env::var("SATMUX_WG_TEST").is_err() {
            return;
        }
        let mut raw = relay_vpn("wgtest", &["198.51.100.0/24"], &[], "Test");
        raw["peer"]["preshared_key"] = json!(fake_key(3));
        let v = parse_vpn(&raw).unwrap();
        let mut link = WgGoLink::new(&v, "smxvwgtest", "wireguard-go", "amneziawg-go").unwrap();
        link.up().unwrap();
        let s = link.status();
        assert_eq!((s.state, s.error), ("connecting", None));
        let got = link.uapi("get=1\n\n", Duration::from_secs(1)).unwrap();
        assert!(got.contains(&format!("public_key={}", "02".repeat(32))));
        assert!(got.contains("endpoint=198.51.100.7:51820"));
        assert!(got.contains("allowed_ip=198.51.100.0/24"));
        let addr = Command::new("ip")
            .args(["-4", "addr", "show", "dev", "smxvwgtest"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&addr.stdout).contains("198.51.100.2/32"));
        link.down();
        assert_eq!(link.status().state, "error");
        assert!(
            !Path::new("/sys/class/net/smxvwgtest").exists(),
            "the interface goes with the process"
        );
    }

    pub fn relay_ovpn(
        id: &str,
        cidrs: &[&str],
        pushes: &[&str],
        creds: Option<(&str, &str)>,
    ) -> Value {
        let mut config = String::from("client\nremote vpn.example.com 1194\nauth-user-pass\n");
        for p in pushes {
            config.push_str(&format!("#satmux-test-push {p}\n"));
        }
        config.push_str(
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n",
        );
        let mut o = json!({"config": config});
        if let Some((u, p)) = creds {
            o["username"] = json!(u);
            o["password"] = json!(p);
        }
        json!({"id": id, "label": id, "type": "openvpn", "devices": ["phone"],
               "interface": {"dns": ["198.51.100.1"], "domains": []},
               "peer": {"endpoint": "vpn.example.com:1194", "proto": "udp", "allowed_ips": cidrs},
               "openvpn": o})
    }

    fn strs(c: &[Cidr]) -> Vec<String> {
        c.iter().map(Cidr::to_string).collect()
    }

    #[test]
    fn openvpn_entries_like_python() {
        let v = parse_vpn(&relay_ovpn(
            "office",
            &["198.51.100.0/24"],
            &[],
            Some(("alice", "s3cret")),
        ))
        .unwrap();
        let o = v.ovpn.as_ref().unwrap();
        assert_eq!(
            (o.username.as_deref(), o.password.as_deref()),
            (Some("alice"), Some("s3cret"))
        );
        assert_eq!(
            (v.kind.as_str(), v.endpoint.as_str()),
            ("openvpn", "vpn.example.com:1194")
        );
        assert!(!v.is_exit() && v.cidrs().count() == 1);
        let mut bad = relay_ovpn("x", &[], &[], None);
        bad["openvpn"]["config"] = json!("client\nup /bin/sh\n");
        assert!(parse_vpn(&bad).is_err());
        let mut bad = relay_ovpn("x", &[], &[], None);
        bad["openvpn"]["password"] = json!("a\nb");
        assert_eq!(parse_vpn(&bad).err().unwrap(), "bad password");
        let mut bad = relay_ovpn("x", &[], &[], None);
        bad["peer"]["endpoint"] = json!("vpn.example.com");
        assert_eq!(parse_vpn(&bad).err().unwrap(), "bad endpoint");
        for config in [
            "client\nup /bin/sh\n",
            "client\n\"up\" /bin/sh\n",
            "client\n--up /bin/sh\n",
            "client\nUP x\n",
            "client\nauth-user-pass /etc/shadow\n",
            "client\nca /etc/ssl/ca.pem\n",
            "client\n<up>\nx\n</up>\n",
            "client\n<ca>\nx\n",
            "client\n<ca>\n<key>\n</ca>\n",
            "client\ndev tap\n",
            "",
        ] {
            assert!(ovpn_check(config).is_err(), "{config}");
        }
        assert!(ovpn_check(&"x".repeat(40000)).is_err());
        assert!(ovpn_check("client\nremote vpn.example.com 1194\nkey-direction 1\n<tls-crypt>\nab\n</tls-crypt>\n#satmux-test-push x\n").is_ok());
    }

    #[test]
    fn management_lines() {
        assert_eq!(mgmt_quote("pa ss\"wo\\rd"), "\"pa ss\\\"wo\\\\rd\"");
        let mut st = OvpnState::default();
        let creds = (Some("alice"), Some("pa ss\"word"));
        let mut sent = vec![];
        let mut up = false;
        for line in [
            ">HOLD:Waiting for hold release:0",
            ">PASSWORD:Need 'Auth' username/password",
            ">STATE:1797233979,GET_CONFIG,,,,,,",
            ">LOG:1797233979,,PUSH: Received control message: 'PUSH_REPLY,route 203.0.113.0 255.255.255.128,redirect-gateway def1'",
            ">UPDOWN:UP",
            ">UPDOWN:ENV,route_network_1=203.0.113.0",
            ">UPDOWN:ENV,route_netmask_1=255.255.255.128",
            ">UPDOWN:ENV,route_gateway_1=198.51.100.1",
            ">UPDOWN:ENV,route_network_2=203.0.113.0",
            ">UPDOWN:ENV,route_netmask_2=255.255.255.0",
            ">UPDOWN:ENV,route_gateway_2=192.0.2.1",
            ">UPDOWN:ENV,route_net_gateway=192.0.2.1",
            ">UPDOWN:ENV,foreign_option_1=dhcp-option DNS 198.51.100.1",
            ">UPDOWN:ENV,foreign_option_2=dhcp-option DOMAIN Corp.Example.com",
            ">UPDOWN:ENV,END",
            ">STATE:1797233980,CONNECTED,SUCCESS,198.51.100.2,203.0.113.9,1194,,",
            ">BYTECOUNT:2304,2339",
        ] {
            let (a, u) = st.line(line, creds.0, creds.1);
            sent.extend(a);
            up |= u;
        }
        assert_eq!(
            sent,
            vec![
                "hold release\n",
                "username \"Auth\" \"alice\"\npassword \"Auth\" \"pa ss\\\"word\"\n"
            ]
        );
        assert!(up && st.ready);
        assert_eq!(
            (st.state, st.connected_at, st.rx, st.tx),
            ("up", Some(1797233980), 2304, 2339)
        );
        let p = st.pushed.clone().unwrap();
        assert_eq!(strs(&p.routes), vec!["203.0.113.0/25", "0.0.0.0/0"]);
        assert_eq!(
            (p.dns, p.domains),
            (
                vec!["198.51.100.1".to_string()],
                vec!["corp.example.com".to_string()]
            )
        );
        st.line(
            ">STATE:1797233990,RECONNECTING,ping-restart,,,,,",
            None,
            None,
        );
        assert_eq!(
            (st.state, st.connected_at, st.ready),
            ("connecting", None, true)
        );
        st.line(">PASSWORD:Verification Failed: 'Auth'", None, None);
        assert_eq!(
            st.error.as_deref(),
            Some("Username or password not accepted.")
        );
        let (a, _) = st.line(">PASSWORD:Need 'Auth' username/password", None, None);
        assert_eq!(
            (a.as_deref(), st.error.as_deref()),
            (
                Some("signal SIGTERM\n"),
                Some("Username and password needed.")
            )
        );
    }

    struct FakeOvpn {
        ifname: String,
        now: Arc<Mutex<(Option<Pushed>, bool)>>,
    }

    impl Link for FakeOvpn {
        fn up(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn status(&mut self) -> LinkStatus {
            let (pushed, ready) = self.now.lock().unwrap().clone();
            LinkStatus {
                state: if ready { "up" } else { "connecting" },
                handshake: ready.then(|| now_s() as i64 - 7),
                rx: 1,
                tx: 2,
                error: None,
                pushed,
                ready,
            }
        }
        fn down(&mut self) {}
        fn ifname(&self) -> &str {
            &self.ifname
        }
    }

    #[test]
    fn pushed_routes_become_reaches_and_routes_wait_for_the_interface() {
        let now = Arc::new(Mutex::new((None, false)));
        let cmds = Arc::new(Mutex::new(vec![]));
        let (n2, c2) = (now.clone(), cmds.clone());
        let make: MakeLink = Box::new(move |_, ifname| {
            Ok(Box::new(FakeOvpn {
                ifname: ifname.to_string(),
                now: n2.clone(),
            }) as Box<dyn Link>)
        });
        let run: Run = Box::new(move |c| c2.lock().unwrap().push(c.join(" ")));
        let m = VpnManager::new(
            make,
            Some(run),
            Some(Cidr::parse("192.0.2.0/24").unwrap()),
            "",
        );
        assert!(m.configure(&[relay_ovpn("office", &["198.51.100.0/24"], &[], None)]));
        m.status();
        assert!(!m.take_dirty());
        assert_eq!(
            m.report()["office"],
            json!({"state": "connecting", "handshake_age": null, "rx": 1, "tx": 2})
        );
        assert_eq!(
            m.select(Some("phone"), br#"{"on": ["office"]}"#).0,
            "200 OK"
        );
        let sessions: HashMap<Ipv4Addr, String> = [(ip("192.0.2.5"), "phone".to_string())].into();
        m.sync_sessions(&sessions, 1);
        let t = TABLE_BASE + 5;
        assert!(cmds.lock().unwrap().contains(&format!(
            "ip route replace blackhole 198.51.100.0/24 table {t} metric 4096"
        )));
        assert!(
            !cmds
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains(" dev smxvoffice ")),
            "no interface yet"
        );
        // it connects: the server pushed a range and the gateway
        let env: HashMap<String, String> = [
            ("route_network_1", "203.0.113.0"),
            ("route_netmask_1", "255.255.255.128"),
            ("foreign_option_1", "dhcp-option DNS 203.0.113.129"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        *now.lock().unwrap() = (Some(pushed_from_env(&env, true)), true);
        let st = m.status().unwrap();
        assert_eq!(st["office"]["state"], json!("up"));
        assert_eq!(st["office"]["handshake_age"], json!(7));
        assert_eq!(
            st["office"]["routes"],
            json!(["203.0.113.0/25", "0.0.0.0/0"])
        );
        assert_eq!(st["office"]["dns"], json!(["203.0.113.129"]));
        assert!(m.take_dirty() && !m.take_dirty());
        cmds.lock().unwrap().clear();
        m.sync_sessions(&sessions, 2);
        assert_eq!(
            cmds.lock().unwrap()[..7].to_vec(),
            vec![
                format!("ip route flush table {t}"),
                format!("ip route replace blackhole 203.0.113.0/25 table {t} metric 4096"),
                format!("ip route replace 203.0.113.0/25 dev smxvoffice table {t}"),
                format!("ip route replace blackhole 198.51.100.0/24 table {t} metric 4096"),
                format!("ip route replace 198.51.100.0/24 dev smxvoffice table {t}"),
                format!("ip route replace blackhole 0.0.0.0/0 table {t} metric 4096"),
                format!("ip route replace 0.0.0.0/0 dev smxvoffice table {t}"),
            ]
        );
        let doc = m.device_doc("phone");
        assert_eq!(
            doc["vpns"][0]["cidrs"],
            json!(["198.51.100.0/24", "203.0.113.0/25", "0.0.0.0/0"])
        );
        assert_eq!(
            doc["vpns"][0]["dns"],
            json!(["198.51.100.1", "203.0.113.129"])
        );
        assert_eq!(doc["vpns"][0]["exit"], json!(true));
        assert_eq!(
            m.report()["office"]["routes"],
            json!(["203.0.113.0/25", "0.0.0.0/0"])
        );
        // a new label keeps the tunnel and what it learned
        let mut renamed = relay_ovpn("office", &["198.51.100.0/24"], &[], None);
        renamed["label"] = json!("HQ");
        assert!(m.configure(&[renamed]));
        assert_eq!(m.device_doc("phone")["vpns"][0]["exit"], json!(true));
    }

    #[test]
    fn the_test_backend_reports_pushes() {
        let v = parse_vpn(&relay_ovpn(
            "office",
            &[],
            &[
                "route 203.0.113.0 255.255.255.128",
                "dhcp-option DNS 203.0.113.1",
            ],
            None,
        ))
        .unwrap();
        let s = TestLink::for_vpn(&v, "smxvoffice").status();
        let p = s.pushed.unwrap();
        assert_eq!(
            (strs(&p.routes), p.dns),
            (
                vec!["203.0.113.0/25".to_string()],
                vec!["203.0.113.1".to_string()]
            )
        );
    }

    #[test]
    fn missing_openvpn_is_named() {
        let v = parse_vpn(&relay_ovpn("office", &[], &[], None)).unwrap();
        let e = OpenVpnLink::new(&v, "smxvoffice", "/nonexistent/openvpn")
            .err()
            .unwrap();
        assert_eq!(e, "openvpn is not installed");
    }

    /// A real openvpn against a server already running (tests/ovpn_real.py starts one in a
    /// container): needs root, /dev/net/tun, openvpn in PATH and SATMUX_OVPN_TEST=1 with the
    /// client config in SATMUX_OVPN_CONFIG and its sign-in in SATMUX_OVPN_USER / _PASSWORD.
    #[test]
    fn real_openvpn() {
        if std::env::var("SATMUX_OVPN_TEST").is_err() {
            return;
        }
        let env = |k: &str| std::env::var(k).unwrap();
        let config = std::fs::read_to_string(env("SATMUX_OVPN_CONFIG")).unwrap();
        let raw = json!({"id": "rust", "label": "Rust", "type": "openvpn", "devices": [],
                         "interface": {"dns": [], "domains": []},
                         "peer": {"endpoint": "127.0.0.1:11940", "allowed_ips": []},
                         "openvpn": {"config": config, "username": env("SATMUX_OVPN_USER"),
                                     "password": env("SATMUX_OVPN_PASSWORD")}});
        let v = parse_vpn(&raw).unwrap();
        let mut link = OpenVpnLink::new(&v, "smxvrust", "openvpn").unwrap();
        link.up().unwrap();
        let mut s = link.status();
        for _ in 0..100 {
            if s.state == "up" && s.ready {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            s = link.status();
        }
        assert_eq!((s.state, s.ready, s.error.clone()), ("up", true, None));
        let p = s.pushed.unwrap();
        assert_eq!(
            strs(&p.routes),
            vec!["203.0.113.128/25", "203.0.113.0/25", "0.0.0.0/0"]
        );
        assert_eq!(p.dns, vec!["198.51.100.1"]);
        let addr = Command::new("ip")
            .args(["-4", "addr", "show", "dev", "smxvrust"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&addr.stdout).contains("inet 198.51.100."));
        let routes = Command::new("ip")
            .args(["-4", "route", "show", "table", "main"])
            .output()
            .unwrap();
        let routes = String::from_utf8_lossy(&routes.stdout);
        assert!(
            !routes.contains("203.0.113.0/25") && !routes.contains("smxvrust proto static"),
            "{routes}"
        );
        link.down();
        assert_eq!(link.status().state, "error");
        assert!(
            !Path::new("/sys/class/net/smxvrust").exists(),
            "the interface goes with the process"
        );
    }
}
