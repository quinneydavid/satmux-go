//! VPNs on this server (docs/PROTOCOL.md 3.5), like `satmux.py`'s VpnManager.
//!
//! satmuxctl sends the WireGuard / AmneziaWG profiles that run on this server with each push,
//! signed on their own (satmux/vpns/1). The private keys stay in memory: they go to the WireGuard
//! process (wireguard-go, or amneziawg-go) over its control socket and nowhere else, and are dropped
//! when a push no longer lists the VPN. Devices choose a VPN as their exit, or turn on one that
//! reaches only some ranges, through the tunnel gateway (GET /vpn.json, POST /vpn/select). Routing:
//! one table per device address holding the routes of its choice (the kernel picks the longest
//! prefix), reached by an `ip rule from <device address>`; the relay's NAT rule masquerades onto the
//! VPN's own address.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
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
    }

    /// A VPN that reaches everything (0.0.0.0/0 or ::/0) is offered as an exit; any other never is.
    pub fn is_exit(&self) -> bool {
        self.allowed_ips.iter().any(|c| c.prefix() == 0)
    }

    /// The IPv4 ranges a VPN reaches (the relay is IPv4-only).
    pub fn cidrs(&self) -> impl Iterator<Item = Cidr> + '_ {
        self.allowed_ips.iter().copied().filter(Cidr::is_v4)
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
    if !matches!(kind, "wireguard" | "amneziawg") {
        return Err("bad type".into());
    }
    let (Some(i), Some(p)) = (
        o.get("interface").and_then(Value::as_object),
        o.get("peer").and_then(Value::as_object),
    ) else {
        return Err("bad fields".into());
    };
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
            v.allowed_ips
                .iter()
                .filter(|n| n.prefix() > 0)
                .map(move |n| (v.id.as_str(), *n))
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

/// A link's status: up (handshake in the last 180 s), connecting, or error.
pub struct LinkStatus {
    pub state: &'static str,
    pub handshake: Option<i64>,
    pub rx: u64,
    pub tx: u64,
    pub error: Option<String>,
}

impl LinkStatus {
    fn error(e: impl Into<String>) -> Self {
        Self {
            state: "error",
            handshake: None,
            rx: 0,
            tx: 0,
            error: Some(e.into()),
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

/// --vpn-backend test: a VPN that is "up" without any process, interface or route (for tests).
pub struct TestLink {
    ifname: String,
    since: i64,
}

impl TestLink {
    pub fn new(ifname: &str) -> Self {
        Self {
            ifname: ifname.to_string(),
            since: now_s() as i64,
        }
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
        }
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
            let keep = want
                .iter()
                .find(|w| w.id == o.id)
                .is_some_and(|w| w.same_connection(o));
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
        let res = (self.make_link)(v, &v.ifname()).and_then(|mut link| link.up().map(|_| link));
        match res {
            Ok(link) => {
                st.link_seq += 1;
                let seq = st.link_seq;
                st.links.insert(v.id.clone(), Running { link, seq });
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

    /// id -> {state: up | connecting | error, handshake_age, rx, tx, error} (blocking). None when a
    /// push is being applied right now.
    pub fn status(&self) -> Option<Value> {
        let mut st = self.state.try_lock().ok()?;
        let now = now_s();
        let mut out = HashMap::new();
        let mut doc = Map::new();
        for v in st.vpns.clone() {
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
            doc.insert(v.id.clone(), s.clone());
            out.insert(v.id.clone(), s);
        }
        st.status_cached = out;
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
                    let seq = st.links.get(vid).map_or(0, |r| r.seq);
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
            if let Some(r) = st.links.get(vid) {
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
                   "cidrs": v.allowed_ips.iter().map(Cidr::to_string).collect::<Vec<_>>(),
                   "dns": v.dns, "domains": v.domains, "state": state})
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
            ("type", json!("openvpn"), "bad type"),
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
}
