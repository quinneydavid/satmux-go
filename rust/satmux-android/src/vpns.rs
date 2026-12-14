//! The VPNs on this device (WireGuard or AmneziaWG, both run by amneziawg-go) inside Satmux's one
//! TUN. Each destination goes to the VPN whose ranges match it most specifically, the exit VPN
//! taking everything else; the rest stays with Satmux. A VPN's own UDP goes straight to its server
//! (this app is outside its VPN); when no handshake gets through (UDP blocked, typically on a
//! plane) it moves inside Satmux's carriers, and back to direct after a network change.
//!
//! Also here: names under a VPN's domains go to that VPN's resolvers ([`DnsRedirect`]), and
//! Can't Connect › Use <VPN> ([`Direct`]: one VPN alone on the TUN, no Satmux).

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::awg::Awg;
use crate::ip::{self, Datagram, Header};

/// No handshake this long after starting direct: UDP does not get through here.
const DIRECT_GRACE: Duration = Duration::from_secs(10);
/// The local port Satmux's tunnel uses for the first VPN's carried datagrams.
const CARRIED_PORT: u16 = 51821;

/// Where a VPN's packets go: to the system (the TUN), and to the relay (inside Satmux).
pub trait Path: Send + Sync {
    fn to_system(&self, packet: &mut Vec<u8>);
    fn to_relay(&self, packet: Vec<u8>);
}

/// An IPv4 range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub net: u32,
    pub len: u8,
}

impl Prefix {
    pub fn parse(s: &str) -> Option<Self> {
        let (a, l) = s.trim().split_once('/')?;
        let ip: Ipv4Addr = a.trim().parse().ok()?;
        let len: u8 = l.trim().parse().ok().filter(|l| *l <= 32)?;
        Some(Self {
            net: u32::from(ip) & Self::mask(len),
            len,
        })
    }

    fn mask(len: u8) -> u32 {
        if len == 0 {
            0
        } else {
            u32::MAX << (32 - len)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.len) == self.net
    }
}

/// Longest prefix first; on a tie the first VPN listed.
#[derive(Default, Debug)]
pub struct Router {
    routes: Vec<(Prefix, usize)>,
}

impl Router {
    pub fn new(routes: impl IntoIterator<Item = (Prefix, usize)>) -> Self {
        let mut list: Vec<(Prefix, usize)> = Vec::new();
        for (p, i) in routes {
            if !list.iter().any(|(q, _)| *q == p) {
                list.push((p, i));
            }
        }
        list.sort_by_key(|r| std::cmp::Reverse(r.0.len)); // stable: ties keep their order
        Self { routes: list }
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<usize> {
        self.routes
            .iter()
            .find(|(p, _)| p.contains(ip))
            .map(|r| r.1)
    }
}

/// Names under a rule's domains go to its resolvers: a question the system sends to one of its
/// resolvers is readdressed to the rule's resolver; the answer gets the system resolver's address
/// back. The readdressed question then goes wherever its new destination routes (a VPN on this
/// device, or the relay, which routes it into a server VPN).
#[derive(Default)]
pub struct DnsRedirect {
    state: RwLock<DnsRules>,
    any: AtomicBool,
    /// (client port, message id) -> the resolver the system asked.
    open: Mutex<HashMap<u32, Ipv4Addr>>,
}

#[derive(Default, Debug, PartialEq)]
pub struct DnsRules {
    /// Where the system sends its questions (the TUN's DNS servers).
    pub resolvers: Vec<Ipv4Addr>,
    /// (domain, its resolvers).
    pub rules: Vec<(String, Vec<Ipv4Addr>)>,
}

impl DnsRules {
    /// {"resolvers": [..], "rules": [{"domains": [..], "servers": [..]}]}
    pub fn from_json(v: &Value) -> Self {
        let ips = |v: &Value| -> Vec<Ipv4Addr> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str()?.trim().parse().ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut rules = Vec::new();
        for r in v["rules"].as_array().into_iter().flatten() {
            let servers = ips(&r["servers"]);
            if servers.is_empty() {
                continue;
            }
            for d in r["domains"].as_array().into_iter().flatten() {
                let d = normalized(d.as_str().unwrap_or(""));
                if !d.is_empty() {
                    rules.push((d, servers.clone()));
                }
            }
        }
        Self {
            resolvers: ips(&v["resolvers"]),
            rules,
        }
    }

    /// The resolver for a name (the longest matching domain wins).
    pub fn server(&self, name: &str) -> Option<Ipv4Addr> {
        let q = normalized(name);
        self.rules
            .iter()
            .filter(|(d, _)| q == *d || q.ends_with(&format!(".{d}")))
            .max_by_key(|(d, _)| d.len())
            .and_then(|(_, s)| s.first().copied())
    }
}

fn normalized(n: &str) -> String {
    n.trim().trim_matches('.').to_ascii_lowercase()
}

impl DnsRedirect {
    pub fn set(&self, rules: DnsRules) {
        self.any.store(!rules.rules.is_empty(), Ordering::SeqCst);
        *self.state.write().unwrap() = rules;
    }

    /// Any rules (else nothing is readdressed).
    pub fn active(&self) -> bool {
        self.any.load(Ordering::Relaxed)
    }

    /// A question for a name under a rule's domain, readdressed; None: leave it alone.
    pub fn redirect(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.any.load(Ordering::Relaxed) {
            return None;
        }
        let d = Datagram::parse(packet)?;
        if d.dport != 53 {
            return None;
        }
        let state = self.state.read().unwrap();
        if !state.resolvers.contains(&d.dst) {
            return None;
        }
        let server = state.server(&ip::dns_query_name(d.payload)?)?;
        if server == d.dst {
            return None;
        }
        let id = ip::dns_id(d.payload)?;
        let mut open = self.open.lock().unwrap();
        if open.len() > 1024 {
            open.clear();
        }
        open.insert((d.sport as u32) << 16 | id as u32, d.dst);
        drop(open);
        let mut out = packet.to_vec();
        ip::readdress(&mut out, None, Some(server));
        Some(out)
    }

    /// An answer to a readdressed question gets the address the system asked back.
    pub fn restore(&self, packet: &mut [u8]) {
        if !self.any.load(Ordering::Relaxed) {
            return;
        }
        let Some(d) = Datagram::parse(packet) else {
            return;
        };
        if d.sport != 53 {
            return;
        }
        let Some(id) = ip::dns_id(d.payload) else {
            return;
        };
        let key = (d.dport as u32) << 16 | id as u32;
        let asked = {
            let mut open = self.open.lock().unwrap();
            match open.get(&key) {
                Some(a) if *a != d.src => open.remove(&key),
                _ => None,
            }
        };
        if let Some(asked) = asked {
            ip::readdress(packet, Some(asked), None);
        }
    }
}

/// What the app sends for one VPN.
#[derive(Clone, Debug)]
pub struct Spec {
    pub id: String,
    pub name: String,
    /// The config as it runs (AllowedIPs set to what it carries).
    pub config: String,
    /// What it carries ("0.0.0.0/0" for the exit).
    pub routes: Vec<Prefix>,
    /// The profile's own address: the server only accepts packets from it.
    pub own: Option<Ipv4Addr>,
}

impl Spec {
    pub fn from_json(v: &Value) -> Option<Self> {
        let strings = |k: &str| -> Vec<String> {
            v[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            id: v["id"].as_str()?.to_string(),
            name: v["name"].as_str().unwrap_or("").to_string(),
            config: v["config"].as_str()?.to_string(),
            routes: strings("routes")
                .iter()
                .filter_map(|r| Prefix::parse(r))
                .collect(),
            own: v["own"]
                .as_str()
                .and_then(|a| a.split('/').next()?.trim().parse().ok()),
        })
    }
}

/// What the Go callbacks of one VPN need. Lives (boxed, fixed address) as long as its `Awg`.
struct Hook {
    path: Arc<dyn Path>,
    /// Satmux's tunnel address (the system sends from it) and the VPN's own.
    local: Option<Ipv4Addr>,
    own: Option<Ipv4Addr>,
    carried_port: u16,
    bytes_down: AtomicU64,
}

extern "C" fn on_output(ctx: *mut c_void, packet: *const u8, len: usize) {
    if ctx.is_null() || packet.is_null() || len == 0 {
        return;
    }
    let hook = unsafe { &*(ctx as *const Hook) };
    let mut p = unsafe { std::slice::from_raw_parts(packet, len) }.to_vec();
    if let (Some(local), Some(own)) = (hook.local, hook.own) {
        if local != own && ip::destination(&p) == Some(own) {
            ip::readdress(&mut p, None, Some(local));
        }
    }
    hook.bytes_down.fetch_add(len as u64, Ordering::Relaxed);
    hook.path.to_system(&mut p);
}

extern "C" fn on_carried(
    ctx: *mut c_void,
    data: *const u8,
    len: usize,
    ip_text: *const c_char,
    port: u16,
) {
    if ctx.is_null() || data.is_null() || ip_text.is_null() || len == 0 {
        return;
    }
    let hook = unsafe { &*(ctx as *const Hook) };
    let Some(local) = hook.local else { return };
    let Ok(to) = unsafe { CStr::from_ptr(ip_text) }
        .to_string_lossy()
        .parse::<Ipv4Addr>()
    else {
        return;
    };
    let data = unsafe { std::slice::from_raw_parts(data, len) };
    hook.path
        .to_relay(ip::udp_packet(local, hook.carried_port, to, port, data));
}

/// One VPN running next to Satmux.
struct Vpn {
    spec: Spec,
    awg: Awg,
    hook: Box<Hook>,
    carried: AtomicBool,
    direct_since: Mutex<Instant>,
    started: Instant,
}

impl Vpn {
    fn start(
        spec: Spec,
        path: Arc<dyn Path>,
        local: Option<Ipv4Addr>,
        carried_port: u16,
    ) -> Result<Self, String> {
        let hook = Box::new(Hook {
            path,
            local,
            own: spec.own,
            carried_port,
            bytes_down: AtomicU64::new(0),
        });
        let ctx = &*hook as *const Hook as *mut c_void;
        let carried = local.map(|_| on_carried as crate::awg::CarriedFn);
        let awg = unsafe { Awg::start(&spec.config, on_output, carried, ctx)? };
        Ok(Self {
            spec,
            awg,
            hook,
            carried: AtomicBool::new(false),
            direct_since: Mutex::new(Instant::now()),
            started: Instant::now(),
        })
    }

    /// Direct until it proves not to work: no handshake within a few seconds of starting direct
    /// means UDP does not get through here, so it rides inside Satmux.
    fn check_path(&self, now: Instant) -> bool {
        if self.carried.load(Ordering::SeqCst) || self.hook.local.is_none() {
            return false;
        }
        let since = *self.direct_since.lock().unwrap();
        let fresh = self.awg.since_handshake().is_some_and(|ago| {
            now.checked_sub(ago)
                .is_some_and(|at| at + Duration::from_secs(1) >= since)
        });
        if !fresh && now.duration_since(since) > DIRECT_GRACE {
            self.carried.store(true, Ordering::SeqCst);
            self.awg.set_carried(true);
            return true;
        }
        false
    }

    fn go_direct(&self) {
        self.carried.store(false, Ordering::SeqCst);
        self.awg.set_carried(false);
        *self.direct_since.lock().unwrap() = Instant::now();
    }

    /// "up", "carried" (up, inside Satmux), "connecting" or "error".
    fn state(&self) -> &'static str {
        match self.awg.since_handshake() {
            Some(ago) if ago < Duration::from_secs(200) => {
                if self.carried.load(Ordering::SeqCst) {
                    "carried"
                } else {
                    "up"
                }
            }
            _ if self.started.elapsed() < Duration::from_secs(30) => "connecting",
            _ => "error",
        }
    }
}

struct Inner {
    vpns: Vec<Vpn>,
    router: Router,
    /// Satmux's tunnel address and its subnet (the relay's gateway): never into a VPN.
    local: Option<Ipv4Addr>,
    excluded: Option<Prefix>,
}

/// The VPNs that run next to Satmux, for one tunnel engine.
pub struct VpnSet {
    inner: Arc<Inner>,
    /// What the app sent (to tell a repeat from a change).
    pub plan: String,
    /// VPNs that did not start: (id, why).
    pub failed: Vec<(String, String)>,
    stop: Arc<AtomicBool>,
    checker: Option<JoinHandle<()>>,
}

impl VpnSet {
    /// `plan`: {"address": Satmux's tunnel address, "prefix": n, "vpns": [{"id", "name",
    /// "config", "routes": [cidr..], "own": address}]}. A VPN that does not start is left out
    /// (its addresses stay with Satmux).
    pub fn start(plan: &str, path: Arc<dyn Path>) -> Result<Self, String> {
        let v: Value = serde_json::from_str(plan).map_err(|e| e.to_string())?;
        let local: Option<Ipv4Addr> = v["address"].as_str().and_then(|a| a.parse().ok());
        let excluded = local
            .and_then(|a| Prefix::parse(&format!("{a}/{}", v["prefix"].as_u64().unwrap_or(24))));
        let mut vpns = Vec::new();
        let mut failed = Vec::new();
        for (i, s) in v["vpns"].as_array().into_iter().flatten().enumerate() {
            let Some(spec) = Spec::from_json(s) else {
                continue;
            };
            let id = spec.id.clone();
            match Vpn::start(spec, path.clone(), local, CARRIED_PORT + (i % 64) as u16) {
                Ok(vpn) => vpns.push(vpn),
                Err(e) => failed.push((id, e)),
            }
        }
        let router = Router::new(
            vpns.iter()
                .enumerate()
                .flat_map(|(i, v)| v.spec.routes.iter().map(move |p| (*p, i))),
        );
        let inner = Arc::new(Inner {
            vpns,
            router,
            local,
            excluded,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, watched) = (stop.clone(), inner.clone());
        let checker = std::thread::Builder::new()
            .name("satmux-vpns".into())
            .spawn(move || {
                let mut ticks = 0u32;
                while !flag.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(250));
                    ticks += 1;
                    if ticks % 8 == 0 {
                        let now = Instant::now();
                        for vpn in &watched.vpns {
                            vpn.check_path(now);
                        }
                    }
                }
            })
            .ok();
        Ok(Self {
            inner,
            plan: plan.to_string(),
            failed,
            stop,
            checker,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.inner.vpns.is_empty()
    }

    /// A packet from the system: true when a VPN took it.
    pub fn take(&self, packet: &[u8]) -> bool {
        let inner = &*self.inner;
        let Some(h) = Header::parse(packet) else {
            return false;
        };
        if inner.excluded.is_some_and(|e| e.contains(h.dst)) {
            return false;
        }
        let Some(i) = inner.router.lookup(h.dst) else {
            return false;
        };
        let vpn = &inner.vpns[i];
        match (inner.local, vpn.spec.own) {
            (Some(local), Some(own)) if local != own && h.src == local => {
                let mut p = packet.to_vec();
                ip::readdress(&mut p, Some(own), None);
                vpn.awg.inject(&p);
            }
            _ => {
                vpn.awg.inject(packet);
            }
        }
        true // a full queue drops it, as a full link would; it never leaks to Satmux
    }

    /// A packet from the relay: true when it was a VPN server's datagram carried inside Satmux.
    pub fn take_carried(&self, packet: &[u8]) -> bool {
        let inner = &*self.inner;
        let Some(local) = inner.local else {
            return false;
        };
        let Some(d) = Datagram::parse(packet) else {
            return false;
        };
        if d.dst != local {
            return false;
        }
        for vpn in &inner.vpns {
            if d.dport == vpn.hook.carried_port && vpn.awg.endpoint_ip() == Some(d.src) {
                vpn.awg
                    .deliver_carried(d.payload, SocketAddrV4::new(d.src, d.sport));
                return true;
            }
        }
        false
    }

    /// After a network change: direct first again.
    pub fn network_changed(&self) {
        self.inner.vpns.iter().for_each(Vpn::go_direct);
    }

    /// {"<id>": "up" | "carried" | "connecting" | "error"}; VPNs that did not start: "error".
    pub fn states(&self) -> Value {
        let mut m = serde_json::Map::new();
        for vpn in &self.inner.vpns {
            m.insert(vpn.spec.id.clone(), json!(vpn.state()));
        }
        for (id, _) in &self.failed {
            m.insert(id.clone(), json!("error"));
        }
        Value::Object(m)
    }

    #[cfg(test)]
    fn force_carried(&self) {
        for vpn in &self.inner.vpns {
            vpn.carried.store(true, Ordering::SeqCst);
            vpn.awg.set_carried(true);
        }
    }

    #[cfg(test)]
    fn listen_ports(&self) -> Vec<u16> {
        self.inner
            .vpns
            .iter()
            .map(|v| v.awg.listen_port())
            .collect()
    }
}

impl Drop for VpnSet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.checker.take() {
            let _ = t.join();
        }
        // Each Awg stops (no callback after) before its Hook is freed: fields drop in order.
    }
}

/// Can't Connect › Use <VPN>: that VPN alone carries the TUN's traffic, no Satmux.
pub struct Direct {
    vpn: Option<Vpn>,
    fd: RawFd,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

struct FdPath(RawFd);

impl Path for FdPath {
    fn to_system(&self, packet: &mut Vec<u8>) {
        unsafe { libc::write(self.0, packet.as_ptr().cast(), packet.len()) };
    }
    fn to_relay(&self, _: Vec<u8>) {}
}

/// The awg handle for the reader thread.
struct SendPtr(*const Vpn);
unsafe impl Send for SendPtr {}

impl Direct {
    /// `config`: the VPN's config as it runs. `fd`: the TUN (this keeps its own copy).
    pub fn start(fd: RawFd, id: &str, config: &str) -> Result<Self, String> {
        let own = unsafe { libc::dup(fd) };
        if own < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let spec = Spec {
            id: id.to_string(),
            name: String::new(),
            config: config.to_string(),
            routes: Vec::new(),
            own: None,
        };
        let vpn = match Vpn::start(spec, Arc::new(FdPath(own)), None, 0) {
            Ok(v) => v,
            Err(e) => {
                unsafe { libc::close(own) };
                return Err(e);
            }
        };
        let mut d = Self {
            vpn: Some(vpn),
            fd: own,
            stop: Arc::new(AtomicBool::new(false)),
            reader: None,
        };
        let (flag, ptr) = (
            d.stop.clone(),
            SendPtr(d.vpn.as_ref().unwrap() as *const Vpn),
        );
        d.reader = std::thread::Builder::new()
            .name("satmux-direct".into())
            .spawn(move || {
                let ptr = ptr;
                let vpn = unsafe { &*ptr.0 };
                let mut buf = vec![0u8; 65536];
                while !flag.load(Ordering::SeqCst) {
                    let mut pfd = libc::pollfd {
                        fd: own,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    if unsafe { libc::poll(&mut pfd, 1, 250) } <= 0 {
                        continue;
                    }
                    if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    let r = unsafe { libc::read(own, buf.as_mut_ptr().cast(), buf.len()) };
                    if r > 0 && buf[0] >> 4 == 4 {
                        vpn.awg.inject(&buf[..r as usize]); // IPv6 is dropped
                    }
                }
            })
            .ok();
        Ok(d)
    }

    /// "up", "connecting" or "error".
    pub fn state(&self) -> &'static str {
        self.vpn.as_ref().map_or("error", Vpn::state)
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
        self.vpn = None;
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn longest_prefix_wins_and_ties_keep_order() {
        let p = |s| Prefix::parse(s).unwrap();
        let r = Router::new([
            (p("0.0.0.0/0"), 2),
            (p("198.51.100.0/24"), 0),
            (p("198.51.100.128/25"), 1),
            (p("198.51.100.0/24"), 1), // the same range again: the first keeps it
        ]);
        assert_eq!(r.lookup("198.51.100.200".parse().unwrap()), Some(1));
        assert_eq!(r.lookup("198.51.100.5".parse().unwrap()), Some(0));
        assert_eq!(r.lookup("203.0.113.1".parse().unwrap()), Some(2));
        assert_eq!(
            Router::new([(p("198.51.100.0/24"), 0)]).lookup("192.0.2.1".parse().unwrap()),
            None
        );
        assert_eq!(
            p("198.51.100.77/24").net,
            u32::from(Ipv4Addr::new(198, 51, 100, 0))
        );
        assert!(Prefix::parse("198.51.100.0/33").is_none());
    }

    fn query(src: Ipv4Addr, dst: Ipv4Addr, name: &str, id: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        ip::udp_packet(src, 40001, dst, 53, &q)
    }

    #[test]
    fn dns_by_domain() {
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let system = Ipv4Addr::new(100, 64, 0, 1);
        let corp = Ipv4Addr::new(198, 51, 100, 53);
        let lab = Ipv4Addr::new(203, 0, 113, 53);
        let rules = DnsRules::from_json(&json!({
            "resolvers": [system.to_string()],
            "rules": [{"domains": ["office.example"], "servers": [corp.to_string()]},
                      {"domains": ["branch.office.example."], "servers": [lab.to_string()]},
                      {"domains": ["nothing.example"], "servers": []}]
        }));
        assert_eq!(rules.rules.len(), 2);
        assert_eq!(rules.server("NAS.Office.Example."), Some(corp));
        assert_eq!(rules.server("printer.branch.office.example"), Some(lab));
        assert_eq!(rules.server("office.example.com"), None);
        let r = DnsRedirect::default();
        assert!(
            r.redirect(&query(me, system, "nas.office.example", 7))
                .is_none(),
            "no rules yet"
        );
        r.set(rules);
        let out = r
            .redirect(&query(me, system, "nas.office.example", 7))
            .unwrap();
        assert_eq!(ip::destination(&out), Some(corp));
        assert!(r.redirect(&query(me, system, "example.com", 8)).is_none());
        assert!(r
            .redirect(&query(
                me,
                Ipv4Addr::new(192, 0, 2, 1),
                "nas.office.example",
                9
            ))
            .is_none());
        // the answer comes back from the VPN's resolver, and leaves with the system's address
        let mut answer = query(corp, me, "nas.office.example", 7);
        answer[20..22].copy_from_slice(&53u16.to_be_bytes());
        answer[22..24].copy_from_slice(&40001u16.to_be_bytes());
        let mut fixed = answer.clone();
        r.restore(&mut fixed);
        assert_eq!(Header::parse(&fixed).unwrap().src, system);
        let mut again = answer.clone();
        r.restore(&mut again);
        assert_eq!(
            Header::parse(&again).unwrap().src,
            corp,
            "each question is answered once"
        );
    }

    // ---- with amneziawg-go (SATMUX_AWG_LIB) ----

    fn awg_or_skip() -> bool {
        if crate::awg::available() {
            return true;
        }
        if std::env::var("SATMUX_REQUIRE_AWG").is_ok() {
            panic!("amneziawg-go not loaded (SATMUX_AWG_LIB)");
        }
        eprintln!("amneziawg-go not available: skipped");
        false
    }

    /// A keypair from 32 bytes (clamped), base64.
    fn keypair(seed: u8) -> (String, String) {
        // X25519 via the Go side is not exposed; fixed test vectors (RFC 7748, section 6.1)
        let pairs = [
            (
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            ),
            (
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ),
        ];
        let (s, p) = pairs[seed as usize];
        (b64(&hex::decode(s).unwrap()), b64(&hex::decode(p).unwrap()))
    }

    fn b64(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    const OBFS: &str = "Jc = 3\nJmin = 10\nJmax = 50\nS1 = 20\nS2 = 30\nS3 = 11\nS4 = 7\n\
        H1 = 1000-2000\nH2 = 3000-4000\nH3 = 5000-6000\nH4 = 7000-8000\n";

    /// Collects what comes out on each side.
    struct Collect {
        system: Mutex<mpsc::Sender<Vec<u8>>>,
        relay: Mutex<mpsc::Sender<Vec<u8>>>,
    }

    impl Path for Collect {
        fn to_system(&self, p: &mut Vec<u8>) {
            let _ = self.system.lock().unwrap().send(p.clone());
        }
        fn to_relay(&self, p: Vec<u8>) {
            let _ = self.relay.lock().unwrap().send(p);
        }
    }

    fn wait_for(rx: &mpsc::Receiver<Vec<u8>>, want: &[u8]) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if let Ok(p) = rx.recv_timeout(left) {
                if p.ends_with(want) {
                    return p;
                }
            }
        }
        panic!("{:?} never arrived", String::from_utf8_lossy(want));
    }

    /// The home server's role: a second amneziawg-go instance on 127.0.0.1 that answers each UDP
    /// packet with "<payload>-back" (addresses and ports swapped).
    fn start_peer(cli_pub: &str, srv_priv: &str) -> (Arc<VpnSet>, u16) {
        struct Echo(Mutex<std::sync::Weak<VpnSet>>);
        impl Path for Echo {
            fn to_system(&self, p: &mut Vec<u8>) {
                let Some(d) = Datagram::parse(p) else { return };
                let mut payload = d.payload.to_vec();
                payload.extend_from_slice(b"-back");
                let back = ip::udp_packet(d.dst, d.dport, d.src, d.sport, &payload);
                if let Some(set) = self.0.lock().unwrap().upgrade() {
                    set.take(&back);
                }
            }
            fn to_relay(&self, _: Vec<u8>) {}
        }
        // Endpoint: nowhere (port 9); the peer learns the client's address from its handshake.
        let config = format!(
            "[Interface]\nPrivateKey = {srv_priv}\nAddress = 198.51.100.1/32\n{OBFS}\
             [Peer]\nPublicKey = {cli_pub}\nEndpoint = 127.0.0.1:9\nAllowedIPs = 198.51.100.2/32\n"
        );
        let echo = Arc::new(Echo(Mutex::new(std::sync::Weak::new())));
        let plan =
            json!({"vpns": [{"id": "peer", "config": config, "routes": ["198.51.100.2/32"]}]});
        let set = Arc::new(VpnSet::start(&plan.to_string(), echo.clone()).unwrap());
        assert!(set.failed.is_empty(), "{:?}", set.failed);
        *echo.0.lock().unwrap() = Arc::downgrade(&set);
        let port = set.listen_ports()[0];
        assert_ne!(port, 0);
        (set, port)
    }

    #[test]
    fn wireguard_direct_then_carried_against_a_loopback_peer() {
        if !awg_or_skip() {
            return;
        }
        let (cli_priv, cli_pub) = keypair(0);
        let (srv_priv, srv_pub) = keypair(1);
        let (_peer, port) = start_peer(&cli_pub, &srv_priv);

        let (sys_tx, sys_rx) = mpsc::channel();
        let (relay_tx, relay_rx) = mpsc::channel();
        let path = Arc::new(Collect {
            system: Mutex::new(sys_tx),
            relay: Mutex::new(relay_tx),
        });
        let local = Ipv4Addr::new(100, 64, 0, 2); // Satmux's tunnel address
        let config = format!(
            "[Interface]\nPrivateKey = {cli_priv}\nAddress = 198.51.100.2/32\n{OBFS}\
             [Peer]\nPublicKey = {srv_pub}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 198.51.100.0/24\n"
        );
        let plan = json!({"address": local.to_string(), "prefix": 24, "vpns": [
            {"id": "home", "name": "Home", "config": config, "routes": ["198.51.100.0/24"], "own": "198.51.100.2/32"}
        ]});
        let set = VpnSet::start(&plan.to_string(), path).unwrap();
        assert!(set.failed.is_empty(), "{:?}", set.failed);

        // not for the VPN: stays with Satmux; Satmux's own subnet too
        assert!(!set.take(&ip::udp_packet(
            local,
            1000,
            Ipv4Addr::new(203, 0, 113, 1),
            9,
            b"x"
        )));
        assert!(!set.take(&ip::udp_packet(
            local,
            1000,
            Ipv4Addr::new(100, 64, 0, 1),
            9,
            b"x"
        )));

        // 1. direct UDP: the system sends from Satmux's address; the server sees the VPN's own
        let server = Ipv4Addr::new(198, 51, 100, 1);
        assert!(set.take(&ip::udp_packet(local, 40000, server, 7, b"direct")));
        let back = wait_for(&sys_rx, b"direct-back");
        let d = Datagram::parse(&back).unwrap();
        assert_eq!(
            (d.src, d.dst, d.dport),
            (server, local, 40000),
            "readdressed for the system"
        );
        assert_eq!(set.states()["home"], "up");

        // 2. carried: the same session, its datagrams now inside Satmux. The test plays the relay:
        // it sends each one to the server over UDP and brings the answer back as a packet.
        set.force_carried();
        assert_eq!(set.states()["home"], "carried");
        let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert!(set.take(&ip::udp_packet(local, 40000, server, 7, b"carried")));
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut got = None;
        while got.is_none() && Instant::now() < deadline {
            while let Ok(p) = relay_rx.try_recv() {
                let d = Datagram::parse(&p).unwrap();
                assert_eq!((d.src, d.sport), (local, CARRIED_PORT));
                relay.send_to(d.payload, (d.dst, d.dport)).unwrap();
            }
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = relay.recv_from(&mut buf) {
                let std::net::SocketAddr::V4(from) = from else {
                    continue;
                };
                let packet =
                    ip::udp_packet(*from.ip(), from.port(), local, CARRIED_PORT, &buf[..n]);
                assert!(set.take_carried(&packet));
            }
            while let Ok(p) = sys_rx.try_recv() {
                if p.ends_with(b"carried-back") {
                    got = Some(p);
                }
            }
        }
        assert!(got.is_some(), "no answer through the carried path");
        // not a VPN server's datagram: left for the system
        assert!(!set.take_carried(&ip::udp_packet(
            Ipv4Addr::new(192, 0, 2, 9),
            53,
            local,
            CARRIED_PORT,
            b"x"
        )));
    }

    #[test]
    fn a_bad_config_is_left_out() {
        if !awg_or_skip() {
            return;
        }
        let (tx, _rx) = mpsc::channel();
        let (tx2, _rx2) = mpsc::channel();
        let path = Arc::new(Collect {
            system: Mutex::new(tx),
            relay: Mutex::new(tx2),
        });
        let plan = json!({"address": "100.64.0.2", "vpns": [
            {"id": "bad", "config": "[Interface]\nAddress = 192.0.2.2/32\n", "routes": ["192.0.2.0/24"]}
        ]});
        let set = VpnSet::start(&plan.to_string(), path).unwrap();
        assert!(set.is_empty());
        assert_eq!(set.failed[0].0, "bad");
        assert_eq!(set.states()["bad"], "error");
        assert!(!set.take(&ip::udp_packet(
            "100.64.0.2".parse().unwrap(),
            1,
            "192.0.2.9".parse().unwrap(),
            2,
            b"x"
        )));
    }
}
