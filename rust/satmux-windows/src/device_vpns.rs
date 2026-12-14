//! VPNs on this PC (WireGuard, AmneziaWG) next to Satmux, on the adapter's own packets: a userspace
//! WireGuard (boringtun) for each. A destination goes to the VPN whose AllowedIPs match it most
//! specifically, the exit VPN taking everything else; the rest stays with Satmux. Each VPN's UDP goes
//! straight to its server; when no handshake gets through (UDP blocked), it rides inside Satmux as
//! UDP packets from the tunnel address. Same rules as `apple/App/Tunnel/DeviceVPNs.swift`. Plain
//! logic and sockets: it runs and is tested on any platform.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;

use crate::settings::{ipv4_prefix, DeviceVpn};
use crate::wireguard::{random_bytes, Obfuscation, RunConfig};

pub type Prefix = (u32, u8);

/// A split VPN's domains and the resolvers that answer them.
pub type DnsRule = (Vec<String>, Vec<String>);

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len.min(32) as u32)
    }
}

pub fn contains((net, len): Prefix, addr: u32) -> bool {
    addr & mask(len) == net & mask(len)
}

pub fn format_prefix((net, len): Prefix) -> String {
    format!("{}/{len}", Ipv4Addr::from(net))
}

/// The prefixes carry all IPv4 (0.0.0.0/0, or its two halves).
pub fn covers_everything(prefixes: &[Prefix]) -> bool {
    prefixes.iter().any(|(_, l)| *l == 0)
        || (prefixes.contains(&(0, 1)) && prefixes.contains(&(0x8000_0000, 1)))
}

/// What a VPN carries when it is on and not the exit: its ranges, none when it reaches everything
/// (such a VPN carries traffic only as the exit).
pub fn routed(prefixes: &[Prefix]) -> Vec<Prefix> {
    if covers_everything(prefixes) {
        return vec![];
    }
    prefixes.iter().map(|&(n, l)| (n & mask(l), l)).collect()
}

/// Which VPN a destination goes to: longest-prefix match over the ranges of the VPNs that are on,
/// with the exit VPN (if any) as the default route.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Router {
    /// Most specific first.
    routes: Vec<(Prefix, String)>,
}

impl Router {
    /// `vpns` (id, ranges) in priority order: when two carry the same range, the first keeps it.
    pub fn new(vpns: &[(String, Vec<Prefix>)], exit: Option<&str>) -> Self {
        let mut routes: Vec<(Prefix, String)> = Vec::new();
        for (id, prefixes) in vpns {
            if Some(id.as_str()) == exit {
                continue;
            }
            for p in routed(prefixes) {
                if !routes.iter().any(|(q, _)| *q == p) {
                    routes.push((p, id.clone()));
                }
            }
        }
        if let Some(e) = exit {
            routes.push(((0, 0), e.to_string()));
        }
        // a stable sort keeps the priority order among equal lengths
        routes.sort_by_key(|r| std::cmp::Reverse(r.0 .1));
        Self { routes }
    }

    /// The VPN for a destination, None when it stays with Satmux.
    pub fn vpn_for(&self, addr: Ipv4Addr) -> Option<&str> {
        let a = u32::from(addr);
        self.routes
            .iter()
            .find(|(p, _)| contains(*p, a))
            .map(|(_, id)| id.as_str())
    }

    /// The VPNs that carry anything.
    pub fn ids(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for (_, id) in &self.routes {
            if !out.contains(&id.as_str()) {
                out.push(id);
            }
        }
        out
    }

    /// The ranges that go to VPNs, without the exit's default route.
    pub fn prefixes(&self) -> Vec<Prefix> {
        self.routes
            .iter()
            .map(|(p, _)| *p)
            .filter(|p| p.1 > 0)
            .collect()
    }
}

/// The VPNs that run, in the app's order: those turned on (a VPN that reaches everything only as
/// the exit) and the exit.
pub fn chosen<'a>(vpns: &'a [DeviceVpn], exit: Option<&str>) -> Vec<&'a DeviceVpn> {
    vpns.iter()
        .filter(|v| Some(v.id.as_str()) == exit || (v.on && !v.full_tunnel))
        .collect()
}

/// Turning `candidate` on would give a range to two VPNs: "Home and Work both use 198.51.100.0/24."
pub fn conflict(candidate: &DeviceVpn, vpns: &[DeviceVpn]) -> Option<String> {
    let ranges = |v: &DeviceVpn| {
        routed(
            &v.reaches
                .iter()
                .filter_map(|r| ipv4_prefix(r))
                .collect::<Vec<_>>(),
        )
    };
    let mine = ranges(candidate);
    for other in vpns.iter().filter(|v| v.on && v.id != candidate.id) {
        let theirs = ranges(other);
        if let Some(p) = mine.iter().find(|p| theirs.contains(p)) {
            return Some(format!(
                "{} and {} both use {}.",
                other.name,
                candidate.name,
                format_prefix(*p)
            ));
        }
    }
    None
}

// MARK: Packets

fn sum(data: &[u8]) -> u32 {
    let mut s: u32 = 0;
    for ch in data.chunks(2) {
        s += if ch.len() == 2 {
            u16::from_be_bytes([ch[0], ch[1]]) as u32
        } else {
            (ch[0] as u32) << 8
        };
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

pub fn ipv4_src(p: &[u8]) -> Option<Ipv4Addr> {
    (p.len() >= 20 && p[0] >> 4 == 4).then(|| Ipv4Addr::new(p[12], p[13], p[14], p[15]))
}

pub fn ipv4_dst(p: &[u8]) -> Option<Ipv4Addr> {
    (p.len() >= 20 && p[0] >> 4 == 4).then(|| Ipv4Addr::new(p[16], p[17], p[18], p[19]))
}

/// RFC 1624: the checksum at `at` after a 32-bit word changed from `old` to `new`.
fn adjust(p: &mut [u8], at: usize, old: [u8; 4], new: [u8; 4]) {
    if p.len() < at + 2 {
        return;
    }
    let hc = u16::from_be_bytes([p[at], p[at + 1]]);
    let mut s = (!hc) as u32;
    for i in [0, 2] {
        s += (!u16::from_be_bytes([old[i], old[i + 1]])) as u32;
        s += u16::from_be_bytes([new[i], new[i + 1]]) as u32;
    }
    let out = fold(s);
    p[at..at + 2].copy_from_slice(&out.to_be_bytes());
}

/// The packet with its source (or destination) address replaced, IPv4 and TCP/UDP checksums kept
/// right.
pub fn rewrite(p: &[u8], src: Option<Ipv4Addr>, dst: Option<Ipv4Addr>) -> Vec<u8> {
    let mut out = p.to_vec();
    if p.len() < 20 || p[0] >> 4 != 4 {
        return out;
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    let first_fragment = u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0;
    for (at, new) in [(12usize, src), (16, dst)] {
        let Some(new) = new else { continue };
        let old: [u8; 4] = out[at..at + 4].try_into().unwrap();
        let new = new.octets();
        if old == new {
            continue;
        }
        out[at..at + 4].copy_from_slice(&new);
        adjust(&mut out, 10, old, new);
        if !first_fragment {
            continue;
        }
        match p[9] {
            6 => adjust(&mut out, ihl + 16, old, new),
            17 if out.len() >= ihl + 8 && out[ihl + 6..ihl + 8] != [0, 0] => {
                adjust(&mut out, ihl + 6, old, new)
            }
            _ => {}
        }
    }
    out
}

/// An IPv4/UDP packet.
pub fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let total = 20 + ulen;
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0x40,
        0,
        64,
        17,
        0,
        0,
    ]);
    p.extend_from_slice(&src.ip().octets());
    p.extend_from_slice(&dst.ip().octets());
    let ck = fold(sum(&p[..20]));
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(&src.port().to_be_bytes());
    p.extend_from_slice(&dst.port().to_be_bytes());
    p.extend_from_slice(&(ulen as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let pseudo = sum(&p[12..20]) + 17 + ulen as u32 + sum(&p[20..]);
    let ck = match fold(pseudo) {
        0 => 0xffff,
        c => c,
    };
    p[26..28].copy_from_slice(&ck.to_be_bytes());
    p
}

/// (source, destination, payload) of an unfragmented IPv4/UDP packet.
pub fn parse_udp(p: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    if p.len() < 28 || p[0] >> 4 != 4 || p[9] != 17 {
        return None;
    }
    if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None; // a fragment
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    let total = (u16::from_be_bytes([p[2], p[3]]) as usize).min(p.len());
    let u = p.get(ihl..total)?;
    if u.len() < 8 {
        return None;
    }
    let ulen = (u16::from_be_bytes([u[4], u[5]]) as usize).clamp(8, u.len());
    let port = |i: usize| u16::from_be_bytes([u[i], u[i + 1]]);
    Some((
        SocketAddrV4::new(ipv4_src(p)?, port(0)),
        SocketAddrV4::new(ipv4_dst(p)?, port(2)),
        &u[8..ulen],
    ))
}

// MARK: Running

/// Where a VPN set's packets go.
pub trait Outputs: Send + Sync {
    /// An IPv4/UDP packet for Satmux to carry; false when it can't now.
    fn carried(&self, packet: &[u8]) -> bool;
    /// A decrypted packet for the system (the adapter).
    fn system(&self, packet: &[u8]);
}

/// One VPN to run.
#[derive(Debug, Clone)]
pub struct Spec {
    pub id: String,
    pub name: String,
    pub config: RunConfig,
    pub endpoint: SocketAddrV4,
}

/// The server's IPv4 address: the endpoint as written, else a name looked up now (or before, in
/// `known`, while Can't Connect holds traffic and names may not resolve).
pub fn resolve(c: &RunConfig, known: &HashMap<String, Ipv4Addr>) -> Result<SocketAddrV4, String> {
    let host = c.endpoint_host.as_str();
    if let Ok(a) = host.parse::<Ipv4Addr>() {
        return Ok(SocketAddrV4::new(a, c.endpoint_port));
    }
    if let Some(a) = known.get(&host.to_lowercase()) {
        return Ok(SocketAddrV4::new(*a, c.endpoint_port));
    }
    (host, c.endpoint_port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| {
            it.find_map(|a| match a {
                SocketAddr::V4(v) => Some(v),
                SocketAddr::V6(_) => None,
            })
        })
        .ok_or_else(|| format!("Can’t find {host}."))
}

/// The IPv4 addresses of these names, looked up now.
pub fn lookup(hosts: &[String]) -> HashMap<String, Ipv4Addr> {
    hosts
        .iter()
        .filter(|h| !h.is_empty() && h.parse::<IpAddr>().is_err())
        .filter_map(|h| {
            let a = (h.as_str(), 51820)
                .to_socket_addrs()
                .ok()?
                .find_map(|a| match a {
                    SocketAddr::V4(v) => Some(*v.ip()),
                    SocketAddr::V6(_) => None,
                })?;
            Some((h.to_lowercase(), a))
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// No handshake within this long of starting direct: UDP doesn't get through here.
    pub direct_grace: Duration,
    pub tick: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            direct_grace: Duration::from_secs(10),
            tick: Duration::from_millis(250),
        }
    }
}

const BUF: usize = 65_536 + 256;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0u8; BUF]);
}

fn with_buf<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    SCRATCH.with(|b| f(&mut b.borrow_mut()))
}

struct Vpn {
    id: String,
    name: String,
    tunn: Mutex<Tunn>,
    obfuscation: Obfuscation,
    endpoint: SocketAddrV4,
    own: Option<Ipv4Addr>,
    /// Inner source addresses it may deliver.
    accepts: Vec<Prefix>,
    socket: UdpSocket,
    /// The port its datagrams use inside Satmux.
    carried_port: u16,
    carried: AtomicBool,
    direct_since: Mutex<Instant>,
    started: Instant,
    handshakes: AtomicU32,
    config: RunConfig,
}

impl Vpn {
    fn last_handshake(&self) -> Option<Instant> {
        let since = self.tunn.lock().unwrap().stats().0?;
        Instant::now().checked_sub(since)
    }
}

/// The VPNs that run next to Satmux (or alone, at Can't Connect › Use <VPN>).
pub struct VpnSet {
    vpns: Vec<Arc<Vpn>>,
    router: Router,
    exit: Option<String>,
    /// The tunnel address (0 = none: the adapter has the VPN's own address) and its prefix length.
    local: AtomicU32,
    prefix: AtomicU8,
    out: Arc<dyn Outputs>,
    timing: Timing,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl VpnSet {
    /// Starts `specs` (in the order the app lists them); `exit` takes everything the others don't.
    /// `local` is Satmux's tunnel address and prefix length, None when the VPN runs alone. Those
    /// that don't start are left out, with why.
    pub fn start(
        specs: Vec<Spec>,
        exit: Option<&str>,
        local: Option<(Ipv4Addr, u8)>,
        out: Arc<dyn Outputs>,
        timing: Timing,
    ) -> (Arc<VpnSet>, Vec<(String, String)>) {
        let mut failed = Vec::new();
        let mut vpns = Vec::new();
        for (n, s) in specs.into_iter().enumerate() {
            let is_exit = Some(s.id.as_str()) == exit;
            let socket = match UdpSocket::bind("0.0.0.0:0") {
                Ok(u) => u,
                Err(e) => {
                    failed.push((s.name.clone(), e.to_string()));
                    continue;
                }
            };
            let _ = socket.set_read_timeout(Some(Duration::from_millis(250)));
            let index = u32::from_le_bytes(random_bytes(4).try_into().unwrap_or([0; 4])) >> 8;
            let c = &s.config;
            let tunn = Tunn::new(
                x25519::StaticSecret::from(c.private_key),
                x25519::PublicKey::from(c.public_key),
                c.preshared_key,
                c.keepalive,
                index,
                None,
            );
            let now = Instant::now();
            vpns.push(Arc::new(Vpn {
                accepts: if is_exit {
                    vec![(0, 0)]
                } else {
                    c.allowed.clone()
                },
                id: s.id,
                name: s.name,
                tunn: Mutex::new(tunn),
                obfuscation: c.obfuscation.clone(),
                endpoint: s.endpoint,
                own: c.own_address(),
                socket,
                carried_port: 51_821 + (n % 64) as u16,
                carried: AtomicBool::new(false),
                direct_since: Mutex::new(now),
                started: now,
                handshakes: AtomicU32::new(0),
                config: s.config,
            }));
        }
        let ranges: Vec<(String, Vec<Prefix>)> = vpns
            .iter()
            .map(|v| (v.id.clone(), v.config.allowed.clone()))
            .collect();
        let exit = exit.filter(|e| vpns.iter().any(|v| v.id == *e));
        let set = Arc::new(VpnSet {
            router: Router::new(&ranges, exit),
            exit: exit.map(String::from),
            vpns,
            local: AtomicU32::new(0),
            prefix: AtomicU8::new(32),
            out,
            timing,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(vec![]),
        });
        set.set_local(local);
        let mut threads = Vec::new();
        for (i, v) in set.vpns.iter().enumerate() {
            let Ok(sock) = v.socket.try_clone() else {
                continue;
            };
            let (weak, stop) = (Arc::downgrade(&set), set.stop.clone());
            threads.push(std::thread::spawn(move || receive(sock, weak, stop, i)));
            // the first handshake now, so the path is known before there is traffic
            set.handshake(v, false);
        }
        let (weak, stop) = (Arc::downgrade(&set), set.stop.clone());
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(timing.tick);
                match weak.upgrade() {
                    Some(s) => s.tick(),
                    None => break,
                }
            }
        }));
        *set.threads.lock().unwrap() = threads;
        (set, failed)
    }

    /// Satmux's tunnel address changed (or went away).
    pub fn set_local(&self, local: Option<(Ipv4Addr, u8)>) {
        let (a, p) = local.map_or((0, 32), |(a, p)| (u32::from(a), p.min(32)));
        self.prefix.store(p, Ordering::SeqCst);
        self.local.store(a, Ordering::SeqCst);
    }

    fn local(&self) -> Option<Ipv4Addr> {
        match self.local.load(Ordering::SeqCst) {
            0 => None,
            a => Some(Ipv4Addr::from(a)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.vpns.is_empty()
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    /// The servers' addresses: they keep the original route, so direct UDP never loops back.
    pub fn endpoints(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = self.vpns.iter().map(|v| *v.endpoint.ip()).collect();
        out.sort();
        out.dedup();
        out
    }

    /// The exit VPN's config.
    pub fn exit_config(&self) -> Option<&RunConfig> {
        let e = self.exit.as_deref()?;
        self.vpns.iter().find(|v| v.id == e).map(|v| &v.config)
    }

    /// The smallest MTU of the running VPNs.
    pub fn mtu(&self) -> u32 {
        self.vpns
            .iter()
            .map(|v| v.config.mtu())
            .min()
            .unwrap_or(1420)
    }

    /// The exit VPN's resolvers answer every name.
    pub fn exit_dns(&self) -> Vec<Ipv4Addr> {
        self.exit_config()
            .map(|c| c.dns.clone())
            .unwrap_or_default()
    }

    /// (domains, resolvers) of each split VPN whose config names both.
    pub fn dns_rules(&self) -> Vec<DnsRule> {
        self.vpns
            .iter()
            .filter(|v| Some(&v.id) != self.exit.as_ref())
            .filter(|v| !v.config.domains.is_empty() && !v.config.dns.is_empty())
            .map(|v| {
                (
                    v.config.domains.clone(),
                    v.config.dns.iter().map(|d| d.to_string()).collect(),
                )
            })
            .collect()
    }

    /// "Connected", "Connecting…" or "Not Reachable", by id.
    pub fn statuses(&self) -> HashMap<String, String> {
        self.vpns
            .iter()
            .map(|v| {
                let up = v
                    .last_handshake()
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(200));
                let s = if up {
                    "Connected"
                } else if v.started.elapsed() < Duration::from_secs(30) {
                    "Connecting…"
                } else {
                    "Not Reachable"
                };
                (v.id.clone(), s.to_string())
            })
            .collect()
    }

    /// "Office: connected through Satmux, 3 handshakes", for Diagnostics.
    pub fn describe(&self) -> Vec<String> {
        let st = self.statuses();
        self.vpns
            .iter()
            .map(|v| {
                format!(
                    "{}: {} to {}{}{}",
                    v.name,
                    st.get(&v.id).map(String::as_str).unwrap_or(""),
                    v.endpoint,
                    if v.carried.load(Ordering::SeqCst) {
                        " inside Satmux"
                    } else {
                        " directly"
                    },
                    if Some(&v.id) == self.exit.as_ref() {
                        ", the exit"
                    } else {
                        ""
                    }
                )
            })
            .collect()
    }

    /// A packet from the system: true when a VPN took it.
    pub fn takes(&self, p: &[u8]) -> bool {
        let Some(dst) = ipv4_dst(p) else {
            return false;
        };
        let local = self.local();
        if let Some(l) = local {
            let prefix = self.prefix.load(Ordering::SeqCst);
            // Satmux's own subnet (its gateway, stats, DNS) stays with Satmux
            if contains((u32::from(l), prefix), u32::from(dst)) && prefix > 0 {
                return false;
            }
        }
        let Some(id) = self.router.vpn_for(dst) else {
            return false;
        };
        let Some(v) = self.vpns.iter().find(|v| v.id == id) else {
            return false;
        };
        // the VPN's server only accepts the address it gave this PC
        let packet = match (local, v.own) {
            (Some(l), Some(own)) if own != l && ipv4_src(p) == Some(l) => {
                rewrite(p, Some(own), None)
            }
            _ => p.to_vec(),
        };
        with_buf(|buf| {
            let r = v.tunn.lock().unwrap().encapsulate(&packet, buf);
            if let TunnResult::WriteToNetwork(d) = r {
                self.send(v, d);
            }
        });
        true
    }

    /// A packet from Satmux: true when it was a VPN's datagram carried back.
    pub fn carried_back(&self, p: &[u8]) -> bool {
        let Some(local) = self.local() else {
            return false;
        };
        let Some((src, dst, payload)) = parse_udp(p) else {
            return false;
        };
        if *dst.ip() != local {
            return false;
        }
        let Some(v) = self
            .vpns
            .iter()
            .find(|v| v.carried_port == dst.port() && v.endpoint == src)
        else {
            return false;
        };
        self.incoming(v, payload);
        true
    }

    fn send(&self, v: &Vpn, msg: &[u8]) {
        if msg.len() == 148 && msg[0] == 1 {
            let n = v.handshakes.fetch_add(1, Ordering::SeqCst) + 1;
            for p in v.obfuscation.prelude(n) {
                self.send_raw(v, &p);
            }
        }
        self.send_raw(v, &v.obfuscation.wrap(msg));
    }

    fn send_raw(&self, v: &Vpn, data: &[u8]) {
        if v.carried.load(Ordering::SeqCst) {
            if let Some(l) = self.local() {
                let p = udp_packet(SocketAddrV4::new(l, v.carried_port), v.endpoint, data);
                self.out.carried(&p);
            }
        } else {
            let _ = v.socket.send_to(data, v.endpoint);
        }
    }

    fn incoming(&self, v: &Vpn, datagram: &[u8]) {
        let Some(d) = v.obfuscation.unwrap(datagram) else {
            return; // junk
        };
        let local = self.local();
        with_buf(|buf| {
            let mut tunn = v.tunn.lock().unwrap();
            match tunn.decapsulate(Some(IpAddr::V4(*v.endpoint.ip())), &d, buf) {
                TunnResult::WriteToNetwork(p) => {
                    self.send(v, p);
                    // whatever waited for the handshake
                    while let TunnResult::WriteToNetwork(p) = tunn.decapsulate(None, &[], buf) {
                        self.send(v, p);
                    }
                }
                TunnResult::WriteToTunnelV4(p, src) => {
                    let ok = v.accepts.iter().any(|a| contains(*a, u32::from(src)));
                    if !ok {
                        return;
                    }
                    match (local, v.own) {
                        (Some(l), Some(own)) if own != l && ipv4_dst(p) == Some(own) => {
                            self.out.system(&rewrite(p, None, Some(l)))
                        }
                        _ => self.out.system(p),
                    }
                }
                _ => {}
            }
        });
    }

    fn handshake(&self, v: &Vpn, force: bool) {
        with_buf(|buf| {
            let r = v
                .tunn
                .lock()
                .unwrap()
                .format_handshake_initiation(buf, force);
            if let TunnResult::WriteToNetwork(d) = r {
                self.send(v, d);
            }
        });
    }

    /// Timers (handshakes, keepalives), and the path: direct until it proves not to work.
    fn tick(&self) {
        let carry = self.local().is_some();
        for v in &self.vpns {
            with_buf(|buf| {
                let r = v.tunn.lock().unwrap().update_timers(buf);
                if let TunnResult::WriteToNetwork(d) = r {
                    self.send(v, d);
                }
            });
            if !carry || v.carried.load(Ordering::SeqCst) {
                continue;
            }
            let since = *v.direct_since.lock().unwrap();
            let got = v
                .last_handshake()
                .is_some_and(|t| t + Duration::from_secs(1) >= since);
            if !got && since.elapsed() > self.timing.direct_grace {
                v.carried.store(true, Ordering::SeqCst);
                self.handshake(v, true);
            }
        }
    }

    /// Whether this VPN's datagrams ride inside Satmux now.
    pub fn carried(&self, id: &str) -> bool {
        self.vpns
            .iter()
            .any(|v| v.id == id && v.carried.load(Ordering::SeqCst))
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let threads = std::mem::take(&mut *self.threads.lock().unwrap());
        let me = std::thread::current().id();
        for t in threads {
            if t.thread().id() != me {
                let _ = t.join();
            }
        }
    }
}

impl Drop for VpnSet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn receive(sock: UdpSocket, set: Weak<VpnSet>, stop: Arc<AtomicBool>, i: usize) {
    let mut buf = vec![0u8; 65_536];
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue; // the timeout, to look at `stop`
        };
        let Some(set) = set.upgrade() else {
            break;
        };
        let v = &set.vpns[i];
        if from == SocketAddr::V4(v.endpoint) {
            set.incoming(v, &buf[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn p(s: &str) -> Prefix {
        ipv4_prefix(s).unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix_wins_and_the_exit_takes_the_rest() {
        let r = Router::new(
            &[
                (
                    "office".into(),
                    vec![p("198.51.100.0/24"), p("192.0.2.0/24")],
                ),
                (
                    "lab".into(),
                    vec![p("192.0.2.128/25"), p("198.51.100.0/24")],
                ),
                ("travel".into(), vec![p("0.0.0.0/0")]),
            ],
            None,
        );
        assert_eq!(r.vpn_for(ip("192.0.2.200")), Some("lab"));
        assert_eq!(r.vpn_for(ip("192.0.2.9")), Some("office"));
        // the same range: the first in the list keeps it
        assert_eq!(r.vpn_for(ip("198.51.100.9")), Some("office"));
        // a VPN that reaches everything carries nothing unless it is the exit
        assert_eq!(r.vpn_for(ip("203.0.113.1")), None);
        assert_eq!(r.ids(), vec!["lab", "office"]);
        let e = Router::new(
            &[
                ("office".into(), vec![p("198.51.100.0/24")]),
                ("travel".into(), vec![p("0.0.0.0/1"), p("128.0.0.0/1")]),
            ],
            Some("travel"),
        );
        assert_eq!(e.vpn_for(ip("198.51.100.9")), Some("office"));
        assert_eq!(e.vpn_for(ip("203.0.113.1")), Some("travel"));
        assert_eq!(e.prefixes(), vec![p("198.51.100.0/24")]);
        assert_eq!(Router::default().vpn_for(ip("192.0.2.1")), None);
    }

    #[test]
    fn two_vpns_on_one_range() {
        let conf = |r: &str| {
            format!("[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\nAllowedIPs = {r}\n")
        };
        let mut home = DeviceVpn::from_config("Home.conf", &conf("198.51.100.0/24"), &[]).unwrap();
        home.on = true;
        let work = DeviceVpn::from_config("Work.conf", &conf("198.51.100.7/24"), &[]).unwrap();
        let all = DeviceVpn::from_config("Travel.conf", &conf("0.0.0.0/0"), &[]).unwrap();
        let vpns = vec![home.clone(), work.clone(), all.clone()];
        assert_eq!(
            conflict(&work, &vpns).unwrap(),
            "Home and Work both use 198.51.100.0/24."
        );
        assert_eq!(conflict(&all, &vpns), None);
        assert_eq!(conflict(&home, &vpns), None);
        let ids = |c: Vec<&DeviceVpn>| c.iter().map(|v| v.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(chosen(&vpns, None)), ["home"]);
        assert_eq!(ids(chosen(&vpns, Some("travel"))), ["home", "travel"]);
        let mut on = vpns.clone();
        on[2].on = true; // on, but it reaches everything: only as the exit
        assert_eq!(ids(chosen(&on, None)), ["home"]);
    }

    fn valid(p: &[u8]) -> bool {
        let ihl = (p[0] & 0x0f) as usize * 4;
        if fold(sum(&p[..ihl])) != 0 {
            return false;
        }
        let l4 = &p[ihl..];
        let pseudo = sum(&p[12..20]) + p[9] as u32 + l4.len() as u32 + sum(l4);
        fold(pseudo) == 0
    }

    fn tcp_packet(src: &str, dst: &str) -> Vec<u8> {
        let mut t = vec![
            0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff,
        ];
        t.extend_from_slice(&[0, 0, 0, 0, b'h', b'i']);
        let total = 20 + t.len();
        let mut p = vec![0x45, 0, 0, total as u8, 0, 1, 0x40, 0, 64, 6, 0, 0];
        p.extend_from_slice(&ip(src).octets());
        p.extend_from_slice(&ip(dst).octets());
        let ck = fold(sum(&p));
        p[10..12].copy_from_slice(&ck.to_be_bytes());
        let pseudo = sum(&p[12..20]) + 6 + t.len() as u32 + sum(&t);
        let ck = fold(pseudo);
        t[16..18].copy_from_slice(&ck.to_be_bytes());
        p.extend(t);
        p
    }

    #[test]
    fn rewriting_keeps_checksums_right() {
        let t = tcp_packet("192.0.2.7", "198.51.100.9");
        assert!(valid(&t));
        let r = rewrite(&t, Some(ip("203.0.113.2")), None);
        assert_eq!(ipv4_src(&r), Some(ip("203.0.113.2")));
        assert!(valid(&r));
        let back = rewrite(&r, None, Some(ip("203.0.113.5")));
        assert_eq!(ipv4_dst(&back), Some(ip("203.0.113.5")));
        assert!(valid(&back));
        let u = udp_packet(
            SocketAddrV4::new(ip("192.0.2.7"), 51821),
            SocketAddrV4::new(ip("203.0.113.5"), 51820),
            b"datagram",
        );
        assert!(valid(&u));
        let ru = rewrite(&u, Some(ip("203.0.113.2")), None);
        assert!(valid(&ru));
        let (s, d, payload) = parse_udp(&ru).unwrap();
        assert_eq!(s, SocketAddrV4::new(ip("203.0.113.2"), 51821));
        assert_eq!(d.port(), 51820);
        assert_eq!(payload, b"datagram");
        assert!(parse_udp(&t).is_none());
    }

    // MARK: A WireGuard server on the loopback

    struct Captured {
        system: Mutex<mpsc::Sender<Vec<u8>>>,
        carried: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    }

    impl Outputs for Captured {
        fn carried(&self, packet: &[u8]) -> bool {
            match &*self.carried.lock().unwrap() {
                Some(tx) => tx.send(packet.to_vec()).is_ok(),
                None => false,
            }
        }
        fn system(&self, packet: &[u8]) {
            let _ = self.system.lock().unwrap().send(packet.to_vec());
        }
    }

    const CLIENT: [u8; 32] = [0x11; 32];
    const SERVER: [u8; 32] = [0x22; 32];

    fn public(secret: [u8; 32]) -> [u8; 32] {
        x25519::PublicKey::from(&x25519::StaticSecret::from(secret)).to_bytes()
    }

    /// The server's side: answers each UDP packet to port 7 with the same payload, from the
    /// address it went to. `seen` gets the inner source address of each.
    struct Server {
        tunn: Tunn,
        obfuscation: Obfuscation,
        seen: mpsc::Sender<Ipv4Addr>,
    }

    impl Server {
        fn new(obfuscation: Obfuscation, seen: mpsc::Sender<Ipv4Addr>) -> Self {
            let tunn = Tunn::new(
                x25519::StaticSecret::from(SERVER),
                x25519::PublicKey::from(public(CLIENT)),
                None,
                None,
                7,
                None,
            );
            Self {
                tunn,
                obfuscation,
                seen,
            }
        }

        /// Datagrams to send back for one that came in.
        fn handle(&mut self, datagram: &[u8]) -> Vec<Vec<u8>> {
            let Some(d) = self.obfuscation.unwrap(datagram) else {
                return vec![];
            };
            let mut buf = vec![0u8; BUF];
            let mut out = Vec::new();
            let reply = match self.tunn.decapsulate(None, &d, &mut buf) {
                TunnResult::WriteToNetwork(p) => {
                    out.push(self.obfuscation.wrap(p));
                    while let TunnResult::WriteToNetwork(p) =
                        self.tunn.decapsulate(None, &[], &mut buf)
                    {
                        out.push(self.obfuscation.wrap(p));
                    }
                    None
                }
                TunnResult::WriteToTunnelV4(p, src) => {
                    let _ = self.seen.send(src);
                    let (s, d, payload) = parse_udp(p).unwrap();
                    Some(udp_packet(d, s, payload))
                }
                _ => None,
            };
            if let Some(r) = reply {
                if let TunnResult::WriteToNetwork(p) = self.tunn.encapsulate(&r, &mut buf) {
                    out.push(self.obfuscation.wrap(p));
                }
            }
            out
        }
    }

    fn spec(endpoint: SocketAddrV4, obfuscation: Obfuscation) -> Spec {
        let mut c = RunConfig::parse(&format!(
            "[Interface]\nPrivateKey = {}\nAddress = 203.0.113.2/32\nDNS = 198.51.100.53, corp.example.com\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 198.51.100.0/24\n",
            base64_of(CLIENT),
            base64_of(public(SERVER)),
        ))
        .unwrap();
        c.obfuscation = obfuscation;
        Spec {
            id: "office".into(),
            name: "Office".into(),
            config: c,
            endpoint,
        }
    }

    fn base64_of(b: [u8; 32]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn amnezia() -> Obfuscation {
        let mut o = Obfuscation {
            jc: 2,
            jmin: 20,
            jmax: 60,
            s: [15, 18, 7, 4],
            h: [
                (1020325451, 1020325451),
                (3288052141, 3288052141),
                (100, 200),
                (800, 900),
            ],
            ..Default::default()
        };
        o.i[0] = Some("<b 0xc0ffee><r 8>".into());
        o
    }

    const LOCAL: &str = "192.0.2.7";

    fn query() -> Vec<u8> {
        udp_packet(
            SocketAddrV4::new(ip(LOCAL), 40000),
            SocketAddrV4::new(ip("198.51.100.9"), 7),
            b"hello through the vpn",
        )
    }

    fn check_reply(r: &[u8]) {
        let (s, d, payload) = parse_udp(r).unwrap();
        assert_eq!(s, SocketAddrV4::new(ip("198.51.100.9"), 7));
        // back at the tunnel address the system knows
        assert_eq!(d, SocketAddrV4::new(ip(LOCAL), 40000));
        assert_eq!(payload, b"hello through the vpn");
        assert!(valid(r));
    }

    fn direct_round_trip(obfuscation: Obfuscation) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
            panic!()
        };
        let (seen_tx, seen) = mpsc::channel();
        let mut server = Server::new(obfuscation.clone(), seen_tx);
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let s2 = sock.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, from)) = s2.recv_from(&mut buf) {
                for out in server.handle(&buf[..n]) {
                    s2.send_to(&out, from).unwrap();
                }
            }
        });
        let (tx, rx) = mpsc::channel();
        let out = Arc::new(Captured {
            system: Mutex::new(tx),
            carried: Mutex::new(None),
        });
        let (set, failed) = VpnSet::start(
            vec![spec(addr, obfuscation)],
            None,
            Some((ip(LOCAL), 24)),
            out,
            Timing::default(),
        );
        assert!(failed.is_empty());
        assert_eq!(set.endpoints(), vec![ip("127.0.0.1")]);
        // not a VPN's: stays with Satmux
        let other = udp_packet(
            SocketAddrV4::new(ip(LOCAL), 40000),
            SocketAddrV4::new(ip("203.0.113.9"), 7),
            b"x",
        );
        assert!(!set.takes(&other));
        // Satmux's own subnet stays with Satmux
        let gw = udp_packet(
            SocketAddrV4::new(ip(LOCAL), 40000),
            SocketAddrV4::new(ip("192.0.2.1"), 53),
            b"x",
        );
        assert!(!set.takes(&gw));
        assert!(set.takes(&query()));
        let reply = rx.recv_timeout(Duration::from_secs(5)).expect("a reply");
        check_reply(&reply);
        // the server saw the VPN's own address
        assert_eq!(seen.recv().unwrap(), ip("203.0.113.2"));
        assert_eq!(set.statuses()["office"], "Connected");
        assert!(!set.carried("office"));
        assert_eq!(
            set.dns_rules(),
            vec![(
                vec!["corp.example.com".into()],
                vec!["198.51.100.53".into()]
            )]
        );
        set.stop();
    }

    #[test]
    fn wireguard_handshake_and_round_trip() {
        direct_round_trip(Obfuscation::default());
    }

    #[test]
    fn amneziawg_handshake_and_round_trip() {
        direct_round_trip(amnezia());
    }

    #[test]
    fn inside_satmux_when_udp_is_blocked() {
        // nothing answers at this address: direct UDP doesn't get through
        let blocked = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = blocked.local_addr().unwrap() else {
            panic!()
        };
        let (tx, rx) = mpsc::channel();
        let (ctx, crx) = mpsc::channel::<Vec<u8>>();
        let out = Arc::new(Captured {
            system: Mutex::new(tx),
            carried: Mutex::new(Some(ctx)),
        });
        let timing = Timing {
            direct_grace: Duration::from_millis(400),
            tick: Duration::from_millis(50),
        };
        let (set, _) = VpnSet::start(
            vec![spec(addr, amnezia())],
            Some("office"),
            Some((ip(LOCAL), 24)),
            out,
            timing,
        );
        // as the exit it takes everything but Satmux's own subnet
        assert_eq!(set.router().vpn_for(ip("203.0.113.9")), Some("office"));
        assert_eq!(set.exit_dns(), vec![ip("198.51.100.53")]);
        assert!(set.dns_rules().is_empty());
        // Satmux: the relay sends the datagrams on and brings the answers back
        let (seen_tx, seen) = mpsc::channel();
        let mut server = Server::new(amnezia(), seen_tx);
        let relay = {
            let set = set.clone();
            std::thread::spawn(move || {
                while let Ok(p) = crx.recv_timeout(Duration::from_secs(1)) {
                    let (from, to, payload) = parse_udp(&p).unwrap();
                    assert_eq!(*from.ip(), ip(LOCAL));
                    assert_eq!(to, addr);
                    for out in server.handle(payload) {
                        assert!(set.carried_back(&udp_packet(to, from, &out)));
                    }
                }
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !set.carried("office") {
            assert!(Instant::now() < deadline, "never moved inside Satmux");
            std::thread::sleep(Duration::from_millis(20));
        }
        while set.statuses()["office"] != "Connected" {
            assert!(Instant::now() < deadline, "no handshake inside Satmux");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(set.takes(&query()));
        check_reply(&rx.recv_timeout(Duration::from_secs(5)).expect("a reply"));
        assert_eq!(seen.recv().unwrap(), ip("203.0.113.2"));
        // a datagram for nobody stays with Satmux
        let stray = udp_packet(
            SocketAddrV4::new(ip("203.0.113.9"), 53),
            SocketAddrV4::new(ip(LOCAL), 51821),
            b"x",
        );
        assert!(!set.carried_back(&stray));
        set.stop();
        drop(set);
        relay.join().unwrap();
    }
}
