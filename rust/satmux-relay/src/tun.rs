//! Packet mode: one address per session (a device's carriers share it), packets to and from a
//! TUN device with NAT, or a loopback mirror for tests.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use satmux_core::frame::{FT_IP, FT_TUN_CONFIG};
use serde_json::{json, Value};
use tokio::io::unix::AsyncFd;

use crate::carrier::{Carrier, ProtocolError, SessionKey};
use crate::config::Net;
use crate::server::Relay;

pub struct Session {
    pub key: SessionKey,
    pub ip: Ipv4Addr,
    pub carriers: BTreeMap<u64, Weak<Carrier>>,
    pub empty_since: Option<Instant>,
}

pub struct TunState {
    pub sessions: HashMap<SessionKey, Session>,
    pub by_ip: HashMap<Ipv4Addr, SessionKey>,
    /// Pre-ordered carriers per assigned IP for lock-minimal, allocation-free `deliver()`.
    ip_carriers: HashMap<Ipv4Addr, Vec<Weak<Carrier>>>,
    free: Vec<Ipv4Addr>,
    pub net: Net,
    pub gw: Ipv4Addr,
    pub prefix: u8,
}

impl TunState {
    pub fn new(net: &str) -> Result<Self, String> {
        let n = Net::parse(net)?;
        let std::net::IpAddr::V4(base) = n.addr else {
            return Err("--tun-net must be IPv4".into());
        };
        let size: u32 = 1u32.checked_shl(32 - n.prefix as u32).unwrap_or(0);
        let base = u32::from(base) & !(size.wrapping_sub(1));
        if size < 4 {
            return Err("--tun-net is too small".into());
        }
        let hosts: Vec<Ipv4Addr> = (1..size - 1).map(|i| Ipv4Addr::from(base + i)).collect();
        let gw = hosts[0];
        let mut free: Vec<Ipv4Addr> = hosts[1..].to_vec();
        free.reverse();
        Ok(Self {
            sessions: HashMap::new(),
            by_ip: HashMap::new(),
            ip_carriers: HashMap::new(),
            free,
            prefix: n.prefix,
            net: n,
            gw,
        })
    }

    pub fn device_at(&self, ip: Ipv4Addr) -> Option<String> {
        self.by_ip.get(&ip).map(|k| k.0.clone())
    }

    fn refresh_route(&mut self, key: &SessionKey) {
        if let Some(s) = self.sessions.get(key) {
            let list: Vec<Weak<Carrier>> = s.carriers.values().cloned().collect();
            self.ip_carriers.insert(s.ip, list);
        }
    }
}

pub enum Backend {
    Loopback,
    Linux(Arc<LinuxTun>),
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Backend::Loopback => "loopback",
            Backend::Linux(_) => "tun",
        }
    }
}

// ---------------- IPv4 helpers ----------------

pub fn checksum(data: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for &ch in chunks {
        s += u16::from_be_bytes(ch) as u32;
    }
    if let Some(&b) = rem.first() {
        s += (b as u32) << 8;
    }
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    !(s as u16)
}

/// (header length, total length, protocol, source, destination) of a sane IPv4 packet.
#[inline]
pub fn ipv4_header(p: &[u8]) -> Option<(usize, usize, u8, Ipv4Addr, Ipv4Addr)> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([p[2], p[3]]) as usize;
    if ihl < 20 || total < ihl || total > p.len() {
        return None;
    }
    Some((
        ihl,
        total,
        p[9],
        Ipv4Addr::new(p[12], p[13], p[14], p[15]),
        Ipv4Addr::new(p[16], p[17], p[18], p[19]),
    ))
}

const CRC32_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

#[inline]
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Same flow in both directions hashes alike (Python's flow_hash).
pub fn flow_hash(p: &[u8]) -> u32 {
    let Some((ihl, _, proto, src, dst)) = ipv4_header(p) else {
        return 0;
    };
    let has_ports = (proto == 6 || proto == 17) && p.len() >= ihl + 4;
    let mut a = [0u8; 6];
    let mut b = [0u8; 6];
    a[..4].copy_from_slice(&src.octets());
    b[..4].copy_from_slice(&dst.octets());
    let ep_len = if has_ports {
        a[4] = p[ihl];
        a[5] = p[ihl + 1];
        b[4] = p[ihl + 2];
        b[5] = p[ihl + 3];
        6
    } else {
        4
    };
    let (x, y) = if a[..ep_len] <= b[..ep_len] {
        (&a[..ep_len], &b[..ep_len])
    } else {
        (&b[..ep_len], &a[..ep_len])
    };
    let mut buf = [0u8; 13];
    buf[0] = proto;
    buf[1..1 + ep_len].copy_from_slice(x);
    buf[1 + ep_len..1 + 2 * ep_len].copy_from_slice(y);
    crc32(&buf[..1 + 2 * ep_len])
}

fn mutate_loopback_reply(
    out: &mut [u8],
    ihl: usize,
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
) -> bool {
    let body_len = out.len() - ihl;
    if body_len < 8 {
        return false;
    }
    if proto == 1 {
        if out[ihl] != 8 {
            return false;
        }
    } else if proto != 17 {
        return false;
    }
    out[12..16].copy_from_slice(&dst.octets());
    out[16..20].copy_from_slice(&src.octets());
    out[8] = 64;
    out[10] = 0;
    out[11] = 0;
    let c = checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&c.to_be_bytes());
    let body = &mut out[ihl..];
    if proto == 1 {
        body[0] = 0;
        body[2] = 0;
        body[3] = 0;
        let c = checksum(body);
        body[2..4].copy_from_slice(&c.to_be_bytes());
    } else {
        body.swap(0, 2);
        body.swap(1, 3);
        body[6] = 0;
        body[7] = 0;
    }
    true
}

/// Test backend: answers ICMP echo and echoes UDP.
#[cfg(test)]
pub fn loopback_reply(p: &[u8]) -> Option<Vec<u8>> {
    let (ihl, total, proto, src, dst) = ipv4_header(p)?;
    let mut out = p[..total].to_vec();
    if mutate_loopback_reply(&mut out, ihl, proto, src, dst) {
        Some(out)
    } else {
        None
    }
}

// ---------------- sessions ----------------

pub fn open(relay: &Arc<Relay>, c: &Arc<Carrier>, payload: &[u8]) -> Result<(), ProtocolError> {
    let Some(tun) = relay.tun.as_ref() else {
        c.send_ctrl(
            relay,
            FT_TUN_CONFIG,
            0,
            br#"{"error":"packet mode is not enabled on this relay"}"#,
        );
        return Ok(());
    };
    let req: Value = serde_json::from_slice(if payload.is_empty() { b"{}" } else { payload })
        .map_err(|_| ProtocolError("TUN_OPEN payload is not a JSON object".into()))?;
    if !req.is_object() {
        return Err(ProtocolError(
            "TUN_OPEN payload is not a JSON object".into(),
        ));
    }
    let mut created = false;
    let (cfg, assigned_ip) = {
        let mut t = tun.write().unwrap();
        if !t.sessions.contains_key(&c.session_key) {
            created = true;
            let Some(ip) = t.free.pop() else {
                drop(t);
                c.send_ctrl(
                    relay,
                    FT_TUN_CONFIG,
                    0,
                    br#"{"error":"address pool exhausted"}"#,
                );
                return Ok(());
            };
            t.sessions.insert(
                c.session_key.clone(),
                Session {
                    key: c.session_key.clone(),
                    ip,
                    carriers: BTreeMap::new(),
                    empty_since: None,
                },
            );
            t.by_ip.insert(ip, c.session_key.clone());
            relay
                .metrics
                .tun_sessions_created
                .fetch_add(1, Ordering::Relaxed);
            if relay.args.verbose {
                relay.log(&format!("packet session {ip} for key={}", c.key_name));
            }
        }
        let (prefix, gw) = (t.prefix, t.gw);
        let s = t.sessions.get_mut(&c.session_key).unwrap();
        s.carriers.insert(c.cid, Arc::downgrade(c));
        s.empty_since = None;
        let assigned_ip = s.ip;
        t.refresh_route(&c.session_key);
        let dns: Vec<&str> = if relay.args.tun_dns.is_empty() {
            vec![]
        } else {
            relay.args.tun_dns.split(',').collect()
        };
        let mut cfg = json!({"ipv4": assigned_ip.to_string(), "prefix": prefix, "gateway": gw.to_string(),
                             "dns": dns, "mtu": relay.args.tun_mtu, "ipv6": null,
                             // the client's public address: when it moves, the client looks for a nearer relay
                             "exit": c.peer});
        if !relay.stats_url.is_empty() {
            cfg["stats_url"] = json!(relay.stats_url);
        }
        (cfg, assigned_ip)
    };
    if created && relay.vpns.wants_sync() {
        relay.vpn_sync();
    }
    *c.tun_session.lock().unwrap() = Some(c.session_key.clone());
    c.tun_ip.store(u32::from(assigned_ip), Ordering::Release);
    c.send_ctrl(relay, FT_TUN_CONFIG, 0, cfg.to_string().as_bytes());
    Ok(())
}

pub fn from_client(relay: &Arc<Relay>, c: &Arc<Carrier>, pkt: &[u8]) {
    let Some(tun) = relay.tun.as_ref() else {
        relay
            .metrics
            .tun_drops_no_session
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    let cached = c.tun_ip.load(Ordering::Acquire);
    let ip = if cached != 0 {
        Ipv4Addr::from(cached)
    } else {
        let ip = {
            let mut t = tun.write().unwrap();
            let Some(s) = t.sessions.get_mut(&c.session_key) else {
                drop(t);
                relay
                    .metrics
                    .tun_drops_no_session
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            let inserted =
                if let std::collections::btree_map::Entry::Vacant(e) = s.carriers.entry(c.cid) {
                    e.insert(Arc::downgrade(c));
                    s.empty_since = None;
                    true
                } else {
                    false
                };
            let ip = s.ip;
            if inserted {
                t.refresh_route(&c.session_key);
            }
            ip
        };
        *c.tun_session.lock().unwrap() = Some(c.session_key.clone());
        c.tun_ip.store(u32::from(ip), Ordering::Release);
        ip
    };
    let Some((ihl, total, proto, src, dst)) = ipv4_header(pkt) else {
        relay
            .metrics
            .tun_drops_malformed
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    if src != ip {
        relay
            .metrics
            .tun_drops_spoofed
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    if dst == relay.tun_gw {
        if !gateway_allowed(relay, pkt, ihl, proto) {
            relay
                .metrics
                .tun_drops_gateway
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    } else if !relay.policy.ip_allowed(dst.into()) && !relay.vpns.installed(ip, dst) {
        relay
            .metrics
            .tun_drops_policy
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    relay.metrics.tun_packets_up.fetch_add(1, Ordering::Relaxed);
    relay
        .metrics
        .tun_bytes_up
        .fetch_add(total as u64, Ordering::Relaxed);
    c.stats.tun_packets_up.fetch_add(1, Ordering::Relaxed);
    c.stats
        .tun_bytes_up
        .fetch_add(total as u64, Ordering::Relaxed);
    let p = &pkt[..total];
    match relay.backend.as_ref() {
        Some(Backend::Loopback) => {
            let replyable = total >= ihl + 8 && ((proto == 1 && p[ihl] == 8) || proto == 17);
            if !replyable {
                return;
            }
            // Mirror reply directly into the target carrier's tx_buf (zero heap allocations).
            // flow_hash is symmetric in src/dst + ports, so hashing `p` picks the same carrier.
            let Some(cc) = pick_carrier(relay, src, p) else {
                relay
                    .metrics
                    .tun_drops_no_session
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            if cc.queued() > relay.args.tun_queue_bytes {
                relay
                    .metrics
                    .tun_drops_queue
                    .fetch_add(1, Ordering::Relaxed);
                relay.stats.lock().unwrap().add("drops", 1, "");
                return;
            }
            if cc.send_frame_mut(FT_IP, 0, p, |out| {
                mutate_loopback_reply(out, ihl, proto, src, dst)
            }) {
                relay
                    .metrics
                    .tun_packets_down
                    .fetch_add(1, Ordering::Relaxed);
                relay
                    .metrics
                    .tun_bytes_down
                    .fetch_add(total as u64, Ordering::Relaxed);
                cc.stats.tun_packets_down.fetch_add(1, Ordering::Relaxed);
                cc.stats
                    .tun_bytes_down
                    .fetch_add(total as u64, Ordering::Relaxed);
            }
        }
        Some(Backend::Linux(t)) => t.send(p),
        None => {}
    }
}

/// The relay itself, seen through the tunnel, offers only ping and the stats page.
fn gateway_allowed(relay: &Relay, pkt: &[u8], ihl: usize, proto: u8) -> bool {
    if proto == 1 {
        return pkt.len() > ihl && pkt[ihl] == 8;
    }
    if proto == 6 && !relay.stats_url.is_empty() && pkt.len() >= ihl + 4 {
        return u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]) == relay.args.health_port;
    }
    false
}

fn pick_carrier(relay: &Relay, dst: Ipv4Addr, pkt: &[u8]) -> Option<Arc<Carrier>> {
    let tun = relay.tun.as_ref()?;
    let t = tun.read().unwrap();
    let list = t.ip_carriers.get(&dst)?;
    if list.is_empty() {
        return None;
    }
    if list.len() == 1 {
        return list[0].upgrade();
    }
    // Hash over live carriers only so a dead Weak waiting for carrier_gone() never shifts
    // flows twice (identical selection to collecting live Weak::upgrade() entries).
    let live_count = list.iter().filter(|w| w.strong_count() > 0).count();
    if live_count == 0 {
        return None;
    }
    let idx = if live_count == 1 {
        0
    } else {
        flow_hash(pkt) as usize % live_count
    };
    if live_count == list.len() {
        if let Some(c) = list[idx].upgrade() {
            return Some(c);
        }
    } else if let Some(c) = list
        .iter()
        .filter(|w| w.strong_count() > 0)
        .nth(idx)
        .and_then(Weak::upgrade)
    {
        return Some(c);
    }
    // Rare race: a carrier dropped between counting and upgrading.
    let live: Vec<Arc<Carrier>> = list.iter().filter_map(Weak::upgrade).collect();
    if live.is_empty() {
        None
    } else {
        Some(live[flow_hash(pkt) as usize % live.len()].clone())
    }
}

/// A packet from the internet: to the session that owns its destination, on one carrier per flow.
pub fn deliver(relay: &Relay, pkt: &[u8]) {
    let Some((_, _, _, _, dst)) = ipv4_header(pkt) else {
        return;
    };
    let Some(cc) = pick_carrier(relay, dst, pkt) else {
        relay
            .metrics
            .tun_drops_no_session
            .fetch_add(1, Ordering::Relaxed);
        return;
    };
    if cc.queued() > relay.args.tun_queue_bytes {
        // A full carrier means the satellite link is the bottleneck: drop like a router queue.
        relay
            .metrics
            .tun_drops_queue
            .fetch_add(1, Ordering::Relaxed);
        relay.stats.lock().unwrap().add("drops", 1, "");
        return;
    }
    if cc.send_frame_nowait(FT_IP, 0, pkt) {
        relay
            .metrics
            .tun_packets_down
            .fetch_add(1, Ordering::Relaxed);
        relay
            .metrics
            .tun_bytes_down
            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
        cc.stats.tun_packets_down.fetch_add(1, Ordering::Relaxed);
        cc.stats
            .tun_bytes_down
            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
    }
}

/// A carrier ended: its session keeps the address for a while (reconnects get the same one).
pub fn carrier_gone(relay: &Relay, c: &Carrier) {
    let Some(tun) = relay.tun.as_ref() else {
        return;
    };
    let key = c.tun_session.lock().unwrap().clone();
    if let Some(k) = key {
        let mut t = tun.write().unwrap();
        if let Some(s) = t.sessions.get_mut(&k) {
            s.carriers.remove(&c.cid);
            if s.carriers.is_empty() {
                s.empty_since = Some(Instant::now());
            }
            t.refresh_route(&k);
        }
    }
}

/// Frees sessions without carriers for longer than the linger time.
pub fn expire(relay: &Relay) {
    let Some(tun) = relay.tun.as_ref() else {
        return;
    };
    let mut freed = vec![];
    let mut t = tun.write().unwrap();
    let linger = relay.args.tun_session_linger;
    let gone: Vec<SessionKey> = t
        .sessions
        .values()
        .filter(|s| {
            s.carriers.is_empty()
                && s.empty_since
                    .is_some_and(|e| e.elapsed().as_secs_f64() > linger)
        })
        .map(|s| s.key.clone())
        .collect();
    for k in gone {
        if let Some(s) = t.sessions.remove(&k) {
            t.by_ip.remove(&s.ip);
            t.ip_carriers.remove(&s.ip);
            t.free.push(s.ip);
            freed.push(s.ip);
            relay
                .metrics
                .tun_sessions_expired
                .fetch_add(1, Ordering::Relaxed);
        }
    }
    drop(t);
    if freed.iter().any(|ip| relay.vpns.is_applied(*ip)) {
        relay.vpn_sync();
    }
}

// ---------------- Linux TUN ----------------

pub struct LinuxTun {
    fd: AsyncFd<OwnedFd>,
    pub ifname: String,
    net: String,
    write_errors: Mutex<(u64, String)>,
}

const TUNSETIFF: libc::c_ulong = 0x400454CA;

impl LinuxTun {
    pub fn open(name: &str, net: &str) -> Result<Self, String> {
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
        if fd < 0 {
            return Err(format!("/dev/net/tun: {}", std::io::Error::last_os_error()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut ifr = [0u8; 40];
        let n = name.len().min(15);
        ifr[..n].copy_from_slice(&name.as_bytes()[..n]);
        let flags: u16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, ifr.as_mut_ptr()) } < 0 {
            return Err(format!("TUNSETIFF: {}", std::io::Error::last_os_error()));
        }
        let end = ifr[..16].iter().position(|b| *b == 0).unwrap_or(16);
        let ifname = String::from_utf8_lossy(&ifr[..end]).to_string();
        Ok(Self {
            fd: AsyncFd::new(fd).map_err(|e| e.to_string())?,
            ifname,
            net: net.to_string(),
            write_errors: Mutex::new((0, String::new())),
        })
    }

    /// Address, MTU, forwarding and NAT for the device (same commands as `satmux.py`).
    pub fn setup(
        &self,
        gw: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        gateway_ports: &[u16],
        log: &dyn Fn(&str),
    ) -> Result<(), String> {
        let dev = self.ifname.as_str();
        let run = |args: &[&str]| -> bool {
            std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let addr = format!("{gw}/{prefix}");
        let mtu = mtu.to_string();
        for c in [
            vec!["ip", "addr", "replace", addr.as_str(), "dev", dev],
            vec!["ip", "link", "set", "dev", dev, "mtu", mtu.as_str(), "up"],
        ] {
            if !run(&c) {
                return Err(format!("{} failed", c.join(" ")));
            }
        }
        let fwd = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if !fwd && !run(&["sysctl", "-qw", "net.ipv4.ip_forward=1"]) {
            return Err("sysctl net.ipv4.ip_forward=1 failed".into());
        }
        if !run(&["sh", "-c", "command -v iptables >/dev/null"]) {
            log(&format!(
                "[tun] iptables not found: set up NAT for {} yourself",
                self.net
            ));
            return Ok(());
        }
        let net = self.net.as_str();
        let rules: Vec<Vec<&str>> = vec![
            vec![
                "nat",
                "POSTROUTING",
                "-s",
                net,
                "!",
                "-o",
                dev,
                "-j",
                "MASQUERADE",
            ],
            vec![
                "mangle",
                "FORWARD",
                "-i",
                dev,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
            vec!["filter", "FORWARD", "-i", dev, "-j", "ACCEPT"],
            vec![
                "filter",
                "FORWARD",
                "-o",
                dev,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        ];
        for r in rules {
            let (table, chain, rest) = (r[0], r[1], &r[2..]);
            let mut check = vec!["iptables", "-w", "-t", table, "-C", chain];
            check.extend_from_slice(rest);
            if !run(&check) {
                let mut add = vec!["iptables", "-w", "-t", table, "-A", chain];
                add.extend_from_slice(rest);
                if !run(&add) {
                    return Err(format!("{} failed", add.join(" ")));
                }
            }
        }
        // To the relay host itself only ping and the stats page; the DROP is inserted first so it ends last.
        let ports: Vec<String> = gateway_ports.iter().map(|p| p.to_string()).collect();
        let mut inputs: Vec<Vec<&str>> = vec![
            vec!["-i", dev, "-j", "DROP"],
            vec![
                "-i",
                dev,
                "-p",
                "icmp",
                "--icmp-type",
                "echo-request",
                "-j",
                "ACCEPT",
            ],
        ];
        for p in &ports {
            inputs.push(vec![
                "-i",
                dev,
                "-p",
                "tcp",
                "--dport",
                p.as_str(),
                "-j",
                "ACCEPT",
            ]);
        }
        for rest in inputs {
            let mut check = vec!["iptables", "-w", "-C", "INPUT"];
            check.extend_from_slice(&rest);
            if !run(&check) {
                let mut ins = vec!["iptables", "-w", "-I", "INPUT", "1"];
                ins.extend_from_slice(&rest);
                if !run(&ins) {
                    return Err(format!("{} failed", ins.join(" ")));
                }
            }
        }
        Ok(())
    }

    pub fn send(&self, pkt: &[u8]) {
        let r = unsafe {
            libc::write(
                self.fd.get_ref().as_raw_fd(),
                pkt.as_ptr().cast(),
                pkt.len(),
            )
        };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            let mut w = self.write_errors.lock().unwrap();
            w.0 += 1;
            w.1 = format!("OSError {}", e.raw_os_error().unwrap_or(0));
        }
    }

    pub async fn read_loop(self: Arc<Self>, relay: Arc<Relay>) {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(mut guard) = self.fd.readable().await else {
                return;
            };
            loop {
                let r = unsafe {
                    libc::read(
                        self.fd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if r > 0 {
                    deliver(&relay, &buf[..r as usize]);
                    continue;
                }
                let e = std::io::Error::last_os_error();
                if r == 0 || e.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    break;
                }
                if e.kind() != std::io::ErrorKind::Interrupted {
                    guard.clear_ready();
                    break;
                }
            }
        }
    }

    /// Whether tunnel packets can reach the internet, read without changing anything.
    pub fn health(&self) -> Value {
        let read = |p: &str| {
            std::fs::read_to_string(p)
                .ok()
                .map(|s| s.trim().to_string())
        };
        let ok = |args: &[&str]| -> Option<bool> {
            std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .ok()
                .map(|o| o.status.success())
        };
        let dev = self.ifname.as_str();
        let net = self.net.as_str();
        let ipt = ok(&["sh", "-c", "command -v iptables >/dev/null"]).unwrap_or(false);
        let w = self.write_errors.lock().unwrap().clone();
        let mut out = json!({
            "dev": dev,
            "dev_state": read(&format!("/sys/class/net/{dev}/operstate")),
            "ip_forward": read("/proc/sys/net/ipv4/ip_forward"),
            "rp_filter": read(&format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter")),
            "write_errors": w.0,
            "last_write_error": if w.1.is_empty() { Value::Null } else { json!(w.1) },
            "iptables": ipt,
        });
        if ipt {
            out["nat_masquerade"] = json!(ok(&[
                "iptables",
                "-w",
                "-t",
                "nat",
                "-C",
                "POSTROUTING",
                "-s",
                net,
                "!",
                "-o",
                dev,
                "-j",
                "MASQUERADE"
            ]));
            out["forward_accept"] = json!(ok(&[
                "iptables", "-w", "-t", "filter", "-C", "FORWARD", "-i", dev, "-j", "ACCEPT"
            ]));
        }
        if ok(&["sh", "-c", "command -v nft >/dev/null"]).unwrap_or(false) {
            let r = std::process::Command::new("nft")
                .args(["list", "chain", "inet", "satmux_host", "forward"])
                .output();
            out["host_fw_forward"] = match r {
                Ok(o) if o.status.success() => json!(String::from_utf8_lossy(&o.stdout)
                    .contains(&format!("iifname \"{dev}\" accept"))),
                _ => Value::Null,
            };
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ping(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    #[test]
    fn echo_reply_and_flow_hash() {
        let p = ping([10, 77, 0, 2], [8, 8, 8, 8]);
        let r = loopback_reply(&p).unwrap();
        let (_, _, proto, src, dst) = ipv4_header(&r).unwrap();
        assert_eq!(
            (proto, src, dst),
            (1, Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(10, 77, 0, 2))
        );
        assert_eq!(r[20], 0);
        assert_eq!(checksum(&r[..20]), 0);
        assert_eq!(flow_hash(&p), flow_hash(&r));
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
    }

    #[test]
    fn pool() {
        let t = TunState::new("192.0.2.0/30").unwrap();
        assert_eq!(t.gw, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(t.free, vec![Ipv4Addr::new(192, 0, 2, 2)]);
        let t = TunState::new("198.51.100.0/24").unwrap();
        assert_eq!(t.free.last(), Some(&Ipv4Addr::new(198, 51, 100, 2)));
    }

    #[test]
    fn pick_carrier_hashes_live_only() {
        let relay = crate::carrier::tests::test_relay(true);
        let mk = |cid: u64| {
            Carrier::new(
                &relay,
                cid,
                "alice".into(),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                ("alice".into(), [9u8; 16]),
                4,
            )
        };
        let c1 = mk(1);
        let c2 = mk(2);
        let c3 = mk(3);
        open(&relay, &c1, b"{}").unwrap();
        open(&relay, &c2, b"{}").unwrap();
        open(&relay, &c3, b"{}").unwrap();
        let ip = Ipv4Addr::from(c1.tun_ip.load(Ordering::Acquire));

        // Drop c2 without calling carrier_gone yet (simulating the race where a dead Weak is still
        // in ip_carriers). Flows must already hash over [c1, c3] only, so removing c2 afterwards
        // moves zero flows.
        let c2_cid = c2.cid;
        drop(c2);

        let mut picks_before = Vec::new();
        for port in 1000u16..1100 {
            let mut pkt = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
            pkt.extend_from_slice(&[8, 8, 8, 8]);
            pkt.extend_from_slice(&ip.octets());
            pkt.extend_from_slice(&port.to_be_bytes());
            pkt.extend_from_slice(&53u16.to_be_bytes());
            pkt.extend_from_slice(&[0, 8, 0, 0]);
            let picked = pick_carrier(&relay, ip, &pkt).expect("live carrier");
            assert_ne!(picked.cid, c2_cid);
            let live = [&c1, &c3];
            assert_eq!(picked.cid, live[flow_hash(&pkt) as usize % live.len()].cid);
            picks_before.push((pkt, picked.cid));
        }

        // Now remove c2 from TunState and verify zero flows move.
        {
            let mut t = relay.tun.as_ref().unwrap().write().unwrap();
            let key = c1.session_key.clone();
            t.sessions.get_mut(&key).unwrap().carriers.remove(&c2_cid);
            t.refresh_route(&key);
        }
        for (pkt, cid_before) in picks_before {
            let cid_after = pick_carrier(&relay, ip, &pkt).unwrap().cid;
            assert_eq!(cid_after, cid_before);
        }
    }
}
