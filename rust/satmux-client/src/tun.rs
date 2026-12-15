//! UDP through the relay: a TUN device with a packet-mode engine (`satmux-tunnel`) behind it. The
//! router routes LAN UDP into the device (policy routing, see the init script) and masquerades it
//! to the tunnel address the relay assigns.
//!
//! The device is up, with a default route in `table`, only while a carrier is ready. With none
//! for a few seconds it goes down: the kernel drops the route and the masqueraded flows, and UDP
//! leaves directly again. When the client exits, the device goes away with it.

use std::ffi::CString;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use satmux_tunnel::{Engine, Options, Relay, Sink};
use serde_json::{json, Value};

use crate::log;

/// How long the device stays up with no carrier ready.
const GRACE: Duration = Duration::from_secs(3);

pub struct Config {
    pub name: String,
    pub carriers: usize,
    /// Routing table for the default route through the device (0: none).
    pub table: u32,
    /// A VPN on the server to choose as the exit (its id), through the server's tunnel gateway.
    pub vpn_exit: Option<String>,
}

/// What the router page sees (the status file's "udp").
#[derive(Default)]
pub struct Status(Mutex<Value>);

impl Status {
    pub fn get(&self) -> Value {
        self.0.lock().unwrap().clone()
    }
}

/// Opens the device and starts the engine on its own threads.
pub fn start(cfg: Config, relay: Relay) -> Result<Arc<Status>, String> {
    let fd = open(&cfg.name).map_err(|e| format!("{}: {e}", cfg.name))?;
    // replies come back on the device from addresses routed elsewhere: loose reverse-path check
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{}/rp_filter", cfg.name),
        "2",
    );
    let (tx, rx) = mpsc::channel();
    let opts = Options {
        carriers: cfg.carriers,
        packet_mode: true,
        client: format!("satmux-client/{}", crate::VERSION),
        max_ping_interval: 5.0,
        ..Options::default()
    };
    let engine = Engine::new(relay, opts, Arc::new(TunSink { fd, events: tx }))?;
    engine.start();
    let inner = engine.inner.clone();
    std::thread::Builder::new()
        .name("satmux-tun-rd".into())
        .spawn(move || read_loop(fd, |p| inner.send_packets(p)))
        .map_err(|e| e.to_string())?;
    let status = Arc::new(Status::default());
    let st = status.clone();
    std::thread::Builder::new()
        .name("satmux-tun".into())
        .spawn(move || control(cfg, engine, rx, &st))
        .map_err(|e| e.to_string())?;
    Ok(status)
}

struct TunSink {
    fd: RawFd,
    events: mpsc::Sender<String>,
}

impl Sink for TunSink {
    fn packets(&self, packets: &[&[u8]]) {
        for p in packets {
            // a full device queue drops the packet, as a full link would
            unsafe { libc::write(self.fd, p.as_ptr().cast(), p.len()) };
        }
    }

    fn event(&self, json: &str) {
        let _ = self.events.send(json.to_string());
    }
}

/// The tunnel configuration the device needs.
#[derive(Clone, Debug, PartialEq)]
pub struct Addr {
    pub ip: Ipv4Addr,
    pub mtu: u32,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// Set the address (and MTU).
    Configure(Addr),
    Up,
    Down,
}

/// When the device goes up and down, from the engine's events.
#[derive(Default)]
pub struct Link {
    pub addr: Option<Addr>,
    ready: usize,
    up: bool,
    none_since: Option<Instant>,
}

impl Link {
    /// One engine event; the actions to take now.
    pub fn event(&mut self, json: &str, now: Instant) -> Vec<Action> {
        let Ok(v) = serde_json::from_str::<Value>(json) else {
            return vec![];
        };
        let mut out = vec![];
        match v["type"].as_str() {
            Some("config" | "config_change") => {
                let c = &v["config"];
                let Some(ip) = c["ipv4"].as_str().and_then(|s| s.parse().ok()) else {
                    return out;
                };
                let mtu = c["mtu"].as_u64().unwrap_or(1380).clamp(576, 9000) as u32;
                let addr = Addr { ip, mtu };
                if self.addr.as_ref() != Some(&addr) {
                    self.addr = Some(addr.clone());
                    out.push(Action::Configure(addr));
                    if self.up {
                        // the route may go with the old address: set it again
                        out.push(Action::Up);
                    }
                }
            }
            Some("ready") => self.ready = v["carriers"].as_u64().unwrap_or(0) as usize,
            Some("error") => log(&format!("udp: {}", v["error"].as_str().unwrap_or("error"))),
            _ => {}
        }
        out.extend(self.tick(now));
        out
    }

    /// Time passing: a device without a carrier goes down after GRACE.
    pub fn tick(&mut self, now: Instant) -> Option<Action> {
        if self.ready > 0 {
            self.none_since = None;
            if !self.up && self.addr.is_some() {
                self.up = true;
                return Some(Action::Up);
            }
            return None;
        }
        let since = *self.none_since.get_or_insert(now);
        if self.up && now.duration_since(since) >= GRACE {
            self.up = false;
            return Some(Action::Down);
        }
        None
    }

    pub fn is_up(&self) -> bool {
        self.up
    }
}

fn control(cfg: Config, engine: Engine, rx: mpsc::Receiver<String>, status: &Status) {
    let mut link = Link::default();
    let mut last_stats = Instant::now() - Duration::from_secs(10);
    // the VPN exit: chosen again each time the device comes up or gets a new address
    let selector = cfg.vpn_exit.as_ref().and_then(|id| {
        crate::gateway::Selector::start(id.clone(), Some(cfg.name.clone()))
            .map_err(|e| log(&format!("vpn: {e}")))
            .ok()
    });
    let mut gateway = None;
    loop {
        let now = Instant::now();
        let actions = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => {
                if let Ok(v) = serde_json::from_str::<Value>(&ev) {
                    if matches!(v["type"].as_str(), Some("config" | "config_change")) {
                        gateway = crate::gateway::target(&v["config"]).or(gateway);
                    }
                }
                link.event(&ev, now)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => link.tick(now).into_iter().collect(),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        for a in actions {
            if let Err(e) = apply(&cfg, &a) {
                log(&format!("udp: {} {a:?}: {e}", cfg.name));
            } else {
                match &a {
                    Action::Configure(addr) => log(&format!(
                        "udp: {} has {} (mtu {})",
                        cfg.name, addr.ip, addr.mtu
                    )),
                    Action::Up => log(&format!("udp: {} up, LAN UDP through the relay", cfg.name)),
                    Action::Down => log(&format!("udp: {} down, LAN UDP direct", cfg.name)),
                }
                if let (Action::Up, Some(sel), Some(gw)) = (&a, &selector, gateway) {
                    sel.send(gw);
                }
            }
        }
        if last_stats.elapsed() >= Duration::from_secs(2) {
            last_stats = Instant::now();
            let s = engine.stats();
            *status.0.lock().unwrap() = json!({
                "device": cfg.name, "up": link.is_up(),
                "address": link.addr.as_ref().map(|a| a.ip.to_string()),
                "carriers": s["carriersReady"],
                "packets_up": s["packetsUp"], "packets_down": s["packetsDown"],
                "bytes_up": s["bytesUp"], "bytes_down": s["bytesDown"],
            });
        }
    }
}

fn apply(cfg: &Config, a: &Action) -> std::io::Result<()> {
    match a {
        Action::Configure(addr) => {
            set_addr(&cfg.name, addr.ip)?;
            set_mtu(&cfg.name, addr.mtu)
        }
        Action::Up => {
            set_up(&cfg.name, true)?;
            if cfg.table != 0 {
                add_default_route(&cfg.name, cfg.table)?;
            }
            Ok(())
        }
        // the kernel removes the route and the flows masqueraded to the device
        Action::Down => set_up(&cfg.name, false),
    }
}

const BATCH: usize = 64;

/// Packets from the device to the engine, a batch at a time.
fn read_loop(fd: RawFd, send: impl Fn(&[&[u8]])) {
    let mut bufs = vec![vec![0u8; 65536]; BATCH];
    let mut lens = [0usize; BATCH];
    loop {
        let mut n = 0;
        while n < BATCH {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // wait for the first packet, then take what is already there
            let wait = if n == 0 { -1 } else { 0 };
            if unsafe { libc::poll(&mut pfd, 1, wait) } <= 0 {
                break;
            }
            let r = unsafe { libc::read(fd, bufs[n].as_mut_ptr().cast(), bufs[n].len()) };
            if r <= 0 {
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(100));
                }
                break;
            }
            lens[n] = r as usize;
            n += 1;
        }
        if n > 0 {
            let list: Vec<&[u8]> = bufs[..n]
                .iter()
                .zip(&lens[..n])
                .map(|(b, l)| &b[..*l])
                .collect();
            send(&list);
        }
    }
}

fn ifreq(name: &str) -> std::io::Result<libc::ifreq> {
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    let b = name.as_bytes();
    if b.is_empty() || b.len() >= r.ifr_name.len() {
        return Err(std::io::Error::other("bad device name"));
    }
    for (d, s) in r.ifr_name.iter_mut().zip(b) {
        *d = *s as libc::c_char;
    }
    Ok(r)
}

fn check(r: libc::c_int) -> std::io::Result<()> {
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A TUN device (no packet info header), blocking.
fn open(name: &str) -> std::io::Result<RawFd> {
    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    check(fd)?;
    let mut r = ifreq(name)?;
    r.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if let Err(e) = check(unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut r as *mut libc::ifreq) }) {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

/// Runs an interface ioctl on a throwaway socket.
fn if_ioctl(req: libc::c_ulong, r: &mut libc::ifreq) -> std::io::Result<()> {
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    check(s)?;
    let res = check(unsafe { libc::ioctl(s, req as _, r as *mut libc::ifreq) });
    unsafe { libc::close(s) };
    res
}

fn sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

/// The tunnel address as a /32: no connected route, so the router's own traffic is untouched.
fn set_addr(name: &str, ip: Ipv4Addr) -> std::io::Result<()> {
    let mut r = ifreq(name)?;
    r.ifr_ifru.ifru_addr = sockaddr_in(ip);
    if_ioctl(libc::SIOCSIFADDR, &mut r)?;
    let mut r = ifreq(name)?;
    r.ifr_ifru.ifru_netmask = sockaddr_in(Ipv4Addr::BROADCAST);
    if_ioctl(libc::SIOCSIFNETMASK, &mut r)
}

fn set_mtu(name: &str, mtu: u32) -> std::io::Result<()> {
    let mut r = ifreq(name)?;
    r.ifr_ifru.ifru_mtu = mtu as libc::c_int;
    if_ioctl(libc::SIOCSIFMTU, &mut r)
}

fn set_up(name: &str, up: bool) -> std::io::Result<()> {
    let mut r = ifreq(name)?;
    if_ioctl(libc::SIOCGIFFLAGS, &mut r)?;
    let mut flags = unsafe { r.ifr_ifru.ifru_flags };
    let f = libc::IFF_UP as libc::c_short;
    flags = if up { flags | f } else { flags & !f };
    r.ifr_ifru.ifru_flags = flags;
    if_ioctl(libc::SIOCSIFFLAGS, &mut r)
}

fn push_attr(b: &mut Vec<u8>, kind: u16, value: u32) {
    b.extend_from_slice(&8u16.to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&value.to_ne_bytes());
}

/// RTM_NEWROUTE: `default dev <ifindex> table <table>`, replacing one that is there.
pub fn route_msg(table: u32, ifindex: u32, seq: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(44);
    b.extend_from_slice(&0u32.to_ne_bytes()); // length, below
    b.extend_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE;
    b.extend_from_slice(&(flags as u16).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    // port id: the kernel fills it in
    b.extend_from_slice(&0u32.to_ne_bytes());
    // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
    b.extend_from_slice(&[libc::AF_INET as u8, 0, 0, 0, libc::RT_TABLE_UNSPEC]);
    b.extend_from_slice(&[libc::RTPROT_STATIC, libc::RT_SCOPE_LINK, libc::RTN_UNICAST]);
    b.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut b, libc::RTA_TABLE, table);
    push_attr(&mut b, libc::RTA_OIF, ifindex);
    let len = b.len() as u32;
    b[..4].copy_from_slice(&len.to_ne_bytes());
    b
}

/// The error in a netlink ack (0: done).
pub fn ack_error(reply: &[u8]) -> Option<i32> {
    if reply.len() < 20 || u16::from_ne_bytes([reply[4], reply[5]]) != libc::NLMSG_ERROR as u16 {
        return None;
    }
    Some(i32::from_ne_bytes(reply[16..20].try_into().unwrap()))
}

fn add_default_route(name: &str, table: u32) -> std::io::Result<()> {
    let cname = CString::new(name).map_err(std::io::Error::other)?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let s = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    check(s)?;
    let msg = route_msg(table, ifindex, 1);
    let res = (|| {
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = unsafe {
            libc::sendto(
                s,
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = [0u8; 512];
        let n = unsafe { libc::recv(s, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        match ack_error(&buf[..n as usize]) {
            Some(0) => Ok(()),
            Some(e) => Err(std::io::Error::from_raw_os_error(-e)),
            None => Err(std::io::Error::other("no netlink ack")),
        }
    })();
    unsafe { libc::close(s) };
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(ip: &str) -> String {
        json!({"type": "config", "config": {"ipv4": ip, "mtu": 1380}}).to_string()
    }

    fn ready(n: usize) -> String {
        json!({"type": "ready", "carriers": n}).to_string()
    }

    #[test]
    fn up_needs_an_address_and_a_carrier() {
        let t = Instant::now();
        let mut l = Link::default();
        assert_eq!(l.event(&ready(1), t), vec![]);
        let a = l.event(&cfg("192.0.2.2"), t);
        assert_eq!(
            a,
            vec![
                Action::Configure(Addr {
                    ip: "192.0.2.2".parse().unwrap(),
                    mtu: 1380
                }),
                Action::Up
            ]
        );
        assert!(l.is_up());
        assert_eq!(l.event(&ready(2), t), vec![]);
    }

    #[test]
    fn down_after_grace_without_carriers() {
        let t = Instant::now();
        let mut l = Link::default();
        l.event(&cfg("192.0.2.2"), t);
        l.event(&ready(1), t);
        assert_eq!(l.event(&ready(0), t), vec![]);
        assert_eq!(l.tick(t + Duration::from_secs(1)), None);
        // a carrier back within the grace: stays up
        assert_eq!(l.event(&ready(1), t + Duration::from_secs(2)), vec![]);
        l.event(&ready(0), t + Duration::from_secs(3));
        assert_eq!(l.tick(t + Duration::from_secs(5)), None);
        assert_eq!(l.tick(t + Duration::from_secs(6)), Some(Action::Down));
        assert!(!l.is_up());
        assert_eq!(l.tick(t + Duration::from_secs(9)), None);
        assert_eq!(
            l.event(&ready(1), t + Duration::from_secs(10)),
            vec![Action::Up]
        );
    }

    #[test]
    fn new_address_sets_the_route_again() {
        let t = Instant::now();
        let mut l = Link::default();
        l.event(&cfg("192.0.2.2"), t);
        l.event(&ready(1), t);
        assert_eq!(l.event(&cfg("192.0.2.2"), t), vec![]);
        let change = json!({"type": "config_change", "config": {"ipv4": "192.0.2.9"}}).to_string();
        let a = l.event(&change, t);
        assert_eq!(a.len(), 2);
        assert_eq!(a[1], Action::Up);
        assert!(l.event("not json", t).is_empty());
    }

    #[test]
    fn route_message_layout() {
        let m = route_msg(202, 7, 1);
        assert_eq!(m.len(), 44);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 44);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), libc::RTM_NEWROUTE);
        assert_eq!(m[16], libc::AF_INET as u8);
        assert_eq!(m[17], 0); // default route
        assert_eq!(&m[21..24], &[4, 253, 1]);
        assert_eq!(u16::from_ne_bytes([m[30], m[31]]), libc::RTA_TABLE);
        assert_eq!(u32::from_ne_bytes(m[32..36].try_into().unwrap()), 202);
        assert_eq!(u16::from_ne_bytes([m[38], m[39]]), libc::RTA_OIF);
        assert_eq!(u32::from_ne_bytes(m[40..44].try_into().unwrap()), 7);
    }

    #[test]
    fn ack_errors() {
        let mut r = vec![0u8; 36];
        r[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        assert_eq!(ack_error(&r), Some(0));
        r[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
        assert_eq!(ack_error(&r), Some(-libc::EPERM));
        assert_eq!(ack_error(&r[..10]), None);
    }

    #[test]
    fn device_names() {
        assert!(ifreq("satmux0").is_ok());
        assert!(ifreq("").is_err());
        assert!(ifreq("a-very-long-device-name").is_err());
    }
}
