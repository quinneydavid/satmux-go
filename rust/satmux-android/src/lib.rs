//! satmux app core for Android. The app hands the VpnService TUN descriptor to [`Tunnel::attach`];
//! packets then move between it and the core (`satmux-tunnel`, through its C interface) without
//! passing through the JVM. Events (config, ready, error) go to the app as JSON. `jni` holds the
//! Java entry points (`app.satmux.core.SatmuxCore`).
//!
//! The VPNs on this device (`vpns`, amneziawg-go through `awg`) share the TUN: packets for their
//! ranges go to them instead of the relay, and names under their domains to their resolvers.

use std::ffi::{c_char, c_void, CStr, CString};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use satmux_core::Profile;
use satmux_tunnel::ffi::*;
use serde_json::{json, Value};

pub mod awg;
pub mod gateway;
pub mod ip;
pub mod jni;
pub mod vpns;

/// A profile link as the app uses it: {"name": display name, "host", "relays": [relay JSON, ..]},
/// the profile's own relay first; each relay JSON is what `Tunnel::new` takes.
pub fn profile(link: &str) -> Result<Value, String> {
    let p = Profile::parse(link).map_err(|e| e.0)?;
    let relays: Vec<Value> = p
        .endpoints()
        .into_iter()
        .map(|ep| {
            json!({"host": ep.host, "ports": p.ports(ep.port), "psk": hex::encode(&ep.psk),
                   "pin": hex::encode(ep.pin), "proto": p.proto})
        })
        .collect();
    let name = if p.name.is_empty() {
        p.host.clone()
    } else {
        p.name.clone()
    };
    Ok(json!({"name": name, "host": p.host, "relays": relays}))
}

/// Time to open a TCP connection to the relay on its first port that answers.
fn connect_ms(relay: &Value, timeout: Duration) -> Option<f64> {
    use std::net::{TcpStream, ToSocketAddrs};
    let host = relay["host"].as_str()?;
    for port in relay["ports"].as_array()?.iter().filter_map(Value::as_u64) {
        let Ok(addrs) = (host, port as u16).to_socket_addrs() else {
            return None;
        };
        for addr in addrs {
            let t = Instant::now();
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                return Some(t.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    None
}

/// Relays in the order to try them: the ones that answered, fastest first, then the rest in
/// profile order. Each gets "ms" (null when it did not answer).
pub fn rank(relays: &[Value], timeout: Duration) -> Vec<Value> {
    let threads: Vec<_> = relays
        .iter()
        .cloned()
        .map(|r| std::thread::spawn(move || connect_ms(&r, timeout)))
        .collect();
    let mut out: Vec<(Option<f64>, usize, Value)> = threads
        .into_iter()
        .zip(relays)
        .enumerate()
        .map(|(i, (t, r))| {
            let ms = t.join().ok().flatten();
            let mut r = r.clone();
            r["ms"] = json!(ms);
            (ms, i, r)
        })
        .collect();
    out.sort_by(|a, b| match (a.0, b.0) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.1.cmp(&b.1),
    });
    out.into_iter().map(|(_, _, r)| r).collect()
}

/// Where the tunnel's JSON events go. Called on the engine's threads.
pub trait Events: Send + Sync {
    fn event(&self, json: &str);
}

struct Ctx {
    /// The TUN descriptor (ours, a dup), or -1 before attach. Writers hold the read lock.
    fd: RwLock<RawFd>,
    events: Box<dyn Events>,
    /// A gateway request in progress: its answers go here instead of to the TUN.
    tap: Mutex<Option<(gateway::Flow, mpsc::Sender<Vec<u8>>)>>,
    /// The engine (set once it exists).
    engine: AtomicPtr<SatmuxTunnel>,
    /// The VPNs on this device.
    vpns: RwLock<Option<Arc<vpns::VpnSet>>>,
    dns: vpns::DnsRedirect,
}

impl Ctx {
    /// A packet for the system: DNS answers readdressed back, then to the TUN.
    fn write(&self, packet: &mut [u8]) {
        self.dns.restore(packet);
        let fd = self.fd.read().unwrap();
        if *fd >= 0 {
            // a full TUN queue drops the packet, as a full link would
            unsafe { libc::write(*fd, packet.as_ptr().cast(), packet.len()) };
        }
    }

    fn send_to_relay(&self, packets: &[&[u8]]) {
        let engine = self.engine.load(Ordering::SeqCst);
        if engine.is_null() || packets.is_empty() {
            return;
        }
        let ptrs: Vec<*const u8> = packets.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = packets.iter().map(|p| p.len()).collect();
        unsafe { satmux_tunnel_send_packets(engine, ptrs.as_ptr(), lens.as_ptr(), packets.len()) };
    }
}

/// The VPNs' way to the TUN and the relay.
struct CtxPath(*const Ctx);
// Ctx outlives every VPN set (dropped first in Tunnel::drop); its parts are thread-safe.
unsafe impl Send for CtxPath {}
unsafe impl Sync for CtxPath {}

impl vpns::Path for CtxPath {
    fn to_system(&self, packet: &mut Vec<u8>) {
        unsafe { &*self.0 }.write(packet);
    }
    fn to_relay(&self, packet: Vec<u8>) {
        unsafe { &*self.0 }.send_to_relay(&[&packet]);
    }
}

extern "C" fn on_packets(
    ctx: *mut c_void,
    packets: *const *const u8,
    lens: *const usize,
    count: usize,
) {
    let ctx = unsafe { &*(ctx as *const Ctx) };
    let fd = *ctx.fd.read().unwrap();
    if fd < 0 || packets.is_null() || lens.is_null() {
        return;
    }
    let ptrs = unsafe { std::slice::from_raw_parts(packets, count) };
    let lens = unsafe { std::slice::from_raw_parts(lens, count) };
    let tap = ctx.tap.lock().unwrap().clone();
    let vpns = ctx.vpns.read().unwrap().clone();
    for (p, l) in ptrs.iter().zip(lens) {
        let pkt = unsafe { std::slice::from_raw_parts(*p, *l) };
        if let Some((flow, tx)) = &tap {
            if flow.matches(pkt) {
                let _ = tx.send(pkt.to_vec());
                continue;
            }
        }
        if let Some(v) = &vpns {
            if v.take_carried(pkt) {
                continue;
            }
        }
        if ctx.dns.active() {
            let mut owned = pkt.to_vec();
            ctx.write(&mut owned);
        } else {
            // a full TUN queue drops the packet, as a full link would
            unsafe { libc::write(fd, p.cast(), *l) };
        }
    }
}

extern "C" fn on_event(ctx: *mut c_void, json: *const c_char) {
    let ctx = unsafe { &*(ctx as *const Ctx) };
    if let Ok(s) = unsafe { CStr::from_ptr(json) }.to_str() {
        ctx.events.event(s);
    }
}

struct Reader {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

/// One tunnel engine and the TUN descriptor it reads and writes.
pub struct Tunnel {
    handle: *mut SatmuxTunnel,
    ctx: *mut Ctx,
    reader: Option<Reader>,
    /// One gateway request at a time.
    gateway: Mutex<()>,
}

// The engine is thread-safe behind its C interface; ctx is shared read-only (fd behind a lock).
unsafe impl Send for Tunnel {}
unsafe impl Sync for Tunnel {}

#[derive(Clone, Copy)]
struct Handle(*mut SatmuxTunnel);
unsafe impl Send for Handle {}

impl Tunnel {
    /// `relay_json`, `options_json`: as for satmux_tunnel_new.
    pub fn new(
        relay_json: &str,
        options_json: &str,
        events: Box<dyn Events>,
    ) -> Result<Self, String> {
        let rj = CString::new(relay_json).map_err(|e| e.to_string())?;
        let oj = CString::new(options_json).map_err(|e| e.to_string())?;
        let ctx = Box::into_raw(Box::new(Ctx {
            fd: RwLock::new(-1),
            events,
            tap: Mutex::new(None),
            engine: AtomicPtr::new(std::ptr::null_mut()),
            vpns: RwLock::new(None),
            dns: vpns::DnsRedirect::default(),
        }));
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            satmux_tunnel_new(
                rj.as_ptr(),
                oj.as_ptr(),
                ctx.cast(),
                on_packets,
                on_event,
                &mut err,
            )
        };
        if handle.is_null() {
            drop(unsafe { Box::from_raw(ctx) });
            let msg = if err.is_null() {
                "unknown".to_string()
            } else {
                let m = unsafe { CStr::from_ptr(err) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { satmux_string_free(err) };
                m
            };
            return Err(msg);
        }
        unsafe { &*ctx }.engine.store(handle, Ordering::SeqCst);
        Ok(Self {
            handle,
            ctx,
            reader: None,
            gateway: Mutex::new(()),
        })
    }

    pub fn start(&self) {
        unsafe { satmux_tunnel_start(self.handle) };
    }

    /// Moves packets between `fd` (a TUN descriptor, one packet per read and write) and the
    /// relay. The tunnel uses its own copy; the caller keeps `fd`. A second attach replaces the first.
    pub fn attach(&mut self, fd: RawFd) -> Result<(), String> {
        let own = unsafe { libc::dup(fd) };
        if own < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        self.stop_reader();
        let old = std::mem::replace(&mut *self.ctx().fd.write().unwrap(), own);
        if old >= 0 {
            unsafe { libc::close(old) };
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let ctx = CtxPath(self.ctx);
        let thread = std::thread::Builder::new()
            .name("satmux-tun".into())
            .spawn(move || read_loop(own, ctx, &flag))
            .map_err(|e| e.to_string())?;
        self.reader = Some(Reader { stop, thread });
        Ok(())
    }

    /// Statistics as JSON (the apps' TunnelStats keys).
    pub fn stats(&self) -> String {
        let raw = unsafe { satmux_tunnel_stats(self.handle) };
        if raw.is_null() {
            return "{}".into();
        }
        let s = unsafe { CStr::from_ptr(raw) }
            .to_string_lossy()
            .into_owned();
        unsafe { satmux_string_free(raw) };
        s
    }

    /// One HTTP request to the relay's tunnel gateway (its statistics address) through the
    /// tunnel: (status, body). Needs the tunnel up (config received, attached).
    pub fn gateway_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String), String> {
        let stats: Value = serde_json::from_str(&self.stats()).map_err(|e| e.to_string())?;
        let local: std::net::Ipv4Addr = stats["address"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .ok_or("no tunnel address")?;
        let stats_url = stats["statsURL"].as_str().ok_or("no gateway")?;
        let (remote, remote_port, full) =
            gateway::target(stats_url, path).ok_or("gateway address not usable")?;
        let _one = self.gateway.lock().unwrap();
        let flow = gateway::Flow {
            local,
            local_port: 40000 + (gateway::noise() % 20000) as u16,
            remote,
            remote_port,
        };
        let (tx, rx) = mpsc::channel();
        *self.ctx().tap.lock().unwrap() = Some((flow, tx));
        let handle = Handle(self.handle);
        let send = move |p: Vec<u8>| {
            let h = handle;
            let ptr = p.as_ptr();
            let len = p.len();
            unsafe { satmux_tunnel_send_packets(h.0, &ptr, &len, 1) };
        };
        let host = format!("{remote}:{remote_port}");
        let req = gateway::request(method, &host, &full, body);
        let result = gateway::exchange(&flow, &req, &send, &rx, timeout);
        *self.ctx().tap.lock().unwrap() = None;
        let answer = result?;
        let (status, body) = gateway::parse_response(&answer).ok_or("not an HTTP answer")?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    pub fn reconnect(&self) {
        unsafe { satmux_tunnel_reconnect(self.handle) };
        if let Some(v) = self.ctx().vpns.read().unwrap().as_ref() {
            v.network_changed();
        }
    }

    /// Runs the VPNs on this device as `plan` says (see [`vpns::VpnSet::start`]); the same plan
    /// again changes nothing. Returns {"<id>": "<why>"} for the VPNs that did not start.
    pub fn set_vpns(&self, plan: &str) -> Result<Value, String> {
        if let Some(v) = self.ctx().vpns.read().unwrap().as_ref() {
            if v.plan == plan {
                return Ok(failed_json(v));
            }
        }
        let old = self.ctx().vpns.write().unwrap().take();
        drop(old); // stopped before the new ones start (ports, sessions)
        let parsed: Value = serde_json::from_str(plan).map_err(|e| e.to_string())?;
        if parsed["vpns"].as_array().is_none_or(|a| a.is_empty()) {
            return Ok(json!({}));
        }
        let set = vpns::VpnSet::start(plan, Arc::new(CtxPath(self.ctx)))?;
        let failed = failed_json(&set);
        *self.ctx().vpns.write().unwrap() = Some(Arc::new(set));
        Ok(failed)
    }

    /// {"<id>": "up" | "carried" | "connecting" | "error"} for the VPNs on this device.
    pub fn vpn_states(&self) -> Value {
        self.ctx()
            .vpns
            .read()
            .unwrap()
            .as_ref()
            .map_or_else(|| json!({}), |v| v.states())
    }

    /// Which resolvers answer which names (see [`vpns::DnsRules::from_json`]).
    pub fn set_dns(&self, rules: &str) -> Result<(), String> {
        let v: Value = serde_json::from_str(rules).map_err(|e| e.to_string())?;
        self.ctx().dns.set(vpns::DnsRules::from_json(&v));
        Ok(())
    }

    fn ctx(&self) -> &Ctx {
        unsafe { &*self.ctx }
    }

    fn stop_reader(&mut self) {
        if let Some(r) = self.reader.take() {
            r.stop.store(true, Ordering::SeqCst);
            let _ = r.thread.join();
        }
    }
}

fn failed_json(set: &vpns::VpnSet) -> Value {
    Value::Object(
        set.failed
            .iter()
            .map(|(id, why)| (id.clone(), json!(why)))
            .collect(),
    )
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop_reader();
        let vpns = self.ctx().vpns.write().unwrap().take();
        drop(vpns);
        self.ctx()
            .engine
            .store(std::ptr::null_mut(), Ordering::SeqCst);
        unsafe { satmux_tunnel_free(self.handle) };
        let ctx = unsafe { Box::from_raw(self.ctx) };
        let fd = *ctx.fd.read().unwrap();
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
    }
}

const BATCH: usize = 64;

fn read_loop(fd: RawFd, ctx: CtxPath, stop: &AtomicBool) {
    let ctx = unsafe { &*ctx.0 };
    let mut bufs = vec![vec![0u8; 65536]; BATCH];
    let mut lens = vec![0usize; BATCH];
    // readdressed DNS questions (their own buffers), by batch slot
    let mut changed: Vec<Option<Vec<u8>>> = vec![None; BATCH];
    while !stop.load(Ordering::SeqCst) {
        let mut n = 0;
        let mut wait = 250;
        let vpns = ctx.vpns.read().unwrap().clone();
        while n < BATCH {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut pfd, 1, wait) } <= 0 {
                break;
            }
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 && n == 0 {
                std::thread::sleep(Duration::from_millis(100));
                break;
            }
            let r = unsafe { libc::read(fd, bufs[n].as_mut_ptr().cast(), bufs[n].len()) };
            if r <= 0 {
                break;
            }
            wait = 0;
            let len = r as usize;
            let redirected = ctx.dns.redirect(&bufs[n][..len]);
            let pkt = redirected.as_deref().unwrap_or(&bufs[n][..len]);
            if vpns.as_ref().is_some_and(|v| v.take(pkt)) {
                continue;
            }
            lens[n] = len;
            changed[n] = redirected;
            n += 1;
        }
        if n > 0 {
            let packets: Vec<&[u8]> = (0..n)
                .map(|i| changed[i].as_deref().unwrap_or(&bufs[i][..lens[i]]))
                .collect();
            ctx.send_to_relay(&packets);
            changed[..n].iter_mut().for_each(|c| *c = None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    const PIN2: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    const PSK: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn profile_relays() {
        let link = format!(
            "satmux://{PSK}@home.example:8444?pin={PIN}&name=Home&proto=5&alt=993,443&relay=far.example:443~{PIN2}"
        );
        let p = profile(&link).unwrap();
        assert_eq!(p["name"], "Home");
        let relays = p["relays"].as_array().unwrap();
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0]["host"], "home.example");
        assert_eq!(relays[0]["ports"], json!([8444, 993, 443]));
        assert_eq!(relays[0]["psk"], PSK);
        assert_eq!(relays[0]["proto"], 5);
        assert_eq!(relays[1]["host"], "far.example");
        assert_eq!(relays[1]["pin"], PIN2);
        assert_eq!(relays[1]["ports"], json!([443, 993]));
    }

    #[test]
    fn profile_name_and_errors() {
        let p = profile(&format!("satmux://{PSK}@relay.example?pin={PIN}")).unwrap();
        assert_eq!(p["name"], "relay.example");
        assert_eq!(p["relays"][0]["proto"], 4);
        assert!(profile("https://example.com").is_err());
        assert!(profile(&format!("satmux://00@relay.example?pin={PIN}")).is_err());
    }

    #[test]
    fn key_derivation_gives_each_relay_its_key() {
        let link = format!("satmux://{PSK}@a.example?pin={PIN}&kd=1&relay=b.example:443~{PIN2}");
        let p = profile(&link).unwrap();
        let (a, b) = (&p["relays"][0]["psk"], &p["relays"][1]["psk"]);
        assert_ne!(a, PSK);
        assert_ne!(a, b);
    }

    #[test]
    fn rank_puts_answering_relays_first() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let relays = vec![
            json!({"host": "127.0.0.1", "ports": [closed]}),
            json!({"host": "127.0.0.1", "ports": [closed, open]}),
        ];
        let ranked = rank(&relays, Duration::from_secs(2));
        assert_eq!(ranked[0]["ports"], json!([closed, open]));
        assert!(ranked[0]["ms"].is_f64());
        assert!(ranked[1]["ms"].is_null());
    }

    struct Quiet;
    impl Events for Quiet {
        fn event(&self, _: &str) {}
    }

    #[test]
    fn bad_relay_is_an_error() {
        assert!(Tunnel::new("{}", "", Box::new(Quiet)).is_err());
        let relay = json!({"host": "127.0.0.1", "ports": [1], "psk": PSK, "pin": "00"});
        let e = Tunnel::new(&relay.to_string(), "", Box::new(Quiet))
            .err()
            .unwrap();
        assert!(e.contains("pin"), "{e}");
    }

    #[test]
    fn attach_and_drop_without_relay() {
        let relay = json!({"host": "127.0.0.1", "ports": [1], "psk": PSK, "pin": PIN});
        let mut t = Tunnel::new(&relay.to_string(), "", Box::new(Quiet)).unwrap();
        let mut fds = [0; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) },
            0
        );
        t.attach(fds[0]).unwrap();
        t.attach(fds[0]).unwrap();
        let packet = [0x45u8; 40];
        unsafe { libc::write(fds[1], packet.as_ptr().cast(), packet.len()) };
        std::thread::sleep(Duration::from_millis(100));
        let stats: Value = serde_json::from_str(&t.stats()).unwrap();
        assert_eq!(stats["carriersReady"], 0);
        drop(t);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }
}
