//! The Windows side: a Wintun adapter, its addresses and routes (netsh/route, run as admin), and
//! the app core moving packets between them and the relay. Also Can't Connect's hold: the adapter
//! takes all traffic and drops it until the user chooses. The VPNs on this PC run on the same
//! adapter's packets ([`Plane`]).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use satmux_tunnel::engine::Inner;
use satmux_tunnel::{Engine, Options, Relay, Sink};
use serde_json::Value;

use crate::device_vpns::{DnsRule, Outputs, Spec, Timing, VpnSet};
use crate::http::{self, NetworkCheck};
use crate::network::{self, Outside};
use crate::{
    alone_commands, default_route, dns_commands, down_commands, hold_commands, local_subnets,
    measure, mtu_command, mtu_with_vpns, relay_ips, relay_routes, up_commands, vpn_routes,
    vpn_routes_down, DefaultRoute, TunnelConfig, ADAPTER, VERSION,
};

/// No console window flashes up for the helper commands.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Off,
    Connecting,
    Connected { relay: String },
    Failed(String),
}

pub fn run(cmd: &[String]) -> Result<String, String> {
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{}: {e}", cmd[0]))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{}: {}",
            cmd.join(" "),
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

fn run_all(cmds: Vec<Vec<String>>) {
    for c in cmds {
        let _ = run(&c); // "already exists" on a config change is fine
    }
}

/// `route print -4` and the default route from it, before the tunnel takes over.
fn network() -> Option<(String, DefaultRoute)> {
    let out = run(&["route".into(), "print".into(), "-4".into()]).ok()?;
    let r = default_route(&out)?;
    Some((out, r))
}

/// The default route now (the adapter's routes are /1 halves, so this is still the network's).
pub fn current_route() -> Option<DefaultRoute> {
    network().map(|(_, r)| r)
}

/// The default route now and the `route print -4` it came from (for the local subnets).
pub fn current_network() -> Option<(String, DefaultRoute)> {
    network()
}

fn write_packet(session: &Arc<wintun::Session>, p: &[u8]) {
    // a full ring drops the packet, as a full link would
    if let Ok(mut pk) = session.allocate_send_packet(p.len() as u16) {
        pk.bytes_mut().copy_from_slice(p);
        session.send_packet(pk);
    }
}

// MARK: VPNs on this PC

/// Where the VPNs' packets go: decrypted ones to the adapter, carried ones to Satmux.
struct VpnOut {
    session: Arc<wintun::Session>,
    engine: Option<Arc<Inner>>,
}

impl Outputs for VpnOut {
    fn carried(&self, packet: &[u8]) -> bool {
        match &self.engine {
            Some(e) => {
                e.send_packets(&[packet]);
                true
            }
            None => false,
        }
    }

    fn system(&self, packet: &[u8]) {
        write_packet(&self.session, packet);
    }
}

#[derive(Default)]
struct Added {
    endpoints: Vec<Ipv4Addr>,
    prefixes: Vec<(Ipv4Addr, u8)>,
}

/// The VPNs on this PC on the adapter's packets: next to Satmux, or alone at Can't Connect.
pub struct Plane {
    session: Arc<wintun::Session>,
    ifindex: u32,
    /// The network's gateway: the VPN servers' routes go through it.
    gateway: Mutex<Ipv4Addr>,
    /// Addresses that keep the original route already (the relays): left as they are.
    keep: Vec<Ipv4Addr>,
    set: RwLock<Option<Arc<VpnSet>>>,
    engine: Mutex<Option<Arc<Inner>>>,
    /// Satmux's tunnel address, prefix length and MTU; None while traffic is held.
    local: Mutex<Option<(Ipv4Addr, u8, u32)>>,
    added: Mutex<Added>,
    /// Held while VPNs start or stop; true once the adapter goes away.
    applying: Mutex<bool>,
}

impl Plane {
    fn new(
        session: Arc<wintun::Session>,
        ifindex: u32,
        gateway: Ipv4Addr,
        keep: &[Ipv4Addr],
    ) -> Arc<Self> {
        Arc::new(Self {
            session,
            ifindex,
            gateway: Mutex::new(gateway),
            keep: keep.to_vec(),
            set: RwLock::new(None),
            engine: Mutex::new(None),
            local: Mutex::new(None),
            added: Mutex::new(Added::default()),
            applying: Mutex::new(false),
        })
    }

    fn takes(&self, p: &[u8]) -> bool {
        self.set
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.takes(p))
    }

    fn carried_back(&self, p: &[u8]) -> bool {
        self.set
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.carried_back(p))
    }

    /// Satmux's tunnel settings arrived or changed.
    fn set_local(&self, cfg: &TunnelConfig) {
        *self.local.lock().unwrap() = Some((cfg.ipv4, cfg.prefix, cfg.mtu));
        if let Some(s) = &*self.set.read().unwrap() {
            s.set_local(Some((cfg.ipv4, cfg.prefix)));
            let mtu = mtu_with_vpns(cfg.mtu, s.mtu());
            let _ = run(&mtu_command(self.ifindex, mtu));
        }
    }

    /// Runs `specs` in place of what ran before; `exit` takes everything the others don't. Those
    /// that don't start are returned (name, why).
    pub fn apply(&self, specs: Vec<Spec>, exit: Option<&str>) -> Vec<(String, String)> {
        let closed = self.applying.lock().unwrap();
        self.clear_locked();
        if specs.is_empty() || *closed {
            return vec![];
        }
        let local = *self.local.lock().unwrap();
        let mut endpoints: Vec<Ipv4Addr> = specs
            .iter()
            .map(|s| *s.endpoint.ip())
            .filter(|a| !self.keep.contains(a))
            .collect();
        endpoints.sort();
        endpoints.dedup();
        // the servers keep the original route before the first handshake goes out
        let gateway = *self.gateway.lock().unwrap();
        run_all(relay_routes(Some(gateway), &endpoints));
        let out = Arc::new(VpnOut {
            session: self.session.clone(),
            engine: self.engine.lock().unwrap().clone(),
        });
        let (set, failed) = VpnSet::start(
            specs,
            exit,
            local.map(|(a, p, _)| (a, p)),
            out,
            Timing::default(),
        );
        let prefixes: Vec<(Ipv4Addr, u8)> = set
            .router()
            .prefixes()
            .into_iter()
            .map(|(n, l)| (Ipv4Addr::from(n), l))
            .collect();
        run_all(vpn_routes(self.ifindex, &prefixes));
        match (local, set.exit_config()) {
            (Some((_, _, mtu)), _) => {
                let _ = run(&mtu_command(self.ifindex, mtu_with_vpns(mtu, set.mtu())));
            }
            // alone: the adapter becomes the VPN's
            (None, Some(c)) => {
                if let Some(own) = c.own_address() {
                    run_all(alone_commands(self.ifindex, own, &c.dns, c.mtu()));
                }
            }
            _ => {}
        }
        *self.added.lock().unwrap() = Added {
            endpoints,
            prefixes,
        };
        *self.set.write().unwrap() = (!set.is_empty()).then_some(set);
        failed
    }

    fn clear_locked(&self) {
        let old = self.set.write().unwrap().take();
        let ran = old.is_some();
        if let Some(s) = old {
            s.stop();
        }
        let a = std::mem::take(&mut *self.added.lock().unwrap());
        run_all(vpn_routes_down(self.ifindex, &a.prefixes));
        run_all(down_commands(&a.endpoints));
        if let (true, Some((_, _, mtu))) = (ran, *self.local.lock().unwrap()) {
            let _ = run(&mtu_command(self.ifindex, mtu));
        }
    }

    /// Another network: the VPN servers' routes go through this gateway from the next
    /// [`Plane::apply`].
    fn set_gateway(&self, gateway: Ipv4Addr) {
        *self.gateway.lock().unwrap() = gateway;
    }

    /// The adapter goes away: every VPN stops, their routes go, and none start again (a start
    /// still under way finishes first, then stops here).
    fn close(&self) {
        let mut closed = self.applying.lock().unwrap();
        *closed = true;
        self.clear_locked();
    }

    /// "Connected", "Connecting…" or "Not Reachable", by id.
    pub fn statuses(&self) -> HashMap<String, String> {
        self.set
            .read()
            .unwrap()
            .as_ref()
            .map(|s| s.statuses())
            .unwrap_or_default()
    }

    /// A line for each running VPN, for Diagnostics.
    pub fn describe(&self) -> Vec<String> {
        self.set
            .read()
            .unwrap()
            .as_ref()
            .map(|s| s.describe())
            .unwrap_or_default()
    }

    /// The exit VPN's resolvers and the split VPNs' (domains, resolvers).
    pub fn dns(&self) -> (Vec<Ipv4Addr>, Vec<DnsRule>) {
        match &*self.set.read().unwrap() {
            Some(s) => (s.exit_dns(), s.dns_rules()),
            None => (vec![], vec![]),
        }
    }
}

fn load_wintun() -> Result<wintun::Wintun, String> {
    unsafe { wintun::load() }.map_err(|_| "wintun.dll is missing.".to_string())
}

fn open_adapter(w: &wintun::Wintun) -> Result<Arc<wintun::Adapter>, String> {
    match wintun::Adapter::open(w, ADAPTER) {
        Ok(a) => Ok(a),
        Err(_) => wintun::Adapter::create(w, ADAPTER, "Satmux", None)
            .map_err(|e| format!("Can’t create the network adapter ({e}). Run as administrator.")),
    }
}

/// Every relay's IPv4 addresses, looked up before the tunnel: they keep the original route.
fn addresses(relays: &[Relay]) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = relays.iter().flat_map(relay_ips).collect();
    out.sort();
    out.dedup();
    out
}

/// What a connect ended with.
pub enum Outcome {
    Up(Tunnel),
    /// The internet works but no relay answers: traffic is held.
    CantConnect(Hold),
    Failed(String),
}

/// Connects through the first of `order` that works. `all` is every relay of the link: their
/// addresses stay outside the tunnel, so they can be measured and tried while connected.
pub fn connect(order: &[Relay], all: &[Relay], allow_local_network: bool) -> Outcome {
    let wintun = match load_wintun() {
        Ok(w) => w,
        Err(e) => return Outcome::Failed(e),
    };
    let Some((route_print, route)) = network() else {
        return Outcome::Failed("No internet connection.".into());
    };
    let bypass = addresses(all);
    // the travel router's page, while this PC's resolver is still the network's
    let router_page =
        network::resolve_router_page().or_else(|| network::ask_gateway(route.gateway));
    let mut outside = Outside {
        route,
        bypass,
        subnets: local_subnets(&route_print, route.local),
        allow_local: true,
        router_page,
    };
    if measure(order, Duration::from_secs(3)).is_empty() {
        return match http::check_network() {
            NetworkCheck::Online => match Hold::start(&wintun, order, outside) {
                Ok(h) => Outcome::CantConnect(h),
                Err(e) => Outcome::Failed(e),
            },
            NetworkCheck::Portal => Outcome::Failed("Sign in to this network first.".into()),
            NetworkCheck::Offline => Outcome::Failed("No internet connection.".into()),
        };
    }
    outside.allow_local = allow_local_network;
    let mut last = String::from("No relay answered.");
    for relay in order {
        match Tunnel::try_relay(&wintun, relay, &outside) {
            Ok(t) => return Outcome::Up(t),
            Err(e) => last = e,
        }
    }
    Outcome::Failed(last)
}

struct Shared {
    session: Arc<wintun::Session>,
    state: Mutex<State>,
    applied: Mutex<Option<TunnelConfig>>,
    /// Exit VPN resolvers that replace the relay's DNS servers while chosen.
    dns_override: Mutex<Vec<Ipv4Addr>>,
    /// The routes outside the adapter, for the network now.
    outside: Mutex<Outside>,
    ifindex: u32,
    failed: AtomicBool,
    plane: Arc<Plane>,
}

struct ToAdapter(Arc<Shared>);

impl Sink for ToAdapter {
    fn packets(&self, packets: &[&[u8]]) {
        for p in packets {
            // a VPN's datagram carried back is the VPN's
            if !self.0.plane.carried_back(p) {
                write_packet(&self.0.session, p);
            }
        }
    }

    fn event(&self, json: &str) {
        let Ok(e) = serde_json::from_str::<Value>(json) else {
            return;
        };
        let s = &self.0;
        match e["type"].as_str() {
            Some("config") | Some("config_change") => {
                let Some(cfg) = TunnelConfig::parse(&e["config"]) else {
                    return;
                };
                let mut applied = s.applied.lock().unwrap();
                if applied.as_ref() == Some(&cfg) {
                    return;
                }
                run_all(up_commands(&cfg, s.ifindex, &s.outside.lock().unwrap()));
                let dns = s.dns_override.lock().unwrap().clone();
                if !dns.is_empty() {
                    run_all(dns_commands(s.ifindex, &dns));
                }
                s.plane.set_local(&cfg);
                *applied = Some(cfg);
            }
            Some("ready") => {
                let mut st = s.state.lock().unwrap();
                if let State::Connecting = *st {
                    *st = State::Connected {
                        relay: String::new(),
                    };
                }
            }
            // a failure before the tunnel came up: try the next relay
            Some("error") if s.applied.lock().unwrap().is_none() => {
                s.failed.store(true, Ordering::SeqCst);
                *s.state.lock().unwrap() =
                    State::Failed(e["error"].as_str().unwrap_or("").to_string());
            }
            _ => {}
        }
    }
}

/// A running tunnel. Dropping it (or [`Tunnel::stop`]) takes the adapter and routes away.
pub struct Tunnel {
    engine: Option<Engine>,
    shared: Arc<Shared>,
    reader: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    _adapter: Arc<wintun::Adapter>,
    relay_host: String,
}

impl Tunnel {
    /// The command line's connect: the link's relays, fastest first, the local network direct.
    pub fn start(link: &str) -> Result<Tunnel, String> {
        let link = crate::parse_link(link)?;
        let order = crate::rank(&link.relays, Duration::from_secs(3));
        match connect(&order, &link.relays, true) {
            Outcome::Up(t) => Ok(t),
            Outcome::CantConnect(mut h) => {
                h.stop();
                Err("Can’t connect on this network.".into())
            }
            Outcome::Failed(e) => Err(e),
        }
    }

    fn try_relay(
        wintun: &wintun::Wintun,
        relay: &Relay,
        outside: &Outside,
    ) -> Result<Tunnel, String> {
        if relay_ips(relay).is_empty() {
            return Err(format!("Can’t find {}.", relay.host));
        }
        let adapter = open_adapter(wintun)?;
        let ifindex = adapter.get_adapter_index().map_err(|e| e.to_string())?;
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| e.to_string())?,
        );
        let shared = Arc::new(Shared {
            session: session.clone(),
            state: Mutex::new(State::Connecting),
            applied: Mutex::new(None),
            dns_override: Mutex::new(vec![]),
            outside: Mutex::new(outside.clone()),
            ifindex,
            failed: AtomicBool::new(false),
            plane: Plane::new(
                session.clone(),
                ifindex,
                outside.route.gateway,
                &outside.bypass,
            ),
        });
        let opts = Options {
            client: format!("satmux-windows/{VERSION}"),
            max_ping_interval: 15.0,
            ..Options::default()
        };
        let engine = Engine::new(relay.clone(), opts, Arc::new(ToAdapter(shared.clone())))?;
        *shared.plane.engine.lock().unwrap() = Some(engine.inner.clone());
        engine.start();
        // wait for the relay's tunnel settings (or a failure) before taking over the routes
        for _ in 0..450 {
            if shared.applied.lock().unwrap().is_some() || shared.failed.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if shared.applied.lock().unwrap().is_none() {
            let why = match &*shared.state.lock().unwrap() {
                State::Failed(e) if !e.is_empty() => e.clone(),
                _ => "no answer".into(),
            };
            let mut e = engine;
            e.stop();
            let _ = session.shutdown();
            run_all(outside.down(ifindex));
            return Err(format!("{} didn’t connect ({why}).", relay.host));
        }
        *shared.state.lock().unwrap() = State::Connected {
            relay: relay.host.clone(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (shared, stop) = (shared.clone(), stop.clone());
            let inner = engine.inner.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match shared.session.receive_blocking() {
                        Ok(p) => {
                            if !shared.plane.takes(p.bytes()) {
                                inner.send_packets(&[p.bytes()]);
                            }
                        }
                        Err(_) => break, // the session was shut down
                    }
                }
            })
        };
        Ok(Tunnel {
            engine: Some(engine),
            shared,
            reader: Some(reader),
            stop,
            _adapter: adapter,
            relay_host: relay.host.clone(),
        })
    }

    pub fn state(&self) -> State {
        self.shared.state.lock().unwrap().clone()
    }

    pub fn relay(&self) -> &str {
        &self.relay_host
    }

    /// The core's statistics (carriersReady, rttMs, reconnects, address, connectedSince...).
    pub fn stats(&self) -> Value {
        self.engine
            .as_ref()
            .map(|e| e.stats())
            .unwrap_or(Value::Null)
    }

    /// The tunnel gateway's page, once the relay sent its settings.
    pub fn stats_url(&self) -> Option<String> {
        self.shared
            .applied
            .lock()
            .unwrap()
            .as_ref()?
            .stats_url
            .clone()
    }

    /// An exit VPN's resolvers answer every name while it is chosen; empty goes back to the
    /// relay's.
    pub fn set_dns(&self, servers: &[Ipv4Addr]) {
        let mut cur = self.shared.dns_override.lock().unwrap();
        if cur.as_slice() == servers {
            return;
        }
        *cur = servers.to_vec();
        let relay_dns = self
            .shared
            .applied
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.dns.clone())
            .unwrap_or_default();
        let dns = if servers.is_empty() {
            relay_dns
        } else {
            servers.to_vec()
        };
        run_all(dns_commands(self.shared.ifindex, &dns));
    }

    /// The VPNs on this PC, next to this tunnel.
    pub fn vpns(&self) -> Arc<Plane> {
        self.shared.plane.clone()
    }

    /// The default route the routes outside the adapter are set for.
    pub fn route(&self) -> DefaultRoute {
        self.shared.outside.lock().unwrap().route
    }

    /// Every carrier closes and dials again at once (after sleep).
    pub fn redial(&self) {
        if let Some(e) = &self.engine {
            e.reconnect();
        }
    }

    /// For another network, from a background thread.
    pub fn rerouter(&self) -> Option<Rerouter> {
        Some(Rerouter {
            shared: self.shared.clone(),
            engine: self.engine.as_ref()?.inner.clone(),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.shared.plane.close();
        if let Some(mut e) = self.engine.take() {
            e.stop();
        }
        let _ = self.shared.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        // Off first: a move to another network under way adds nothing after this
        *self.shared.state.lock().unwrap() = State::Off;
        run_all(
            self.shared
                .outside
                .lock()
                .unwrap()
                .down(self.shared.ifindex),
        );
    }
}

/// Moves a running tunnel to another network.
pub struct Rerouter {
    shared: Arc<Shared>,
    engine: Arc<Inner>,
}

impl Rerouter {
    /// The routes outside the adapter for the new default route (the local subnets from
    /// `route_print`, satmux.router asked of the new gateway), then every carrier dials again.
    /// `force`: set again even if nothing changed (the network was gone). The VPNs on this PC
    /// route through the new gateway from their next start.
    pub fn apply(&self, route: DefaultRoute, route_print: &str, force: bool) {
        let s = &self.shared;
        let mut new = {
            let mut cur = s.outside.lock().unwrap();
            if *s.state.lock().unwrap() == State::Off {
                return;
            }
            let new = Outside {
                route,
                bypass: cur.bypass.clone(),
                subnets: local_subnets(route_print, route.local),
                allow_local: cur.allow_local,
                router_page: None,
            };
            run_all(network::reroute(&cur, &new, s.ifindex, force));
            *cur = new.clone();
            new
        };
        s.plane.set_gateway(route.gateway);
        // the new gateway is reachable outside the tunnel now: ask it for satmux.router
        if let Some(page) = network::ask_gateway(route.gateway) {
            let before = new.up(s.ifindex);
            new.router_page = Some(page);
            let mut cur = s.outside.lock().unwrap();
            if cur.route == route && *s.state.lock().unwrap() != State::Off {
                run_all(
                    new.up(s.ifindex)
                        .into_iter()
                        .filter(|c| !before.contains(c))
                        .collect(),
                );
                *cur = new;
            }
        }
        self.engine.reconnect();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if self.engine.is_some() {
            self.stop();
        }
    }
}

/// Can't Connect: the adapter takes all traffic and drops it, until a relay answers or the user
/// chooses. The relays stay reachable (by address: names may not resolve while held).
pub struct Hold {
    session: Arc<wintun::Session>,
    reader: Option<JoinHandle<()>>,
    _adapter: Arc<wintun::Adapter>,
    ifindex: u32,
    /// The relays and the travel router's page stay outside (the local network stays direct).
    outside: Outside,
    probe: Vec<Ipv4Addr>,
    ports: Vec<u16>,
    /// Use <VPN>: that VPN takes the held traffic.
    plane: Arc<Plane>,
}

impl Hold {
    fn start(wintun: &wintun::Wintun, order: &[Relay], outside: Outside) -> Result<Hold, String> {
        let adapter = open_adapter(wintun)?;
        let ifindex = adapter.get_adapter_index().map_err(|e| e.to_string())?;
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| e.to_string())?,
        );
        run_all(hold_commands(ifindex, &outside));
        let plane = Plane::new(
            session.clone(),
            ifindex,
            outside.route.gateway,
            &outside.bypass,
        );
        let reader = {
            let (session, plane) = (session.clone(), plane.clone());
            std::thread::spawn(move || {
                // dropped, unless a VPN runs alone
                while let Ok(p) = session.receive_blocking() {
                    plane.takes(p.bytes());
                }
            })
        };
        let mut ports: Vec<u16> = order.iter().flat_map(|r| r.ports.clone()).collect();
        ports.sort();
        ports.dedup();
        Ok(Hold {
            session,
            reader: Some(reader),
            _adapter: adapter,
            ifindex,
            outside,
            probe: addresses(order),
            ports,
            plane,
        })
    }

    /// The relays' addresses and ports, to try again (see [`crate::any_answers`]).
    pub fn targets(&self) -> (Vec<Ipv4Addr>, Vec<u16>) {
        (self.probe.clone(), self.ports.clone())
    }

    /// The default route when traffic was held: another one means another network.
    pub fn route(&self) -> DefaultRoute {
        self.outside.route
    }

    /// Use <VPN>: [`Plane::apply`] with that VPN as the exit gives it the held traffic.
    pub fn vpns(&self) -> Arc<Plane> {
        self.plane.clone()
    }

    pub fn stop(&mut self) {
        self.plane.close();
        let _ = self.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        run_all(self.outside.down(self.ifindex));
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.reader.is_some() {
            self.stop();
        }
    }
}

/// Runs the Name Resolution Policy commands for the server VPNs' domains.
pub fn apply_dns_rules(cmds: Vec<Vec<String>>) {
    run_all(cmds);
}

/// Windows tells the app about network changes (an interface up or down, a route added or gone):
/// each one posts `message` to the window, which looks at the default route again soon after. Our
/// own route changes notify too; the default route stays the same then.
pub struct NetworkEvents {
    handles: Vec<windows_sys::Win32::Foundation::HANDLE>,
    _context: Box<(isize, u32)>,
}

unsafe extern "system" fn notify_interface(
    context: *const core::ffi::c_void,
    _row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_ROW,
    _kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    post_change(context);
}

unsafe extern "system" fn notify_route(
    context: *const core::ffi::c_void,
    _row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
    _kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    post_change(context);
}

unsafe fn post_change(context: *const core::ffi::c_void) {
    if let Some(&(hwnd, message)) = (context as *const (isize, u32)).as_ref() {
        windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(hwnd as _, message, 0, 0);
    }
}

impl NetworkEvents {
    /// `hwnd` gets `message` on each change (IPv4 interfaces and routes).
    pub fn start(hwnd: isize, message: u32) -> NetworkEvents {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            NotifyIpInterfaceChange, NotifyRouteChange2,
        };
        use windows_sys::Win32::Networking::WinSock::AF_INET;
        let context = Box::new((hwnd, message));
        let ctx = &*context as *const (isize, u32) as *const core::ffi::c_void;
        let mut handles = vec![];
        unsafe {
            let mut h = std::ptr::null_mut();
            if NotifyIpInterfaceChange(AF_INET, Some(notify_interface), ctx, 0, &mut h) == 0 {
                handles.push(h);
            }
            let mut h = std::ptr::null_mut();
            if NotifyRouteChange2(AF_INET, Some(notify_route), ctx, 0, &mut h) == 0 {
                handles.push(h);
            }
        }
        NetworkEvents {
            handles,
            _context: context,
        }
    }

    /// Whether Windows took both registrations (otherwise the default route is only polled).
    pub fn active(&self) -> bool {
        self.handles.len() == 2
    }
}

impl Drop for NetworkEvents {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;
        for h in self.handles.drain(..) {
            unsafe { CancelMibChangeNotify2(h) };
        }
    }
}
