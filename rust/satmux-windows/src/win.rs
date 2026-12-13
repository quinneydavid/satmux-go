//! The Windows side: a Wintun adapter, its addresses and routes (netsh/route, run as admin), and
//! the app core moving packets between them and the relay. Also Can't Connect's hold: the adapter
//! takes all traffic and drops it until the user chooses.

use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use satmux_tunnel::{Engine, Options, Relay, Sink};
use serde_json::Value;

use crate::http::{self, NetworkCheck};
use crate::{
    default_route, dns_commands, down_commands, hold_commands, lan_commands, lan_down_commands,
    local_subnets, measure, relay_ips, up_commands, DefaultRoute, TunnelConfig, ADAPTER, VERSION,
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
    if measure(order, Duration::from_secs(3)).is_empty() {
        return match http::check_network() {
            NetworkCheck::Online => match Hold::start(&wintun, order, route, &bypass) {
                Ok(h) => Outcome::CantConnect(h),
                Err(e) => Outcome::Failed(e),
            },
            NetworkCheck::Portal => Outcome::Failed("Sign in to this network first.".into()),
            NetworkCheck::Offline => Outcome::Failed("No internet connection.".into()),
        };
    }
    let lan = if allow_local_network {
        vec![]
    } else {
        local_subnets(&route_print, route.local)
    };
    let mut last = String::from("No relay answered.");
    for relay in order {
        match Tunnel::try_relay(&wintun, relay, route, &bypass, &lan) {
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
    relays: Vec<Ipv4Addr>,
    route: DefaultRoute,
    /// Local subnets to send through the tunnel (Allow Local Network Access off).
    local_subnets: Vec<(Ipv4Addr, u8)>,
    ifindex: u32,
    failed: AtomicBool,
}

struct ToAdapter(Arc<Shared>);

impl Sink for ToAdapter {
    fn packets(&self, packets: &[&[u8]]) {
        for p in packets {
            // a full ring drops the packet, as a full link would
            if let Ok(mut pk) = self.0.session.allocate_send_packet(p.len() as u16) {
                pk.bytes_mut().copy_from_slice(p);
                self.0.session.send_packet(pk);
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
                run_all(up_commands(
                    &cfg,
                    s.ifindex,
                    Some(s.route.gateway),
                    &s.relays,
                ));
                let dns = s.dns_override.lock().unwrap().clone();
                if !dns.is_empty() {
                    run_all(dns_commands(s.ifindex, &dns));
                }
                if !s.local_subnets.is_empty() {
                    run_all(lan_commands(&s.local_subnets, s.ifindex, s.route));
                }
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
        route: DefaultRoute,
        bypass: &[Ipv4Addr],
        lan: &[(Ipv4Addr, u8)],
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
            relays: bypass.to_vec(),
            route,
            local_subnets: lan.to_vec(),
            ifindex,
            failed: AtomicBool::new(false),
        });
        let opts = Options {
            client: format!("satmux-windows/{VERSION}"),
            max_ping_interval: 15.0,
            ..Options::default()
        };
        let engine = Engine::new(relay.clone(), opts, Arc::new(ToAdapter(shared.clone())))?;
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
            run_all(down_commands(bypass));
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
                        Ok(p) => inner.send_packets(&[p.bytes()]),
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

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut e) = self.engine.take() {
            e.stop();
        }
        let _ = self.shared.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        run_all(down_commands(&self.shared.relays));
        if !self.shared.local_subnets.is_empty() {
            run_all(lan_down_commands(self.shared.route));
        }
        *self.shared.state.lock().unwrap() = State::Off;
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
    bypass: Vec<Ipv4Addr>,
    probe: Vec<Ipv4Addr>,
    ports: Vec<u16>,
}

impl Hold {
    fn start(
        wintun: &wintun::Wintun,
        order: &[Relay],
        route: DefaultRoute,
        bypass: &[Ipv4Addr],
    ) -> Result<Hold, String> {
        let adapter = open_adapter(wintun)?;
        let ifindex = adapter.get_adapter_index().map_err(|e| e.to_string())?;
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| e.to_string())?,
        );
        run_all(hold_commands(ifindex, Some(route.gateway), bypass));
        let reader = {
            let session = session.clone();
            std::thread::spawn(move || while session.receive_blocking().is_ok() {})
        };
        let mut ports: Vec<u16> = order.iter().flat_map(|r| r.ports.clone()).collect();
        ports.sort();
        ports.dedup();
        Ok(Hold {
            session,
            reader: Some(reader),
            _adapter: adapter,
            bypass: bypass.to_vec(),
            probe: addresses(order),
            ports,
        })
    }

    /// The relays' addresses and ports, to try again (see [`crate::any_answers`]).
    pub fn targets(&self) -> (Vec<Ipv4Addr>, Vec<u16>) {
        (self.probe.clone(), self.ports.clone())
    }

    pub fn stop(&mut self) {
        let _ = self.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        run_all(down_commands(&self.bypass));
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
