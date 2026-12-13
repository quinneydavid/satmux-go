//! The Windows side: a Wintun adapter, its addresses and routes (netsh/route, run as admin), and
//! the app core moving packets between them and the relay.

use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use satmux_tunnel::{Engine, Options, Relay, Sink};
use serde_json::Value;

use crate::{
    default_gateway, down_commands, rank, relay_ips, up_commands, TunnelConfig, ADAPTER, VERSION,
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

fn run(cmd: &[String]) -> Result<String, String> {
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

struct Shared {
    session: Arc<wintun::Session>,
    state: Mutex<State>,
    applied: Mutex<Option<TunnelConfig>>,
    relays: Vec<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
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
        match e["type"].as_str() {
            Some("config") | Some("config_change") => {
                let Some(cfg) = TunnelConfig::parse(&e["config"]) else {
                    return;
                };
                let mut applied = self.0.applied.lock().unwrap();
                if applied.as_ref() == Some(&cfg) {
                    return;
                }
                for c in up_commands(&cfg, self.0.ifindex, self.0.gateway, &self.0.relays) {
                    let _ = run(&c); // "already exists" on a config change is fine
                }
                *applied = Some(cfg);
            }
            Some("ready") => {
                let mut s = self.0.state.lock().unwrap();
                if let State::Connecting = *s {
                    *s = State::Connected {
                        relay: String::new(),
                    };
                }
            }
            // a failure before the tunnel came up: try the next relay
            Some("error") if self.0.applied.lock().unwrap().is_none() => {
                self.0.failed.store(true, Ordering::SeqCst);
                *self.0.state.lock().unwrap() =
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
    /// Opens the adapter and connects to the best relay of the link: the fastest that answers,
    /// then the next one if it fails before the tunnel comes up.
    pub fn start(link: &str) -> Result<Tunnel, String> {
        let link = crate::parse_link(link)?;
        let wintun = unsafe { wintun::load() }.map_err(|_| "wintun.dll is missing.".to_string())?;
        let gateway = run(&["route".into(), "print".into(), "-4".into()])
            .ok()
            .and_then(|o| default_gateway(&o));
        if gateway.is_none() {
            return Err("No internet connection.".into());
        }
        let mut last = String::from("No relay answered.");
        for relay in rank(&link.relays, Duration::from_secs(3)) {
            match Self::try_relay(&wintun, &relay, gateway) {
                Ok(t) => return Ok(t),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn try_relay(
        wintun: &wintun::Wintun,
        relay: &Relay,
        gateway: Option<Ipv4Addr>,
    ) -> Result<Tunnel, String> {
        let relays = relay_ips(relay);
        if relays.is_empty() {
            return Err(format!("Can't find {}.", relay.host));
        }
        let adapter = match wintun::Adapter::open(wintun, ADAPTER) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(wintun, ADAPTER, "Satmux", None).map_err(|e| {
                format!("Can't create the network adapter ({e}). Run as administrator.")
            })?,
        };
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
            relays,
            gateway,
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
            return Err(format!("{} didn't connect ({why}).", relay.host));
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

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut e) = self.engine.take() {
            e.stop();
        }
        let _ = self.shared.session.shutdown();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        for c in down_commands(&self.shared.relays) {
            let _ = run(&c);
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
