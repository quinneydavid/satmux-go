//! satmux.exe: the tray app. Its menu ([`satmux_windows::menu`]) is built fresh each time it
//! opens: the status, Connect, Exit, VPNs, Allow Local Network Access, Paste Link, Diagnostics.
//! The link is kept in %APPDATA%\Satmux\link, the settings next to it.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "satmux {}: the tray app runs on Windows (satmux-cli works anywhere)",
        satmux_windows::VERSION
    );
}

#[cfg(windows)]
fn main() {
    app::run();
}

#[cfg(windows)]
mod app {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, VecDeque};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use satmux_windows::device_vpns::{self, Spec};
    use satmux_windows::exits::{self, ExitChoice, Region};
    use satmux_windows::menu::{self, Action, Item, Mark, Status, View};
    use satmux_windows::network::{self, Step, Watch};
    use satmux_windows::relay_vpns::{self, Doc};
    use satmux_windows::settings::{self, DeviceVpn, Settings};
    use satmux_windows::win::{self, Hold, NetworkEvents, Outcome, Plane, Tunnel};
    use satmux_windows::wireguard::RunConfig;
    use satmux_windows::{http, parse_link, plan, DefaultRoute, Link};
    use serde_json::Value;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryW,
    };
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_NONE, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const WM_TRAY: u32 = WM_APP + 1;
    /// Windows says an interface or route changed.
    const WM_NETCHANGE: u32 = WM_APP + 2;
    const TIMER: usize = 1;
    /// How long the network gets before a held connection is tried again.
    const HOLD_RETRY: Duration = Duration::from_secs(20);
    /// The default route is looked at this often anyway, in case a change notification is missed.
    const ROUTE_POLL: Duration = Duration::from_secs(5);
    /// A change notification: look at the default route this soon after (changes come in bursts).
    const ROUTE_SETTLE: Duration = Duration::from_secs(1);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn app_dir() -> PathBuf {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Satmux")
    }

    fn read(name: &str) -> Option<String> {
        std::fs::read_to_string(app_dir().join(name))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn write(name: &str, data: &[u8]) {
        let p = app_dir().join(name);
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, data);
    }

    /// (id, name, config) of VPNs on this PC to run.
    type Configs = Vec<(String, String, RunConfig)>;
    /// (name, why) of VPNs that can't run.
    type Failures = Vec<(String, String)>;

    // MARK: Things only the outer message loop does (they run modal loops of their own)

    enum Ui {
        Menu,
        Alert(String),
        Toast(String),
        CantConnect(Vec<(String, String)>),
        PickVpnFile,
        Open(PathBuf),
    }

    #[derive(Debug)]
    enum Choice {
        UseVpn(String),
        TryAgain,
        UseWithoutSatmux,
    }

    /// What background work hands back.
    enum Done {
        Latencies(HashMap<String, f64>),
        Connected(Outcome),
        Regions(HashMap<String, Region>),
        Vpns {
            server: String,
            status: Option<u16>,
            body: String,
        },
        HoldProbe {
            manual: bool,
            answered: bool,
        },
        /// The VPNs on this PC started (those that didn't, with why).
        DeviceVpns {
            generation: u64,
            failed: Vec<(String, String)>,
        },
        /// Use <VPN>: it runs alone, or why not.
        Alone {
            id: String,
            result: Result<(), String>,
        },
        /// While a VPN runs alone: the default route is another one.
        NetworkChanged(bool),
        /// The servers' addresses, looked up before connecting.
        Known(HashMap<String, Ipv4Addr>),
        /// The default route now (None: no network), and the `route print` it came from.
        Route(Option<(String, DefaultRoute)>),
        /// The routes outside the adapter follow another network now.
        Rerouted,
        /// Compression saving share from `/stats.json`, or None.
        RelayStats(Option<f64>),
    }

    struct App {
        hwnd: HWND,
        link_text: Option<String>,
        link: Option<Link>,
        settings: Settings,
        status: Status,
        tunnel: Option<Tunnel>,
        hold: Option<Hold>,
        connecting: bool,
        cancelled: bool,
        latencies: HashMap<String, f64>,
        measured: Option<Instant>,
        measuring: bool,
        regions: HashMap<String, Region>,
        regions_for: Option<String>,
        rtt: Option<f64>,
        last_bytes: Option<(Instant, u64, u64)>,
        throughput: Option<(f64, f64)>,
        connected_since: Option<f64>,
        alone_since: Option<Instant>,
        saved_share: Option<f64>,
        relay_stats_checked: Option<Instant>,
        relay_stats_fetching: bool,
        vpn_support: HashMap<String, bool>,
        vpn_states: HashMap<String, String>,
        vpn_session: String,
        vpn_checked: Instant,
        /// The server VPNs' (domains, resolvers) and the exit server VPN's resolvers.
        server_rules: Vec<(Vec<String>, Vec<String>)>,
        server_exit_dns: Vec<Ipv4Addr>,
        /// The Name Resolution Policy rules in place.
        dns_rules: Vec<(Vec<String>, Vec<String>)>,
        /// VPNs on this PC: their state by id, which start is the latest, the one that runs alone.
        device_states: HashMap<String, String>,
        device_generation: u64,
        alone: Option<String>,
        /// VPN servers' addresses, looked up before Can't Connect held traffic.
        known: HashMap<String, Ipv4Addr>,
        hold_since: Instant,
        probing: bool,
        /// Sleep and the default route while connected.
        watch: Option<Watch>,
        asleep_since: Option<Instant>,
        last_tick: Instant,
        /// A change notification came: look at the default route then.
        route_check_at: Option<Instant>,
        route_checked: Instant,
        route_checking: bool,
        _network_events: Option<NetworkEvents>,
        tx: mpsc::Sender<Done>,
        rx: mpsc::Receiver<Done>,
        ticks: u64,
        tip: String,
        started: Instant,
        log: VecDeque<String>,
    }

    thread_local! {
        static APP: RefCell<Option<App>> = const { RefCell::new(None) };
        static UI: RefCell<VecDeque<Ui>> = const { RefCell::new(VecDeque::new()) };
        static DIALOG: Cell<HWND> = const { Cell::new(std::ptr::null_mut()) };
        static TASKBAR_CREATED: Cell<u32> = const { Cell::new(0) };
    }

    /// Runs `f` on the app unless it is busy (a nested message loop while the app is borrowed).
    fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
        APP.with(|a| a.try_borrow_mut().ok()?.as_mut().map(f))
    }

    fn post(ui: Ui) {
        UI.with(|q| q.borrow_mut().push_back(ui));
    }

    impl App {
        fn new(hwnd: HWND) -> Self {
            let (tx, rx) = mpsc::channel();
            let link_text = read("link");
            let link = link_text.as_deref().and_then(|l| parse_link(l).ok());
            let mut settings = Settings::parse(&read("settings.json").unwrap_or_default());
            // once: a VPN named like an exit or another VPN becomes "<name> VPN"
            let profile = link.as_ref().map(|l| &l.profile);
            let mut exits = exits::exit_names(profile, &HashMap::new());
            exits.extend(
                profile
                    .iter()
                    .flat_map(|p| p.vpns.iter().map(|v| v.label.clone())),
            );
            if settings.rename_clashing_vpns(&exits) {
                write("settings.json", settings.to_text().as_bytes());
            }
            Self {
                hwnd,
                link_text,
                link,
                settings,
                status: Status::Disconnected,
                tunnel: None,
                hold: None,
                connecting: false,
                cancelled: false,
                latencies: HashMap::new(),
                measured: None,
                measuring: false,
                regions: HashMap::new(),
                regions_for: None,
                rtt: None,
                last_bytes: None,
                throughput: None,
                connected_since: None,
                alone_since: None,
                saved_share: None,
                relay_stats_checked: None,
                relay_stats_fetching: false,
                vpn_support: HashMap::new(),
                vpn_states: HashMap::new(),
                vpn_session: String::new(),
                vpn_checked: Instant::now(),
                server_rules: vec![],
                server_exit_dns: vec![],
                dns_rules: vec![],
                device_states: HashMap::new(),
                device_generation: 0,
                alone: None,
                known: HashMap::new(),
                hold_since: Instant::now(),
                probing: false,
                watch: None,
                asleep_since: None,
                last_tick: Instant::now(),
                route_check_at: None,
                route_checked: Instant::now(),
                route_checking: false,
                _network_events: Some(NetworkEvents::start(hwnd as isize, WM_NETCHANGE)),
                tx,
                rx,
                ticks: 0,
                tip: String::new(),
                started: Instant::now(),
                log: VecDeque::new(),
            }
        }

        fn note(&mut self, line: impl Into<String>) {
            let t = self.started.elapsed().as_secs_f64();
            self.log.push_back(format!("{t:8.1}s  {}", line.into()));
            while self.log.len() > 200 {
                self.log.pop_front();
            }
        }

        fn save(&self) {
            write("settings.json", self.settings.to_text().as_bytes());
        }

        fn view(&self) -> View<'_> {
            let connected_secs = self
                .connected_since
                .map(|since| {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs_f64();
                    (now - since).max(0.0)
                })
                .or_else(|| self.alone_since.map(|t| t.elapsed().as_secs_f64()));
            View {
                profile: self.link.as_ref().map(|l| &l.profile),
                status: self.status,
                settings: &self.settings,
                latencies: &self.latencies,
                regions: &self.regions,
                relay: self.tunnel.as_ref().map(|t| t.relay()),
                rtt_ms: self.rtt,
                throughput: self.throughput,
                saved_share: self.saved_share,
                connected_secs,
                vpn_support: &self.vpn_support,
                vpn_states: &self.vpn_states,
                device_states: &self.device_states,
                alone: self.alone.as_deref(),
            }
        }

        // MARK: Connecting

        fn connect(&mut self) {
            let (Some(text), false) = (self.link_text.clone(), self.connecting) else {
                return;
            };
            self.connecting = true;
            self.cancelled = false;
            self.status = Status::Connecting;
            let (exit, allow_local) = (
                self.settings.exit.clone(),
                self.settings.allow_local_network,
            );
            let regions = self.regions.clone();
            self.note(format!("connect, exit {}", exit.raw()));
            let tx = self.tx.clone();
            // Use <VPN> at Can't Connect needs its server's address while names may not resolve
            let servers: Vec<String> = self
                .settings
                .device_vpns
                .iter()
                .filter(|v| v.full_tunnel)
                .map(|v| v.server.clone())
                .collect();
            if !servers.is_empty() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(Done::Known(device_vpns::lookup(&servers)));
                });
            }
            std::thread::spawn(move || {
                let out = match parse_link(&text) {
                    Ok(link) => {
                        let lat = satmux_windows::measure(&link.relays, Duration::from_secs(3));
                        let _ = tx.send(Done::Latencies(lat.clone()));
                        match plan(&link, &exit, &lat, &regions) {
                            Ok(order) => win::connect(&order, &link.relays, allow_local),
                            Err(e) => Outcome::Failed(e),
                        }
                    }
                    Err(e) => Outcome::Failed(e),
                };
                let _ = tx.send(Done::Connected(out));
            });
        }

        fn disconnect(&mut self) {
            if self.connecting {
                self.cancelled = true;
            }
            if let Some(mut t) = self.tunnel.take() {
                t.stop();
                self.note("disconnected");
            }
            if let Some(mut h) = self.hold.take() {
                h.stop();
                close_cant_connect();
            }
            if !self.dns_rules.is_empty() {
                self.dns_rules.clear();
                std::thread::spawn(|| win::apply_dns_rules(relay_vpns::nrpt_commands(&[])));
            }
            self.server_rules.clear();
            self.server_exit_dns.clear();
            self.watch = None;
            self.status = Status::Disconnected;
            self.rtt = None;
            self.last_bytes = None;
            self.throughput = None;
            self.connected_since = None;
            self.alone_since = None;
            self.saved_share = None;
            self.relay_stats_checked = None;
            self.vpn_session.clear();
            self.vpn_states.clear();
            self.device_states.clear();
            self.device_generation += 1;
            self.alone = None;
        }

        // MARK: VPNs on this PC

        /// A VPN's config, decrypted.
        fn device_config(&self, id: &str) -> Result<RunConfig, String> {
            let sealed = std::fs::read(app_dir().join("vpns").join(format!("{id}.conf.dpapi")))
                .map_err(|_| "Add this VPN again.".to_string())?;
            let text = unprotect(&sealed).ok_or("Add this VPN again.")?;
            RunConfig::parse(&String::from_utf8_lossy(&text))
        }

        /// (id, name, config) of the VPNs that run now; those whose config can't be read are
        /// returned as (name, why).
        fn device_specs(&self) -> (Configs, Failures) {
            let exit = match &self.settings.exit {
                ExitChoice::DeviceVpn(id) => Some(id.as_str()),
                _ => None,
            };
            let (mut ok, mut failed) = (vec![], vec![]);
            for v in device_vpns::chosen(&self.settings.device_vpns, exit) {
                match self.device_config(&v.id) {
                    Ok(c) => ok.push((v.id.clone(), v.name.clone(), c)),
                    Err(e) => failed.push((v.name.clone(), e)),
                }
            }
            (ok, failed)
        }

        /// Runs the VPNs that are on (and the exit VPN) next to the tunnel, in place of those before.
        fn apply_device_vpns(&mut self) {
            let Some(t) = &self.tunnel else {
                return;
            };
            let plane: std::sync::Arc<Plane> = t.vpns();
            let exit = match &self.settings.exit {
                ExitChoice::DeviceVpn(id) => Some(id.clone()),
                _ => None,
            };
            let (configs, mut failed) = self.device_specs();
            self.device_generation += 1;
            let generation = self.device_generation;
            let known = self.known.clone();
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let mut specs = Vec::new();
                for (id, name, config) in configs {
                    match device_vpns::resolve(&config, &known) {
                        Ok(endpoint) => specs.push(Spec {
                            id,
                            name,
                            config,
                            endpoint,
                        }),
                        Err(e) => failed.push((name, e)),
                    }
                }
                failed.extend(plane.apply(specs, exit.as_deref()));
                let _ = tx.send(Done::DeviceVpns { generation, failed });
            });
        }

        /// The DNS servers and Name Resolution Policy rules for the VPNs: an exit VPN's resolvers
        /// answer every name (a server's, else this PC's); each split VPN's domains go to its own.
        fn apply_dns(&mut self) {
            let (device_exit, device_rules) = match &self.tunnel {
                Some(t) => t.vpns().dns(),
                None => (vec![], vec![]),
            };
            let exit_dns = if self.server_exit_dns.is_empty() {
                device_exit
            } else {
                self.server_exit_dns.clone()
            };
            if let Some(t) = &self.tunnel {
                t.set_dns(&exit_dns);
            }
            let mut rules = self.server_rules.clone();
            rules.extend(device_rules);
            if rules != self.dns_rules {
                self.dns_rules = rules.clone();
                std::thread::spawn(move || win::apply_dns_rules(relay_vpns::nrpt_commands(&rules)));
            }
        }

        /// Can't Connect › Use <VPN>: that VPN takes the held traffic, no Satmux connection.
        fn use_alone(&mut self, id: String) {
            let Some(h) = &self.hold else {
                return;
            };
            let plane = h.vpns();
            let name = self
                .settings
                .device_vpns
                .iter()
                .find(|v| v.id == id)
                .map(|v| v.name.clone())
                .unwrap_or_default();
            let config = self.device_config(&id);
            let known = self.known.clone();
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let result = config.and_then(|config| {
                    if config.own_address().is_none() {
                        return Err(format!("{name} has no address."));
                    }
                    let endpoint = device_vpns::resolve(&config, &known)?;
                    let spec = Spec {
                        id: id.clone(),
                        name: name.clone(),
                        config,
                        endpoint,
                    };
                    match plane.apply(vec![spec], Some(&id)).pop() {
                        Some((_, why)) => Err(why),
                        None => Ok(()),
                    }
                });
                let _ = tx.send(Done::Alone { id, result });
            });
        }

        fn reconnect(&mut self) {
            self.disconnect();
            self.connect();
        }

        /// Full-tunnel VPNs on this PC: Can't Connect offers each one.
        fn standby_vpns(&self) -> Vec<(String, String)> {
            if !menu::DEVICE_VPNS_SUPPORTED {
                return vec![];
            }
            self.settings
                .device_vpns
                .iter()
                .filter(|v| v.full_tunnel)
                .map(|v| (v.id.clone(), v.name.clone()))
                .collect()
        }

        fn done(&mut self, d: Done) {
            match d {
                Done::Latencies(l) => {
                    self.measuring = false;
                    self.measured = Some(Instant::now());
                    self.latencies = l;
                }
                Done::Connected(out) => {
                    self.connecting = false;
                    if self.cancelled {
                        drop(out); // stops whatever came up
                        self.status = Status::Disconnected;
                        return;
                    }
                    match out {
                        Outcome::Up(t) => {
                            self.note(format!("connected through {}", t.relay()));
                            self.watch = Some(Watch::new(t.route()));
                            self.tunnel = Some(t);
                            self.status = Status::Connected;
                            self.vpn_session.clear();
                            self.apply_device_vpns();
                        }
                        Outcome::CantConnect(h) => {
                            self.note("can't connect: the internet works, no relay answers; holding traffic");
                            self.hold = Some(h);
                            self.hold_since = Instant::now();
                            self.status = Status::CantConnect;
                            post(Ui::Toast("Can’t connect on this network.".into()));
                            post(Ui::CantConnect(self.standby_vpns()));
                        }
                        Outcome::Failed(e) => {
                            self.note(format!("didn't connect: {e}"));
                            self.status = Status::Disconnected;
                            post(Ui::Alert(e));
                        }
                    }
                }
                Done::Regions(r) => {
                    if !r.is_empty() {
                        self.regions = r;
                    }
                }
                Done::Vpns {
                    server,
                    status,
                    body,
                } => self.vpn_answer(&server, status, &body),
                Done::HoldProbe { manual, answered } => {
                    self.probing = false;
                    self.hold_since = Instant::now();
                    if self.hold.is_none() {
                        return;
                    }
                    if answered {
                        self.note("a relay answers again");
                        if let Some(mut h) = self.hold.take() {
                            h.stop();
                        }
                        self.alone = None;
                        self.alone_since = None;
                        self.device_states.clear();
                        close_cant_connect();
                        self.status = Status::Disconnected;
                        self.connect();
                    } else if manual {
                        post(Ui::CantConnect(self.standby_vpns()));
                    }
                }
                Done::DeviceVpns { generation, failed } => {
                    if generation != self.device_generation || self.tunnel.is_none() {
                        return;
                    }
                    if let Some(t) = &self.tunnel {
                        for line in t.vpns().describe() {
                            self.note(format!("vpn {line}"));
                        }
                    }
                    self.apply_dns();
                    for (name, why) in failed {
                        self.note(format!("vpn {name} off: {why}"));
                        post(Ui::Alert(format!("Can’t turn on {name}.\n\n{why}")));
                    }
                }
                Done::Alone { id, result } => {
                    if self.hold.is_none() {
                        return;
                    }
                    match result {
                        Ok(()) => {
                            self.note(format!("{id} alone, no Satmux connection"));
                            self.alone = Some(id);
                            self.alone_since = Some(Instant::now());
                            self.status = Status::Connected;
                            self.hold_since = Instant::now();
                        }
                        Err(e) => {
                            self.note(format!("{id} alone didn't start: {e}"));
                            post(Ui::Alert(e));
                            post(Ui::CantConnect(self.standby_vpns()));
                        }
                    }
                }
                Done::NetworkChanged(changed) => {
                    self.probing = false;
                    self.hold_since = Instant::now();
                    if changed && self.alone.is_some() {
                        self.note("another network: trying Satmux again");
                        if let Some(mut h) = self.hold.take() {
                            h.stop();
                        }
                        self.alone = None;
                        self.alone_since = None;
                        self.device_states.clear();
                        self.status = Status::Disconnected;
                        self.connect();
                    }
                }
                Done::Known(k) => self.known.extend(k),
                Done::Route(seen) => self.route_seen(seen),
                Done::Rerouted => {
                    if self.tunnel.is_some() {
                        self.apply_device_vpns();
                    }
                }
                Done::RelayStats(share) => {
                    self.relay_stats_fetching = false;
                    self.relay_stats_checked = Some(Instant::now());
                    if self.tunnel.is_some() {
                        self.saved_share = share;
                    }
                }
            }
        }

        // MARK: Sleep and another network

        fn suspended(&mut self) {
            self.asleep_since = Some(Instant::now());
            self.note("going to sleep");
        }

        /// The PC woke (`gap`: the timer stopped that long, without a wake message).
        fn resumed(&mut self, gap: Option<Duration>) {
            let slept = gap
                .or_else(|| self.asleep_since.take().map(|t| t.elapsed()))
                .unwrap_or_default();
            self.asleep_since = None;
            self.note(format!("woke after {} s", slept.as_secs()));
            // the network may come back as another one
            self.route_check_at = Some(Instant::now() + ROUTE_SETTLE);
            if self.hold.is_some() {
                self.hold_since = Instant::now() - HOLD_RETRY;
            }
            let ready = self.carriers_ready();
            if let (Some(w), true) = (&mut self.watch, self.tunnel.is_some()) {
                let steps = w.resumed(Instant::now(), slept, ready);
                self.run_steps(steps, String::new());
            }
        }

        fn carriers_ready(&self) -> u64 {
            self.tunnel
                .as_ref()
                .map(|t| t.stats()["carriersReady"].as_u64().unwrap_or(0))
                .unwrap_or(0)
        }

        /// Windows says something changed: look at the default route soon.
        fn network_event(&mut self) {
            if self.route_check_at.is_none() {
                self.route_check_at = Some(Instant::now() + ROUTE_SETTLE);
            }
        }

        fn check_route(&mut self) {
            if self.route_checking || self.connecting {
                return;
            }
            if self.tunnel.is_none() && (self.hold.is_none() || self.probing) {
                self.route_check_at = None;
                return;
            }
            let due = self.route_check_at.is_some_and(|t| Instant::now() >= t)
                || self.route_checked.elapsed() >= ROUTE_POLL;
            if !due {
                return;
            }
            self.route_check_at = None;
            self.route_checking = true;
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(Done::Route(win::current_network()));
            });
        }

        fn route_seen(&mut self, seen: Option<(String, DefaultRoute)>) {
            self.route_checking = false;
            self.route_checked = Instant::now();
            let route = seen.as_ref().map(|(_, r)| *r);
            // held: another network gets a fresh start (it may not block Satmux)
            if let Some(h) = &self.hold {
                if route.is_some_and(|r| r != h.route()) && !self.probing {
                    self.note("another network: connecting again");
                    if let Some(mut h) = self.hold.take() {
                        h.stop();
                    }
                    self.alone = None;
                    self.alone_since = None;
                    self.device_states.clear();
                    close_cant_connect();
                    self.status = Status::Disconnected;
                    self.connect();
                }
                return;
            }
            if self.tunnel.is_none() {
                return;
            }
            let Some(w) = &mut self.watch else {
                return;
            };
            let was_lost = w.lost();
            let steps = w.route_seen(Instant::now(), route);
            match route {
                None if !was_lost => self.note("no network"),
                Some(r) if !steps.is_empty() => self.note(format!(
                    "network: gateway {}, this PC {}",
                    r.gateway, r.local
                )),
                _ => {}
            }
            let print = seen.map(|(p, _)| p).unwrap_or_default();
            self.run_steps(steps, print);
        }

        fn run_steps(&mut self, steps: Vec<Step>, route_print: String) {
            let rerouting = steps.iter().any(|s| matches!(s, Step::Reroute { .. }));
            for step in steps {
                match step {
                    // the carriers dial again and the VPNs start again once the routes moved
                    Step::Reroute { route, force } => {
                        let Some(r) = self.tunnel.as_ref().and_then(|t| t.rerouter()) else {
                            continue;
                        };
                        let (tx, print) = (self.tx.clone(), route_print.clone());
                        std::thread::spawn(move || {
                            r.apply(route, &print, force);
                            let _ = tx.send(Done::Rerouted);
                        });
                    }
                    Step::Redial if !rerouting => {
                        self.note("reconnecting");
                        if let Some(t) = &self.tunnel {
                            t.redial();
                        }
                    }
                    Step::RestartVpns if !rerouting => self.apply_device_vpns(),
                    Step::Redial | Step::RestartVpns => {}
                    Step::Reselect => {
                        self.note("reconnected");
                        self.vpn_session.clear();
                    }
                    Step::StartOver => {
                        self.note("no relay answers on this network: connecting again");
                        self.reconnect();
                    }
                }
            }
        }

        fn choose(&mut self, c: Choice) {
            self.note(format!("can't connect: {c:?}"));
            match c {
                Choice::TryAgain => self.probe_hold(true),
                Choice::UseWithoutSatmux => {
                    if let Some(mut h) = self.hold.take() {
                        h.stop();
                    }
                    self.status = Status::Disconnected;
                }
                // that VPN alone, until the network changes
                Choice::UseVpn(id) => self.use_alone(id),
            }
        }

        fn probe_hold(&mut self, manual: bool) {
            let Some(h) = &self.hold else {
                return;
            };
            if self.probing {
                return;
            }
            self.probing = true;
            if self.alone.is_some() {
                let before = h.route();
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let changed = win::current_route().is_some_and(|r| r != before);
                    let _ = tx.send(Done::NetworkChanged(changed));
                });
                return;
            }
            let (addrs, ports) = h.targets();
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let answered = satmux_windows::any_answers(&addrs, &ports, Duration::from_secs(3));
                let _ = tx.send(Done::HoldProbe { manual, answered });
            });
        }

        // MARK: Server-run VPNs

        /// On each check: a new session (another relay, address or reconnect) gets the choice again;
        /// otherwise the state is read every 30 s.
        fn follow_vpns(&mut self, stats: &Value) {
            let (Some(t), Some(link)) = (&self.tunnel, &self.link) else {
                return;
            };
            let server = t.relay().to_lowercase();
            if !link
                .profile
                .vpns
                .iter()
                .any(|v| v.server.eq_ignore_ascii_case(&server))
            {
                return;
            }
            let Some(base) = t.stats_url() else {
                return;
            };
            let session = format!(
                "{server}|{}|{}|{}",
                stats["address"], stats["reconnects"], stats["connectedSince"]
            );
            let tx = self.tx.clone();
            if session != self.vpn_session {
                self.vpn_session = session;
                let exit_key = match &self.settings.exit {
                    ExitChoice::RelayVpn(k) => Some(k.as_str()),
                    _ => None,
                };
                let Some((exit, on)) =
                    relay_vpns::selection(&link.profile.vpns, &server, exit_key, |v| {
                        self.settings.relay_vpn_on(&v.key())
                    })
                else {
                    return;
                };
                let body = relay_vpns::selection_body(exit, &on);
                self.note(format!("vpn/select {body}"));
                self.vpn_checked = Instant::now();
                std::thread::spawn(move || {
                    let url = http::with_path(&base, "/vpn/select").unwrap_or_default();
                    let r = http::request("POST", &url, Some(&body), Duration::from_secs(8));
                    send_vpns(&tx, server, r)
                });
            } else if self.vpn_checked.elapsed() > Duration::from_secs(30) {
                self.vpn_checked = Instant::now();
                std::thread::spawn(move || {
                    let url = http::with_path(&base, "/vpn.json").unwrap_or_default();
                    let r = http::request("GET", &url, None, Duration::from_secs(8));
                    send_vpns(&tx, server, r)
                });
            }
        }

        fn vpn_answer(&mut self, server: &str, status: Option<u16>, body: &str) {
            if let Some(s) = relay_vpns::supported(status) {
                self.vpn_support.insert(server.to_string(), s);
            }
            let (rules, dns) = if status == Some(404) {
                (vec![], vec![])
            } else {
                let (Some(200), Some(doc)) = (status, Doc::parse(body)) else {
                    return;
                };
                if let Some(link) = &self.link {
                    for v in link
                        .profile
                        .vpns
                        .iter()
                        .filter(|v| v.server.eq_ignore_ascii_case(server))
                    {
                        match doc.vpns.iter().find(|d| d.id == v.id) {
                            Some(d) => self.vpn_states.insert(v.key(), d.state.clone()),
                            None => self.vpn_states.remove(&v.key()),
                        };
                    }
                }
                if let Some(m) = doc.overlap_message() {
                    if !self.log.iter().any(|l| l.ends_with(&m)) {
                        post(Ui::Toast(m.clone()));
                    }
                    self.note(m);
                }
                let dns: Vec<Ipv4Addr> = doc
                    .exit_dns()
                    .iter()
                    .filter_map(|d| d.parse().ok())
                    .collect();
                (doc.dns_rules(), dns)
            };
            self.server_rules = rules;
            self.server_exit_dns = dns;
            self.apply_dns();
        }

        // MARK: Every 250 ms

        fn tick(&mut self) {
            let gap = self.last_tick.elapsed();
            self.last_tick = Instant::now();
            if gap > network::TIMER_GAP {
                self.resumed(Some(gap));
            }
            while let Ok(d) = self.rx.try_recv() {
                self.done(d);
            }
            self.ticks += 1;
            if self.ticks % 4 == 0 {
                self.every_second();
            }
            let tip = self.view().status_line();
            if tip != self.tip {
                self.tip = tip.clone();
                tray(self.hwnd, NIM_MODIFY, &tip, self.status);
            }
        }

        fn every_second(&mut self) {
            if let Some(link) = &self.link {
                let stale = self
                    .measured
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(60));
                if stale && !self.measuring && !self.connecting && self.hold.is_none() {
                    self.measuring = true;
                    let (relays, tx) = (link.relays.clone(), self.tx.clone());
                    std::thread::spawn(move || {
                        let l = satmux_windows::measure(&relays, Duration::from_secs(3));
                        let _ = tx.send(Done::Latencies(l));
                    });
                }
            }
            self.check_route();
            if let Some(t) = &self.tunnel {
                let stats = t.stats();
                self.rtt = stats["rttMs"].as_f64();
                self.connected_since = stats["connectedSince"].as_f64();
                let bytes_down = stats["bytesDown"].as_u64().unwrap_or(0);
                let bytes_up = stats["bytesUp"].as_u64().unwrap_or(0);
                let now = Instant::now();
                self.throughput = Some(match self.last_bytes {
                    Some((prev_t, prev_down, prev_up)) => {
                        let secs = now.duration_since(prev_t).as_secs_f64().max(0.5);
                        (
                            bytes_down.saturating_sub(prev_down) as f64 * 8.0 / secs,
                            bytes_up.saturating_sub(prev_up) as f64 * 8.0 / secs,
                        )
                    }
                    None => (0.0, 0.0),
                });
                self.last_bytes = Some((now, bytes_down, bytes_up));
                let ready = stats["carriersReady"].as_u64().unwrap_or(0);
                let steps = match &mut self.watch {
                    Some(w) => w.tick(Instant::now(), ready),
                    None => vec![],
                };
                let reconnecting = self.watch.as_ref().is_some_and(|w| w.reconnecting());
                self.status = if ready > 0 && !reconnecting {
                    Status::Connected
                } else {
                    Status::Reconnecting
                };
                if !steps.is_empty() {
                    self.run_steps(steps, String::new());
                    return;
                }
                let Some(t) = &self.tunnel else {
                    return;
                };
                let relay = t.relay().to_lowercase();
                if self.regions_for.as_deref() != Some(relay.as_str()) {
                    if let Some(base) = t.stats_url() {
                        self.regions_for = Some(relay);
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let url = http::with_path(&base, "/regions.json").unwrap_or_default();
                            if let Ok(r) = http::request("GET", &url, None, Duration::from_secs(10))
                            {
                                if let (200, Ok(v)) =
                                    (r.status, serde_json::from_str::<Value>(&r.body))
                                {
                                    let _ = tx.send(Done::Regions(exits::parse_regions(&v)));
                                }
                            }
                        });
                    }
                }
                let stats_stale = self
                    .relay_stats_checked
                    .is_none_or(|checked| checked.elapsed() >= Duration::from_secs(10));
                if ready > 0 && stats_stale && !self.relay_stats_fetching {
                    if let Some(base) = t.stats_url() {
                        self.relay_stats_fetching = true;
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let share = http::with_path(&base, "/stats.json?minutes=60")
                                .and_then(|url| {
                                    http::request("GET", &url, None, Duration::from_secs(8)).ok()
                                })
                                .filter(|r| r.status == 200)
                                .and_then(|r| serde_json::from_str::<Value>(&r.body).ok())
                                .and_then(|v| menu::parse_compression_saved_share(&v));
                            let _ = tx.send(Done::RelayStats(share));
                        });
                    }
                }
                self.device_states = t.vpns().statuses();
                self.follow_vpns(&stats);
            }
            if let (Some(h), Some(_)) = (&self.hold, &self.alone) {
                self.device_states = h.vpns().statuses();
            }
            if self.hold.is_some() && self.hold_since.elapsed() > HOLD_RETRY {
                self.probe_hold(false);
            }
        }

        // MARK: The menu

        fn act(&mut self, a: Action) {
            match a {
                Action::Connect => self.connect(),
                Action::Disconnect => self.disconnect(),
                Action::Exit(choice) => {
                    if self.settings.exit == choice {
                        return;
                    }
                    let was_device = matches!(self.settings.exit, ExitChoice::DeviceVpn(_));
                    self.settings.exit = choice.clone();
                    self.save();
                    let (Some(t), Some(link)) = (&self.tunnel, &self.link) else {
                        return;
                    };
                    // a VPN on this PC as the exit: the tunnel stays as it is
                    if matches!(choice, ExitChoice::DeviceVpn(_)) {
                        self.vpn_session.clear();
                        self.apply_device_vpns();
                        return;
                    }
                    match plan(link, &choice, &self.latencies, &self.regions) {
                        // the same relay: only its VPN choice changes
                        Ok(order)
                            if order
                                .first()
                                .is_some_and(|r| r.host.eq_ignore_ascii_case(t.relay())) =>
                        {
                            self.vpn_session.clear();
                            if was_device {
                                self.apply_device_vpns();
                            }
                        }
                        Ok(_) => self.reconnect(),
                        Err(e) => post(Ui::Alert(e)),
                    }
                }
                Action::AllowLocalNetwork(on) => {
                    self.settings.allow_local_network = on;
                    self.save();
                    if self.tunnel.is_some() {
                        self.reconnect();
                    }
                }
                Action::RelayVpn(key, on) => {
                    self.settings.set_relay_vpn(&key, on);
                    self.save();
                    self.vpn_session.clear();
                }
                Action::DeviceVpn(id, on) => {
                    let Some(i) = self.settings.device_vpns.iter().position(|v| v.id == id) else {
                        return;
                    };
                    if on {
                        let v = &self.settings.device_vpns[i];
                        if let Some(m) = device_vpns::conflict(v, &self.settings.device_vpns) {
                            post(Ui::Toast(m));
                        }
                    }
                    self.settings.device_vpns[i].on = on;
                    self.save();
                    self.apply_device_vpns();
                }
                Action::AddVpn => post(Ui::PickVpnFile),
                Action::PasteLink => match clipboard().map(|c| c.trim().to_string()) {
                    Some(c) if parse_link(&c).is_ok() => {
                        write("link", c.as_bytes());
                        self.link = parse_link(&c).ok();
                        self.link_text = Some(c);
                        self.regions.clear();
                        self.regions_for = None;
                        self.vpn_support.clear();
                        self.measured = None;
                        self.note("new link");
                        if self.tunnel.is_some() {
                            self.reconnect();
                        }
                    }
                    _ => post(Ui::Alert("No Satmux link to paste.".into())),
                },
                Action::Diagnostics => {
                    write("diagnostics.txt", self.diagnostics().as_bytes());
                    post(Ui::Open(app_dir().join("diagnostics.txt")));
                }
                Action::Quit => {
                    self.disconnect();
                    tray(self.hwnd, NIM_DELETE, "", self.status);
                    unsafe { PostQuitMessage(0) };
                }
            }
        }

        /// Names a VPN may not take: the exits' and the other VPNs'.
        fn vpn_names_taken(&self) -> Vec<String> {
            let profile = self.link.as_ref().map(|l| &l.profile);
            let mut out = exits::exit_names(profile, &self.regions);
            out.extend(self.settings.device_vpns.iter().map(|v| v.name.clone()));
            out.extend(
                profile
                    .iter()
                    .flat_map(|p| p.vpns.iter().map(|v| v.label.clone())),
            );
            out
        }

        fn add_vpn(&mut self, path: PathBuf) {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => return post(Ui::Alert("Can’t open this file.".into())),
            };
            let taken: Vec<String> = self
                .settings
                .device_vpns
                .iter()
                .map(|v| v.id.clone())
                .collect();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            match DeviceVpn::from_config(&name, &text, &taken) {
                Ok(mut v) => {
                    v.name = settings::free_name(&v.name, &self.vpn_names_taken());
                    if let Err(e) = RunConfig::parse(&text) {
                        return post(Ui::Alert(e));
                    }
                    // the private key stays readable only by this Windows user
                    match protect(text.as_bytes()) {
                        Some(sealed) => write(&format!("vpns\\{}.conf.dpapi", v.id), &sealed),
                        None => return post(Ui::Alert("Can’t save this VPN.".into())),
                    }
                    self.note(format!("added VPN {} ({})", v.name, v.kind));
                    // one that reaches part of the internet is on at once; one that carries
                    // everything is chosen under Exit
                    v.on = !v.full_tunnel;
                    let mut msg = format!("Added {}.", v.name);
                    if v.on {
                        if let Some(m) = device_vpns::conflict(&v, &self.settings.device_vpns) {
                            msg = format!("{msg}\n\n{m}");
                        }
                    }
                    self.settings.device_vpns.push(v);
                    self.save();
                    post(Ui::Alert(msg));
                    self.apply_device_vpns();
                }
                Err(e) => post(Ui::Alert(e)),
            }
        }

        fn diagnostics(&self) -> String {
            let mut out = format!(
                "Satmux {} for Windows\n{}\nExit: {}\nAllow Local Network Access: {}\n\n",
                satmux_windows::VERSION,
                self.view().status_line(),
                self.view().exit_line(),
                if self.settings.allow_local_network {
                    "On"
                } else {
                    "Off"
                },
            );
            if let Some(l) = &self.link {
                out += &format!("Link: {}\n", l.name);
                for r in &l.relays {
                    let ms = self.latencies.get(&r.host.to_lowercase());
                    out += &format!(
                        "  {} ports {:?}: {}\n",
                        r.host,
                        r.ports,
                        ms.map(|m| exits::format_ms(*m))
                            .unwrap_or_else(|| "no answer".into())
                    );
                }
                for v in &l.profile.vpns {
                    out += &format!(
                        "  VPN {} on {}: {}\n",
                        v.label,
                        v.server,
                        self.vpn_states
                            .get(&v.key())
                            .map(String::as_str)
                            .unwrap_or("-")
                    );
                }
            }
            for v in &self.settings.device_vpns {
                out += &format!(
                    "  {} ({}, {}): {}\n",
                    v.name,
                    v.kind,
                    v.server,
                    if v.on { "on" } else { "off" }
                );
            }
            let plane = match (&self.tunnel, &self.hold) {
                (Some(t), _) => Some(t.vpns()),
                (None, Some(h)) => Some(h.vpns()),
                _ => None,
            };
            for line in plane.map(|p| p.describe()).unwrap_or_default() {
                out += &format!("  Running: {line}\n");
            }
            if let Some(t) = &self.tunnel {
                out += &format!(
                    "\nTunnel:\n{}\n",
                    serde_json::to_string_pretty(&t.stats()).unwrap_or_default()
                );
            }
            out += "\nEvents:\n";
            for l in &self.log {
                out += l;
                out.push('\n');
            }
            out
        }
    }

    fn send_vpns(tx: &mpsc::Sender<Done>, server: String, r: Result<http::Response, String>) {
        let (status, body) = match r {
            Ok(r) => (Some(r.status), r.body),
            Err(_) => (None, String::new()),
        };
        let _ = tx.send(Done::Vpns {
            server,
            status,
            body,
        });
    }

    // MARK: Windows

    thread_local! {
        static ICONS: RefCell<HashMap<u8, HICON>> = RefCell::new(HashMap::new());
    }

    /// The icon for a state, made once and kept (the notification area holds on to it).
    fn icon(status: Status) -> HICON {
        let key = status as u8;
        ICONS.with(|c| {
            *c.borrow_mut()
                .entry(key)
                .or_insert_with(|| draw_icon(status))
        })
    }

    /// A round icon: blue when connected, orange at Can't Connect, grey otherwise.
    fn draw_icon(status: Status) -> HICON {
        let (r, g, b) = match status {
            Status::Connected => (10u8, 132u8, 255u8),
            Status::CantConnect => (255, 159, 10),
            Status::Connecting | Status::Reconnecting => (100, 160, 230),
            Status::Disconnected => (142, 142, 147),
        };
        const N: i32 = 32;
        let mut bgra = Vec::with_capacity((N * N * 4) as usize);
        for y in 0..N {
            for x in 0..N {
                let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
                let d = (dx * dx + dy * dy).sqrt();
                let a = (14.5 - d).clamp(0.0, 1.0);
                let pm = |c: u8| (c as f32 * a) as u8;
                bgra.extend_from_slice(&[pm(b), pm(g), pm(r), (a * 255.0) as u8]);
            }
        }
        let and_mask = vec![0u8; (N * N / 8) as usize];
        unsafe {
            CreateIcon(
                GetModuleHandleW(std::ptr::null()),
                N,
                N,
                1,
                32,
                and_mask.as_ptr(),
                bgra.as_ptr(),
            )
        }
    }

    fn copy_into(dst: &mut [u16], s: &str) {
        let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
        dst[..w.len()].copy_from_slice(&w);
        dst[w.len()] = 0;
    }

    fn tray(hwnd: HWND, msg: u32, tip: &str, status: Status) {
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = hwnd;
        d.uID = 1;
        d.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = icon(status);
        copy_into(&mut d.szTip, if tip.is_empty() { "Satmux" } else { tip });
        unsafe { Shell_NotifyIconW(msg, &d) };
    }

    /// A notification: Windows shows it as a toast.
    fn toast(hwnd: HWND, text: &str) {
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = hwnd;
        d.uID = 1;
        d.uFlags = NIF_INFO;
        d.dwInfoFlags = NIIF_NONE;
        copy_into(&mut d.szInfo, text);
        copy_into(&mut d.szInfoTitle, "Satmux");
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
    }

    fn alert(hwnd: HWND, text: &str) {
        let (t, c) = (wide(text), wide("Satmux"));
        unsafe {
            SetForegroundWindow(hwnd);
            MessageBoxW(
                hwnd,
                t.as_ptr(),
                c.as_ptr(),
                MB_OK | MB_ICONWARNING | MB_SETFOREGROUND,
            )
        };
    }

    /// The clipboard's text (CF_UNICODETEXT).
    fn clipboard() -> Option<String> {
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, OpenClipboard,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            let mut out = None;
            if !h.is_null() {
                let p = GlobalLock(h) as *const u16;
                if !p.is_null() {
                    let mut n = 0;
                    while *p.add(n) != 0 && n < 65_536 {
                        n += 1;
                    }
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                    GlobalUnlock(h);
                }
            }
            CloseClipboard();
            out
        }
    }

    /// Encrypted for this Windows user (DPAPI).
    fn protect(data: &[u8]) -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Some(v)
    }

    /// What [`protect`] sealed, back (only this Windows user can).
    fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Some(v)
    }

    fn pick_vpn_file(hwnd: HWND) -> Option<PathBuf> {
        use windows_sys::Win32::UI::Controls::Dialogs::{
            GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };
        let filter: Vec<u16> = "VPN Configuration (*.conf)\0*.conf\0\0"
            .encode_utf16()
            .collect();
        let title = wide("Add VPN");
        let mut file = vec![0u16; 1024];
        let mut o: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        o.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        o.hwndOwner = hwnd;
        o.lpstrFilter = filter.as_ptr();
        o.lpstrFile = file.as_mut_ptr();
        o.nMaxFile = file.len() as u32;
        o.lpstrTitle = title.as_ptr();
        o.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        unsafe { SetForegroundWindow(hwnd) };
        if unsafe { GetOpenFileNameW(&mut o) } == 0 {
            return None;
        }
        let n = file.iter().position(|c| *c == 0).unwrap_or(0);
        Some(PathBuf::from(String::from_utf16_lossy(&file[..n])))
    }

    // MARK: Can't Connect

    const ID_TRY_AGAIN: i32 = 200;
    const ID_WITHOUT: i32 = 201;
    const ID_VPN: i32 = 100;

    unsafe extern "system" fn dialog_events(
        hwnd: HWND,
        msg: i32,
        _w: WPARAM,
        _l: LPARAM,
        _data: isize,
    ) -> i32 {
        use windows_sys::Win32::UI::Controls::{TDN_CREATED, TDN_DESTROYED};
        if msg == TDN_CREATED {
            DIALOG.with(|d| d.set(hwnd));
        } else if msg == TDN_DESTROYED {
            DIALOG.with(|d| d.set(std::ptr::null_mut()));
        }
        0
    }

    /// "Satmux Can't Connect": Use <VPN> / Try Again / Use Without Satmux. Nothing is sent until
    /// one is chosen; it can't be dismissed otherwise. None when it was closed because a relay
    /// answered.
    fn cant_connect(hwnd: HWND, vpns: &[(String, String)]) -> Option<Choice> {
        use windows_sys::Win32::UI::Controls::{
            TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDF_USE_COMMAND_LINKS, TD_WARNING_ICON,
        };
        type TaskDialogIndirect =
            unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32;
        let texts: Vec<Vec<u16>> = vpns
            .iter()
            .map(|(_, name)| wide(&format!("Use {name}")))
            .chain([
                wide("Try Again"),
                wide("Use Without Satmux\nTraffic won’t be protected."),
            ])
            .collect();
        let ids: Vec<i32> = (0..vpns.len() as i32)
            .map(|i| ID_VPN + i)
            .chain([ID_TRY_AGAIN, ID_WITHOUT])
            .collect();
        let buttons: Vec<TASKDIALOG_BUTTON> = ids
            .iter()
            .zip(&texts)
            .map(|(id, t)| TASKDIALOG_BUTTON {
                nButtonID: *id,
                pszButtonText: t.as_ptr(),
            })
            .collect();
        let (title, main, content) = (
            wide("Satmux"),
            wide("Satmux Can’t Connect"),
            wide("This network blocks Satmux."),
        );
        // comctl32 v6 (the manifest asks for it); without it, a plain message box
        let f: Option<TaskDialogIndirect> = unsafe {
            let lib = LoadLibraryW(wide("comctl32.dll").as_ptr());
            if lib.is_null() {
                None
            } else {
                GetProcAddress(lib, c"TaskDialogIndirect".as_ptr() as *const u8)
                    .map(|p| std::mem::transmute::<_, TaskDialogIndirect>(p))
            }
        };
        let mut pressed = 0i32;
        match f {
            Some(f) => {
                let mut c: TASKDIALOGCONFIG = unsafe { std::mem::zeroed() };
                c.cbSize = std::mem::size_of::<TASKDIALOGCONFIG>() as u32;
                c.hwndParent = hwnd;
                c.dwFlags = TDF_USE_COMMAND_LINKS;
                c.pszWindowTitle = title.as_ptr();
                c.Anonymous1.pszMainIcon = TD_WARNING_ICON;
                c.pszMainInstruction = main.as_ptr();
                c.pszContent = content.as_ptr();
                c.cButtons = buttons.len() as u32;
                c.pButtons = buttons.as_ptr();
                c.nDefaultButton = ids[0];
                c.pfCallback = Some(dialog_events);
                unsafe {
                    SetForegroundWindow(hwnd);
                    f(&c, &mut pressed, std::ptr::null_mut(), std::ptr::null_mut());
                }
            }
            None => {
                let text = wide("This network blocks Satmux.\n\nUse Without Satmux? Traffic won’t be protected.");
                let r = unsafe {
                    SetForegroundWindow(hwnd);
                    MessageBoxW(
                        hwnd,
                        text.as_ptr(),
                        main.as_ptr(),
                        MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND,
                    )
                };
                pressed = if r == IDYES { ID_WITHOUT } else { ID_TRY_AGAIN };
            }
        }
        match pressed {
            ID_TRY_AGAIN => Some(Choice::TryAgain),
            ID_WITHOUT => Some(Choice::UseWithoutSatmux),
            i if (ID_VPN..ID_VPN + vpns.len() as i32).contains(&i) => {
                Some(Choice::UseVpn(vpns[(i - ID_VPN) as usize].0.clone()))
            }
            _ => None,
        }
    }

    /// A relay answered (or the user disconnected) while Can't Connect was up: it closes by itself,
    /// as Try Again, which finds nothing left to try. Not through the UI queue: that waits for the
    /// dialog.
    fn close_cant_connect() {
        use windows_sys::Win32::UI::Controls::TDM_CLICK_BUTTON;
        let h = DIALOG.with(|d| d.get());
        if !h.is_null() {
            unsafe { PostMessageW(h, TDM_CLICK_BUTTON as u32, ID_TRY_AGAIN as usize, 0) };
        }
    }

    // MARK: The menu

    fn escape(label: &str) -> String {
        label.replace('&', "&&")
    }

    fn add_items(m: HMENU, items: &[Item], actions: &mut Vec<Action>) {
        for it in items {
            match it {
                Item::Separator => unsafe {
                    AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
                },
                Item::Label(text) => unsafe {
                    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, wide(&escape(text)).as_ptr());
                },
                Item::Submenu { label, items } => unsafe {
                    let sub = CreatePopupMenu();
                    add_items(sub, items, actions);
                    AppendMenuW(
                        m,
                        MF_STRING | MF_POPUP,
                        sub as usize,
                        wide(&escape(label)).as_ptr(),
                    );
                },
                Item::Action {
                    label,
                    action,
                    enabled,
                    mark,
                    checked,
                } => {
                    actions.push(action.clone());
                    let id = actions.len() as u32;
                    let mut flags = MF_STRING;
                    if !enabled {
                        flags |= MF_GRAYED;
                    }
                    if *checked {
                        flags |= MF_CHECKED;
                    }
                    unsafe {
                        AppendMenuW(m, flags, id as usize, wide(&escape(label)).as_ptr());
                        if *mark == Mark::Radio {
                            let mut info: MENUITEMINFOW = std::mem::zeroed();
                            info.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
                            info.fMask = MIIM_FTYPE;
                            info.fType = MFT_STRING | MFT_RADIOCHECK;
                            SetMenuItemInfoW(m, id, 0, &info);
                        }
                    }
                }
            }
        }
    }

    fn show_menu(hwnd: HWND) -> Option<Action> {
        let items = with_app(|a| a.view().build())?;
        let mut actions = Vec::new();
        unsafe {
            let m = CreatePopupMenu();
            add_items(m, &items, &mut actions);
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            // so the menu closes when the user clicks elsewhere
            SetForegroundWindow(hwnd);
            let id = TrackPopupMenu(
                m,
                TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(m);
            (id > 0)
                .then(|| actions.get(id as usize - 1).cloned())
                .flatten()
        }
    }

    /// Runs what the window procedure asked for, from the outer message loop only.
    fn run_ui(hwnd: HWND) {
        while let Some(ui) = UI.with(|q| q.borrow_mut().pop_front()) {
            match ui {
                Ui::Menu => {
                    if let Some(a) = show_menu(hwnd) {
                        with_app(|app| app.act(a));
                    }
                }
                Ui::Alert(t) => alert(hwnd, &t),
                Ui::Toast(t) => toast(hwnd, &t),
                Ui::CantConnect(vpns) => {
                    // still held? (a relay may have answered meanwhile)
                    if with_app(|a| a.hold.is_some()) == Some(true) {
                        if let Some(c) = cant_connect(hwnd, &vpns) {
                            with_app(|a| a.choose(c));
                        }
                    }
                }
                Ui::PickVpnFile => {
                    if let Some(p) = pick_vpn_file(hwnd) {
                        with_app(|a| a.add_vpn(p));
                    }
                }
                Ui::Open(p) => {
                    let _ = std::process::Command::new("notepad.exe").arg(p).spawn();
                }
            }
        }
    }

    unsafe extern "system" fn window(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match msg {
            WM_TRAY => {
                let event = (l as u32) & 0xffff;
                if event == WM_RBUTTONUP || event == WM_LBUTTONUP {
                    post(Ui::Menu);
                }
                0
            }
            WM_TIMER => {
                with_app(|a| a.tick());
                0
            }
            WM_NETCHANGE => {
                with_app(|a| a.network_event());
                0
            }
            WM_POWERBROADCAST => {
                match w as u32 {
                    PBT_APMSUSPEND => {
                        with_app(|a| a.suspended());
                    }
                    PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => {
                        with_app(|a| a.resumed(None));
                    }
                    _ => {}
                }
                1
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if w != 0 {
                    with_app(|a| a.disconnect());
                }
                0
            }
            _ if msg != 0 && msg == TASKBAR_CREATED.with(|t| t.get()) => {
                // Explorer restarted: the icon comes back
                with_app(|a| {
                    a.tip.clear();
                    tray(hwnd, NIM_ADD, "Satmux", a.status);
                });
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }

    pub fn run() {
        unsafe {
            let inst = GetModuleHandleW(std::ptr::null());
            let class = wide("SatmuxTray");
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(window);
            wc.hInstance = inst;
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class.as_ptr(),
                wide("Satmux").as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                inst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            TASKBAR_CREATED
                .with(|t| t.set(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr())));
            APP.with(|a| *a.borrow_mut() = Some(App::new(hwnd)));
            tray(hwnd, NIM_ADD, "Satmux", Status::Disconnected);
            SetTimer(hwnd, TIMER, 250, None);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
                run_ui(hwnd);
            }
            // Quit already took the tunnel down; this covers a WM_QUIT from elsewhere
            with_app(|a| a.disconnect());
            tray(hwnd, NIM_DELETE, "", Status::Disconnected);
        }
    }
}
