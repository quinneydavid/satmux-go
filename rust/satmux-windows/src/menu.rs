//! The tray menu as data: what it says and does, built fresh each time it opens. The Windows side
//! (`main.rs`) only draws it. Text after a tab shows right-aligned (latency, state).

use std::collections::HashMap;

use satmux_core::Profile;

use crate::exits::{self, ExitChoice, ExitOption, Region};
use crate::relay_vpns;
use crate::settings::{ipv4_prefix, Settings};

/// VPNs on this PC (WireGuard, AmneziaWG) run (`device_vpns`); false lists them greyed as "Not
/// Available".
pub const DEVICE_VPNS_SUPPORTED: bool = true;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    /// The internet works but no relay answers: traffic is held until the user chooses.
    CantConnect,
}

impl Status {
    pub fn text(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting…",
            Self::Connected => "Connected",
            Self::Reconnecting => "Reconnecting…",
            Self::CantConnect => "Can’t Connect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Connect,
    Disconnect,
    Exit(ExitChoice),
    AllowLocalNetwork(bool),
    /// A server-run VPN by key, on or off.
    RelayVpn(String, bool),
    /// A VPN on this PC by id, on or off.
    DeviceVpn(String, bool),
    AddVpn,
    PasteLink,
    Diagnostics,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    None,
    Check,
    /// One of a group (the exit).
    Radio,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// Greyed text: the status line, a section title.
    Label(String),
    Action {
        label: String,
        action: Action,
        enabled: bool,
        mark: Mark,
        checked: bool,
    },
    Submenu {
        label: String,
        items: Vec<Item>,
    },
    Separator,
}

/// All IPv4 traffic: 0.0.0.0/0, or its two halves.
fn covers_everything(cidrs: &[String]) -> bool {
    let p: Vec<(u32, u8)> = cidrs.iter().filter_map(|c| ipv4_prefix(c)).collect();
    p.iter().any(|(_, l)| *l == 0) || (p.contains(&(0, 1)) && p.contains(&(0x8000_0000, 1)))
}

fn act(label: impl Into<String>, action: Action) -> Item {
    Item::Action {
        label: label.into(),
        action,
        enabled: true,
        mark: Mark::None,
        checked: false,
    }
}

/// Throughput in Mbps or kbps: "14.2 Mbps", "850 kbps", "0 kbps".
pub fn format_mbps(bits_per_second: f64) -> String {
    let bps = if bits_per_second.is_finite() && bits_per_second > 0.0 {
        bits_per_second
    } else {
        0.0
    };
    if bps >= 1_000_000.0 {
        format!("{:.1} Mbps", bps / 1_000_000.0)
    } else {
        format!("{:.0} kbps", bps / 1_000.0)
    }
}

/// Compression saving percentage ("31%"), or None when non-finite.
pub fn format_saved_percent(share: f64) -> Option<String> {
    if !share.is_finite() {
        return None;
    }
    let pct = (share * 100.0).round().clamp(0.0, 100.0) as u64;
    Some(format!("{pct}%"))
}

/// Session duration: "1h 12m", "8m", "45s".
pub fn format_connected_for(seconds: f64) -> String {
    let total = if seconds.is_finite() && seconds > 0.0 {
        seconds as u64
    } else {
        0
    };
    if total < 60 {
        format!("{total}s")
    } else if total < 3_600 {
        format!("{}m", total / 60)
    } else if total < 86_400 {
        let hours = total / 3_600;
        let minutes = (total % 3_600) / 60;
        if minutes > 0 {
            format!("{hours}h {minutes}m")
        } else {
            format!("{hours}h")
        }
    } else {
        let days = total / 86_400;
        let hours = (total % 86_400) / 3_600;
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    }
}

/// Compression saving share (0..1) from the relay's `/stats.json` window.
pub fn parse_compression_saved_share(value: &serde_json::Value) -> Option<f64> {
    let window = value.get("window")?;
    let num = |k: &str| {
        window
            .get(k)
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0)
    };
    let payload = num("payload_up") + num("payload_down");
    if payload <= 0.0 {
        return None;
    }
    let on_wire = num("dwire_up") + num("dwire_down");
    Some((payload - on_wire).max(0.0) / payload)
}

/// Everything the menu shows.
pub struct View<'a> {
    pub profile: Option<&'a Profile>,
    pub status: Status,
    pub settings: &'a Settings,
    /// Connect time by relay host (lower-cased).
    pub latencies: &'a HashMap<String, f64>,
    pub regions: &'a HashMap<String, Region>,
    /// The relay the tunnel runs through.
    pub relay: Option<&'a str>,
    pub rtt_ms: Option<f64>,
    /// Download and upload bits per second, while connected.
    pub throughput: Option<(f64, f64)>,
    /// Compression saving share from `/stats.json` (0..1), until known.
    pub saved_share: Option<f64>,
    /// Seconds since the session connected.
    pub connected_secs: Option<f64>,
    /// Whether a server runs VPNs (by host, lower-cased); unknown until asked.
    pub vpn_support: &'a HashMap<String, bool>,
    /// A server-run VPN's state ("up", "connecting", "error") by key.
    pub vpn_states: &'a HashMap<String, String>,
    /// A running VPN on this PC's state ("Connected", "Connecting…", "Not Reachable") by id.
    pub device_states: &'a HashMap<String, String>,
    /// Can't Connect › Use <VPN>: the VPN that runs alone, by id.
    pub alone: Option<&'a str>,
}

impl View<'_> {
    fn connected(&self) -> bool {
        matches!(self.status, Status::Connected | Status::Reconnecting)
    }

    fn satmux(&self, p: &Profile) -> Vec<ExitOption> {
        exits::satmux_exits(p, self.latencies, self.regions)
    }

    fn servers(&self, p: &Profile) -> Vec<ExitOption> {
        exits::server_exits(p, self.latencies)
    }

    fn vpn_exits(&self, p: &Profile) -> Vec<ExitOption> {
        let mine = self
            .settings
            .device_vpns
            .iter()
            .filter(|v| v.full_tunnel)
            .map(|v| ExitOption {
                choice: ExitChoice::DeviceVpn(v.id.clone()),
                title: v.name.clone(),
                place: v.name.clone(),
                ms: None,
                kind: None,
                stopped: false,
                enabled: DEVICE_VPNS_SUPPORTED,
            });
        let theirs = p.vpns.iter().filter(|v| v.exit).map(|v| ExitOption {
            choice: ExitChoice::RelayVpn(v.key()),
            title: v.label.clone(),
            place: v.label.clone(),
            ms: None,
            kind: None,
            stopped: false,
            enabled: self.vpn_support.get(&v.server.to_lowercase()) != Some(&false),
        });
        mine.chain(theirs).collect()
    }

    /// The relay the tunnel runs through, as an Exit row.
    fn current(&self, p: &Profile) -> Option<ExitOption> {
        let relay = self.relay.filter(|_| self.connected())?;
        self.satmux(p)
            .into_iter()
            .chain(self.servers(p))
            .find(|o| matches!(&o.choice, ExitChoice::Relay(h) if h.eq_ignore_ascii_case(relay)))
    }

    /// What Automatic would pick now.
    fn automatic_pick(&self, p: &Profile) -> Option<ExitOption> {
        let rows: Vec<ExitOption> = self.satmux(p).into_iter().chain(self.servers(p)).collect();
        let best = exits::best(
            &rows
                .iter()
                .filter_map(ExitOption::candidate)
                .collect::<Vec<_>>(),
        )?;
        rows.into_iter()
            .find(|o| o.candidate().as_ref() == Some(&best))
    }

    fn option(&self, p: &Profile, choice: &ExitChoice) -> Option<ExitOption> {
        self.satmux(p)
            .into_iter()
            .chain(self.servers(p))
            .chain(self.vpn_exits(p))
            .find(|o| &o.choice == choice)
    }

    fn alone_name(&self) -> Option<&str> {
        let id = self.alone?;
        self.settings
            .device_vpns
            .iter()
            .find(|v| v.id == id)
            .map(|v| v.name.as_str())
    }

    /// "Automatic · Singapore (Satmux) · 35 ms".
    pub fn exit_line(&self) -> String {
        if let Some(name) = self.alone_name() {
            return name.to_string();
        }
        let Some(p) = self.profile else {
            return "Automatic".into();
        };
        let current = self.current(p);
        let mut parts = Vec::new();
        let shown = if self.settings.exit == ExitChoice::Automatic {
            parts.push("Automatic".to_string());
            current.clone().or_else(|| self.automatic_pick(p))
        } else {
            self.option(p, &self.settings.exit)
        };
        if let Some(s) = &shown {
            parts.push(s.place.clone());
            let ms = if current.is_some() && shown == current {
                self.rtt_ms
            } else {
                s.ms
            };
            if let (Some(ms), Some(_)) = (ms, s.kind) {
                parts.push(exits::format_ms(ms));
            }
        }
        if parts.is_empty() {
            "Automatic".into()
        } else {
            parts.join(" · ")
        }
    }

    /// The first line of the menu and the icon's tooltip: "Connected · Automatic · Singapore
    /// (Satmux)"; only the state while not connected.
    pub fn status_line(&self) -> String {
        if self.connected() {
            let line = self.exit_line();
            // the tooltip has room for about 120 characters; the latency is in the menu
            let line = line
                .rsplit_once(" · ")
                .map_or(line.clone(), |(head, tail)| {
                    if tail.ends_with(" ms") {
                        head.to_string()
                    } else {
                        line.clone()
                    }
                });
            format!("{} · {line}", self.status.text())
        } else {
            self.status.text().to_string()
        }
    }

    /// "↓ 14.2 Mbps  ↑ 2.1 Mbps", while connected.
    pub fn throughput_line(&self) -> Option<String> {
        if !self.connected() {
            return None;
        }
        let (down, up) = self.throughput?;
        Some(format!("↓ {}  ↑ {}", format_mbps(down), format_mbps(up)))
    }

    /// "612 ms · Saved 31% · 1h 12m", while connected.
    pub fn stats_summary_line(&self) -> Option<String> {
        if !self.connected() {
            return None;
        }
        let mut parts = Vec::new();
        if self.alone.is_none() {
            if let Some(ms) = self.rtt_ms {
                parts.push(exits::format_ms(ms));
            }
            if let Some(saved) = self.saved_share.and_then(format_saved_percent) {
                parts.push(format!("Saved {saved}"));
            }
        }
        if let Some(secs) = self.connected_secs {
            parts.push(format_connected_for(secs));
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }

    pub fn build(&self) -> Vec<Item> {
        let Some(p) = self.profile else {
            return vec![
                Item::Label("Get a link from your Satmux control page.".into()),
                Item::Separator,
                act("Paste Link", Action::PasteLink),
                act("Diagnostics…", Action::Diagnostics),
                Item::Separator,
                act("Quit Satmux", Action::Quit),
            ];
        };
        let toggle = match self.status {
            Status::Disconnected => act("Connect", Action::Connect),
            _ => act("Disconnect", Action::Disconnect),
        };
        let mut items = vec![Item::Label(self.status_line())];
        if let Some(line) = self.throughput_line() {
            items.push(Item::Label(line));
        }
        if let Some(line) = self.stats_summary_line() {
            items.push(Item::Label(line));
        }
        items.push(Item::Separator);
        items.push(toggle);
        let yours = self.your_vpns(p);
        if !yours.is_empty() {
            items.push(Item::Separator);
            items.push(Item::Label("Your VPNs".into()));
            items.extend(yours);
        }
        items.extend([
            Item::Separator,
            Item::Submenu {
                label: "Exit".into(),
                items: self.exit_menu(p),
            },
            Item::Submenu {
                label: "VPNs".into(),
                items: self.vpn_menu(p),
            },
            Item::Action {
                label: "Allow Local Network Access".into(),
                action: Action::AllowLocalNetwork(!self.settings.allow_local_network),
                enabled: true,
                mark: Mark::Check,
                checked: self.settings.allow_local_network,
            },
            Item::Separator,
            act("Paste Link", Action::PasteLink),
            act("Diagnostics…", Action::Diagnostics),
            Item::Separator,
            act("Quit Satmux", Action::Quit),
        ]);
        items
    }

    /// Your VPNs: the VPNs that reach only some addresses, each checked while on. Right of the name:
    /// its addresses, or while Satmux is connected and it is on, Connecting… or Not Reachable until
    /// it is up.
    fn your_vpns(&self, p: &Profile) -> Vec<Item> {
        fn line(addresses: &[String], state: Option<&str>) -> String {
            match state {
                Some("Not Reachable") | Some("error") => "Not Reachable".into(),
                Some("Connected") | Some("up") | None => {
                    let text = addresses.join(", ");
                    if text.chars().count() > 40 {
                        format!("{}…", text.chars().take(39).collect::<String>())
                    } else {
                        text
                    }
                }
                Some(_) => "Connecting…".into(),
            }
        }
        let connected = self.connected();
        let mut out = Vec::new();
        for v in self.settings.device_vpns.iter().filter(|v| {
            DEVICE_VPNS_SUPPORTED
                && !v.full_tunnel
                && self.settings.exit != ExitChoice::DeviceVpn(v.id.clone())
        }) {
            let state = (connected && v.on)
                .then(|| self.device_states.get(&v.id).map_or("", String::as_str));
            out.push(Item::Action {
                label: format!("{}\t{}", v.name, line(&v.reaches, state)),
                action: Action::DeviceVpn(v.id.clone(), !v.on),
                enabled: true,
                mark: Mark::Check,
                checked: v.on,
            });
        }
        for v in p
            .vpns
            .iter()
            .filter(|v| !v.exit && !covers_everything(&v.cidrs))
        {
            let key = v.key();
            let on = self.settings.relay_vpn_on(&key);
            let supported = self.vpn_support.get(&v.server.to_lowercase()) != Some(&false);
            // the state only counts on the server the tunnel runs through
            let here = self
                .relay
                .is_some_and(|r| r.eq_ignore_ascii_case(&v.server));
            let state = (connected && on && supported && here)
                .then(|| self.vpn_states.get(&key).map_or("", String::as_str));
            out.push(Item::Action {
                label: format!("{}\t{}", v.label, line(&v.cidrs, state)),
                action: Action::RelayVpn(key, !on),
                enabled: supported,
                mark: Mark::Check,
                checked: on,
            });
        }
        out
    }

    fn exit_row(&self, o: &ExitOption, right: Option<String>) -> Item {
        let label = match right {
            Some(r) if !r.is_empty() => format!("{}\t{r}", o.title),
            _ => o.title.clone(),
        };
        Item::Action {
            label,
            action: Action::Exit(o.choice.clone()),
            enabled: o.enabled,
            mark: Mark::Radio,
            checked: self.settings.exit == o.choice,
        }
    }

    fn exit_menu(&self, p: &Profile) -> Vec<Item> {
        let pick = self
            .current(p)
            .filter(|_| self.settings.exit == ExitChoice::Automatic)
            .or_else(|| self.automatic_pick(p));
        let mut out = vec![Item::Action {
            label: match pick {
                Some(o) => format!("Automatic\t{}", o.place),
                None => "Automatic".into(),
            },
            action: Action::Exit(ExitChoice::Automatic),
            enabled: true,
            mark: Mark::Radio,
            checked: self.settings.exit == ExitChoice::Automatic,
        }];
        let satmux = self.satmux(p);
        if !satmux.is_empty() {
            let fastest = exits::fastest(&satmux).map(|o| o.choice.clone());
            out.push(Item::Separator);
            out.push(Item::Label("Satmux".into()));
            for o in &satmux {
                let mut right: Vec<String> = Vec::new();
                if Some(&o.choice) == fastest.as_ref() {
                    right.push("Fastest".into());
                }
                right.extend(o.ms.map(exits::format_ms));
                out.push(self.exit_row(o, Some(right.join(" · "))));
            }
        }
        out.push(Item::Separator);
        out.push(Item::Label("Your Servers".into()));
        for o in self.servers(p) {
            out.push(self.exit_row(&o, o.ms.map(exits::format_ms)));
        }
        let vpns = self.vpn_exits(p);
        if !vpns.is_empty() {
            out.push(Item::Separator);
            out.push(Item::Label("Your VPNs".into()));
            for o in &vpns {
                let right = match &o.choice {
                    ExitChoice::RelayVpn(key) => p
                        .vpns
                        .iter()
                        .find(|v| &v.key() == key)
                        .map(|v| format!("via {}", exits::server_label(p, &v.server))),
                    _ if !DEVICE_VPNS_SUPPORTED => Some("Not Available".into()),
                    _ => None,
                };
                out.push(self.exit_row(o, right));
            }
        }
        out
    }

    fn vpn_menu(&self, p: &Profile) -> Vec<Item> {
        let mut out = Vec::new();
        for v in &self.settings.device_vpns {
            // one that carries everything is chosen under Exit (or at Can't Connect)
            let chosen = DEVICE_VPNS_SUPPORTED
                && if v.full_tunnel {
                    self.settings.exit == ExitChoice::DeviceVpn(v.id.clone())
                        || self.alone == Some(v.id.as_str())
                } else {
                    v.on
                };
            let state = self
                .device_states
                .get(&v.id)
                .filter(|_| chosen && self.connected());
            let right = match state {
                _ if !DEVICE_VPNS_SUPPORTED => "Not Available",
                Some(s) => s.as_str(),
                None if chosen => "On",
                None => "Off",
            };
            out.push(Item::Action {
                label: format!("{}\t{right}", v.name),
                action: Action::DeviceVpn(v.id.clone(), !v.on),
                enabled: DEVICE_VPNS_SUPPORTED && !v.full_tunnel,
                mark: Mark::Check,
                checked: chosen,
            });
        }
        if !p.vpns.is_empty() {
            if !out.is_empty() {
                out.push(Item::Separator);
            }
            for v in &p.vpns {
                let key = v.key();
                let supported = self.vpn_support.get(&v.server.to_lowercase()).copied();
                let chosen = if v.exit {
                    self.settings.exit == ExitChoice::RelayVpn(key.clone())
                } else {
                    self.settings.relay_vpn_on(&key)
                };
                // the state only counts on the server the tunnel runs through
                let here = self
                    .relay
                    .is_some_and(|r| r.eq_ignore_ascii_case(&v.server));
                let status = relay_vpns::status_text(
                    supported,
                    chosen,
                    self.connected() && here,
                    self.vpn_states.get(&key).map(String::as_str),
                );
                out.push(Item::Action {
                    label: format!("{}\t{status}", v.label),
                    action: Action::RelayVpn(key, !chosen),
                    // an exit VPN is chosen under Exit; this server's page manages the rest
                    enabled: !v.exit && supported != Some(false),
                    mark: Mark::Check,
                    checked: chosen,
                });
            }
        }
        if !out.is_empty() {
            out.push(Item::Separator);
        }
        out.push(act("Add VPN…", Action::AddVpn));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::DeviceVpn;

    fn profile() -> Profile {
        let pin = "11".repeat(32);
        Profile::parse(&format!(
            "satmux://{}@home.example.com?pin={pin}&kd=1\
             &relay=sg.example.com:8444~{pin}&relay=jp.example.com:8444~{pin}\
             &srv=p.example.net:8444~{pin}~Parents\
             &vpn=home.example.com~office~Office~0~198.51.100.0/24\
             &vpn=home.example.com~full~Home%20VPN~1~0.0.0.0/0",
            "22".repeat(16)
        ))
        .unwrap()
    }

    struct Fixture {
        settings: Settings,
        latencies: HashMap<String, f64>,
        regions: HashMap<String, Region>,
        support: HashMap<String, bool>,
        states: HashMap<String, String>,
        device: HashMap<String, String>,
    }

    fn fixture() -> Fixture {
        Fixture {
            settings: Settings::default(),
            latencies: HashMap::from([
                ("sg.example.com".into(), 35.0),
                ("jp.example.com".into(), 80.0),
                ("home.example.com".into(), 120.0),
            ]),
            regions: HashMap::new(),
            support: HashMap::new(),
            states: HashMap::new(),
            device: HashMap::new(),
        }
    }

    fn view<'a>(
        f: &'a Fixture,
        p: &'a Profile,
        status: Status,
        relay: Option<&'a str>,
    ) -> View<'a> {
        View {
            profile: Some(p),
            status,
            settings: &f.settings,
            latencies: &f.latencies,
            regions: &f.regions,
            relay,
            rtt_ms: Some(41.0),
            throughput: Some((14_200_000.0, 2_100_000.0)),
            saved_share: Some(0.31),
            connected_secs: Some(4_320.0),
            vpn_support: &f.support,
            vpn_states: &f.states,
            device_states: &f.device,
            alone: None,
        }
    }

    fn labels(items: &[Item]) -> Vec<String> {
        items
            .iter()
            .map(|i| match i {
                Item::Label(l) => format!("[{l}]"),
                Item::Action {
                    label,
                    checked,
                    enabled,
                    ..
                } => format!(
                    "{}{label}{}",
                    if *checked { "* " } else { "" },
                    if *enabled { "" } else { " (off)" }
                ),
                Item::Submenu { label, .. } => format!("{label} >"),
                Item::Separator => "-".into(),
            })
            .collect()
    }

    fn sub<'a>(items: &'a [Item], name: &str) -> &'a [Item] {
        items
            .iter()
            .find_map(|i| match i {
                Item::Submenu { label, items } if label == name => Some(items.as_slice()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn the_status_line() {
        let (f, p) = (fixture(), profile());
        let v = view(&f, &p, Status::Connected, Some("sg.example.com"));
        assert_eq!(
            v.status_line(),
            "Connected · Automatic · Singapore (Satmux)"
        );
        assert_eq!(v.exit_line(), "Automatic · Singapore (Satmux) · 41 ms");
        assert_eq!(
            view(&f, &p, Status::Disconnected, None).status_line(),
            "Disconnected"
        );
        assert_eq!(
            view(&f, &p, Status::CantConnect, None).status_line(),
            "Can’t Connect"
        );
        // not connected: what Automatic would pick, with its measured time
        assert_eq!(
            view(&f, &p, Status::Disconnected, None).exit_line(),
            "Automatic · Singapore (Satmux) · 35 ms"
        );
        let mut g = fixture();
        g.settings.exit = ExitChoice::RelayVpn("home.example.com~full".into());
        let v = view(&g, &p, Status::Connected, Some("home.example.com"));
        assert_eq!(v.status_line(), "Connected · Home VPN");
    }

    #[test]
    fn the_menu() {
        let (f, p) = (fixture(), profile());
        let v = view(&f, &p, Status::Connected, Some("sg.example.com"));
        let items = v.build();
        assert_eq!(
            labels(&items),
            [
                "[Connected · Automatic · Singapore (Satmux)]",
                "[↓ 14.2 Mbps  ↑ 2.1 Mbps]",
                "[41 ms · Saved 31% · 1h 12m]",
                "-",
                "Disconnect",
                "-",
                "[Your VPNs]",
                "* Office\t198.51.100.0/24",
                "-",
                "Exit >",
                "VPNs >",
                "Allow Local Network Access",
                "-",
                "Paste Link",
                "Diagnostics…",
                "-",
                "Quit Satmux"
            ]
        );
        assert_eq!(
            labels(sub(&items, "Exit")),
            [
                "* Automatic\tSingapore (Satmux)",
                "-",
                "[Satmux]",
                "Singapore\tFastest · 35 ms",
                "Tokyo\t80 ms",
                "-",
                "[Your Servers]",
                "Home\t120 ms",
                "Parents",
                "-",
                "[Your VPNs]",
                "Home VPN\tvia Home"
            ]
        );
        assert_eq!(
            labels(sub(&items, "VPNs")),
            ["* Office\tOn", "Home VPN\tOff (off)", "-", "Add VPN…"]
        );
        let off = view(&f, &p, Status::Disconnected, None).build();
        assert_eq!(labels(&off)[..3], ["[Disconnected]", "-", "Connect"]);
    }

    #[test]
    fn own_server_within_twenty_ms_is_automatic() {
        let mut f = fixture();
        f.latencies.insert("p.example.net".into(), 50.0);
        let p = profile();
        let v = view(&f, &p, Status::Disconnected, None);
        assert_eq!(v.exit_line(), "Automatic · Parents · 50 ms");
    }

    #[test]
    fn server_vpns_follow_the_server() {
        let mut f = fixture();
        f.states
            .insert("home.example.com~office".into(), "up".into());
        let p = profile();
        let items = view(&f, &p, Status::Connected, Some("home.example.com")).build();
        assert_eq!(labels(sub(&items, "VPNs"))[0], "* Office\tConnected");
        // through another relay, the home server's state is not known
        let items = view(&f, &p, Status::Connected, Some("sg.example.com")).build();
        assert_eq!(labels(sub(&items, "VPNs"))[0], "* Office\tOn");
        f.support.insert("home.example.com".into(), false);
        let items = view(&f, &p, Status::Connected, Some("home.example.com")).build();
        assert_eq!(
            labels(sub(&items, "VPNs"))[0],
            "* Office\tUnavailable (off)"
        );
        assert_eq!(
            labels(sub(&items, "Exit")).last().unwrap(),
            "Home VPN\tvia Home (off)"
        );
        // turning one off sends the opposite of its state
        let Item::Action { action, .. } = &sub(&items, "VPNs")[0] else {
            panic!()
        };
        assert_eq!(
            action,
            &Action::RelayVpn("home.example.com~office".into(), false)
        );
    }

    #[test]
    fn vpns_on_this_pc() {
        let mut f = fixture();
        let conf = |r: &str| {
            format!("[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\nAllowedIPs = {r}\n")
        };
        let mut office = DeviceVpn::from_config("Lab.conf", &conf("203.0.113.0/24"), &[]).unwrap();
        office.on = true;
        f.settings.device_vpns.push(office);
        f.settings
            .device_vpns
            .push(DeviceVpn::from_config("Travel.conf", &conf("0.0.0.0/0"), &[]).unwrap());
        let p = profile();
        let items = view(&f, &p, Status::Disconnected, None).build();
        assert_eq!(
            labels(sub(&items, "VPNs"))[..2],
            ["* Lab\tOn", "Travel\tOff (off)"]
        );
        assert_eq!(labels(sub(&items, "Exit"))[11], "Travel");
        // connected: the state of each one that runs
        f.device.insert("lab".into(), "Connecting…".into());
        f.device.insert("travel".into(), "Connected".into());
        f.settings.exit = ExitChoice::DeviceVpn("travel".into());
        let v = view(&f, &p, Status::Connected, Some("sg.example.com"));
        let items = v.build();
        assert_eq!(
            labels(sub(&items, "VPNs"))[..2],
            ["* Lab\tConnecting…", "* Travel\tConnected (off)"]
        );
        assert!(labels(sub(&items, "Exit")).iter().any(|l| l == "* Travel"));
        assert_eq!(v.status_line(), "Connected · Travel");
        // turning one off sends the opposite of its state
        let Item::Action { action, .. } = &sub(&items, "VPNs")[0] else {
            panic!()
        };
        assert_eq!(action, &Action::DeviceVpn("lab".into(), false));
        // Can't Connect › Use Travel
        f.settings.exit = ExitChoice::Automatic;
        let alone = View {
            alone: Some("travel"),
            ..view(&f, &p, Status::Connected, None)
        };
        assert_eq!(alone.status_line(), "Connected · Travel");
        assert_eq!(
            labels(sub(&alone.build(), "VPNs"))[1],
            "* Travel\tConnected (off)"
        );
    }

    #[test]
    fn your_vpns() {
        let mut f = fixture();
        let conf = |r: &str| {
            format!("[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\nAllowedIPs = {r}\n")
        };
        let mut lab = DeviceVpn::from_config("Lab.conf", &conf("192.0.2.0/24"), &[]).unwrap();
        lab.on = true;
        f.settings.device_vpns.push(lab);
        f.settings
            .device_vpns
            .push(DeviceVpn::from_config("Travel.conf", &conf("0.0.0.0/0"), &[]).unwrap());
        let p = profile();
        let yours = |f: &Fixture, status, relay| {
            let items = view(f, &p, status, relay).build();
            let at = items
                .iter()
                .position(|i| i == &Item::Label("Your VPNs".into()))
                .unwrap();
            labels(&items[at + 1..at + 3]).to_vec()
        };
        // off, or not connected: the addresses; VPNs that carry everything are exits, not here
        assert_eq!(
            yours(&f, Status::Disconnected, None),
            ["* Lab\t192.0.2.0/24", "* Office\t198.51.100.0/24"]
        );
        // connected and on: Connecting… until up, then the addresses again
        assert_eq!(
            yours(&f, Status::Connected, Some("home.example.com")),
            ["* Lab\tConnecting…", "* Office\tConnecting…"]
        );
        f.device.insert("lab".into(), "Not Reachable".into());
        f.states
            .insert("home.example.com~office".into(), "up".into());
        assert_eq!(
            yours(&f, Status::Connected, Some("home.example.com")),
            ["* Lab\tNot Reachable", "* Office\t198.51.100.0/24"]
        );
        f.settings.set_relay_vpn("home.example.com~office", false);
        let items = view(&f, &p, Status::Connected, Some("home.example.com")).build();
        assert!(labels(&items)
            .iter()
            .any(|i| i == "Office\t198.51.100.0/24"));
        // a toggle sends the opposite of its state, connected or not
        let office = items
            .iter()
            .find_map(|i| match i {
                Item::Action { label, action, .. } if label.starts_with("Office") => Some(action),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            office,
            &Action::RelayVpn("home.example.com~office".into(), true)
        );
        // no VPN that reaches only some addresses: no section
        let mut g = fixture();
        g.settings.set_relay_vpn("x", true);
        let bare = Profile::parse(&format!(
            "satmux://{}@home.example.com?pin={}&kd=1",
            "22".repeat(16),
            "11".repeat(32)
        ))
        .unwrap();
        let items = view(&g, &bare, Status::Connected, None).build();
        assert!(!items.contains(&Item::Label("Your VPNs".into())));
    }

    #[test]
    fn without_a_link() {
        let (f, p) = (fixture(), profile());
        let v = View {
            profile: None,
            ..view(&f, &p, Status::Disconnected, None)
        };
        assert_eq!(
            labels(&v.build()),
            [
                "[Get a link from your Satmux control page.]",
                "-",
                "Paste Link",
                "Diagnostics…",
                "-",
                "Quit Satmux"
            ]
        );
    }

    #[test]
    fn formats_live_stats() {
        assert_eq!(format_mbps(0.0), "0 kbps");
        assert_eq!(format_mbps(-100.0), "0 kbps");
        assert_eq!(format_mbps(f64::NAN), "0 kbps");
        assert_eq!(format_mbps(850_000.0), "850 kbps");
        assert_eq!(format_mbps(2_100_000.0), "2.1 Mbps");
        assert_eq!(format_mbps(14_200_000.0), "14.2 Mbps");

        assert_eq!(format_saved_percent(0.0).as_deref(), Some("0%"));
        assert_eq!(format_saved_percent(-0.2).as_deref(), Some("0%"));
        assert_eq!(format_saved_percent(0.312).as_deref(), Some("31%"));
        assert_eq!(format_saved_percent(0.316).as_deref(), Some("32%"));
        assert_eq!(format_saved_percent(1.4).as_deref(), Some("100%"));
        assert_eq!(format_saved_percent(f64::NAN), None);

        assert_eq!(format_connected_for(-5.0), "0s");
        assert_eq!(format_connected_for(0.0), "0s");
        assert_eq!(format_connected_for(45.9), "45s");
        assert_eq!(format_connected_for(60.0), "1m");
        assert_eq!(format_connected_for(8.0 * 60.0 + 19.0), "8m");
        assert_eq!(format_connected_for(3_600.0), "1h");
        assert_eq!(format_connected_for(3_600.0 + 12.0 * 60.0 + 5.0), "1h 12m");
        assert_eq!(format_connected_for(86_400.0), "1d");
        assert_eq!(format_connected_for(86_400.0 + 3.0 * 3_600.0), "1d 3h");
    }

    #[test]
    fn parses_compression_saved_share() {
        let v = serde_json::json!({
            "window": {
                "payload_up": 70_000,
                "payload_down": 330_000,
                "dwire_up": 50_000,
                "dwire_down": 226_000
            }
        });
        let share = parse_compression_saved_share(&v).unwrap();
        assert!((share - 0.31).abs() < 1e-6);
        assert_eq!(format_saved_percent(share).as_deref(), Some("31%"));
        assert_eq!(
            parse_compression_saved_share(&serde_json::json!({"window": {"payload_up": 0}})),
            None
        );
        assert_eq!(parse_compression_saved_share(&serde_json::json!({})), None);
        assert_eq!(
            parse_compression_saved_share(
                &serde_json::json!({"window": {"payload_up": 100, "dwire_up": 150}})
            ),
            Some(0.0)
        );
    }

    #[test]
    fn live_stats_lines_in_menu() {
        let (f, p) = (fixture(), profile());
        let v = View {
            rtt_ms: Some(612.0),
            throughput: Some((14_200_000.0, 2_100_000.0)),
            saved_share: Some(0.31),
            connected_secs: Some(4_320.0),
            ..view(&f, &p, Status::Connected, Some("sg.example.com"))
        };
        assert_eq!(
            v.throughput_line().as_deref(),
            Some("↓ 14.2 Mbps  ↑ 2.1 Mbps")
        );
        assert_eq!(
            v.stats_summary_line().as_deref(),
            Some("612 ms · Saved 31% · 1h 12m")
        );
        // Saved omitted until known
        let no_saved = View {
            saved_share: None,
            connected_secs: Some(45.0),
            ..v
        };
        assert_eq!(
            no_saved.stats_summary_line().as_deref(),
            Some("612 ms · 45s")
        );
        // Direct VPN alone: latency and saved omitted
        let alone = View {
            alone: Some("travel"),
            ..v
        };
        assert_eq!(alone.stats_summary_line().as_deref(), Some("1h 12m"));
        // Disconnected: neither line appears
        let off = View {
            status: Status::Disconnected,
            ..v
        };
        assert_eq!(off.throughput_line(), None);
        assert_eq!(off.stats_summary_line(), None);
    }
}
