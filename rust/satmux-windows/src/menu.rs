//! The tray menu as data: what it says and does, built fresh each time it opens. The Windows side
//! (`main.rs`) only draws it. Text after a tab shows right-aligned (latency, state).

use std::collections::HashMap;

use satmux_core::Profile;

use crate::exits::{self, ExitChoice, ExitOption, Region};
use crate::relay_vpns;
use crate::settings::Settings;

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

fn act(label: impl Into<String>, action: Action) -> Item {
    Item::Action {
        label: label.into(),
        action,
        enabled: true,
        mark: Mark::None,
        checked: false,
    }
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
        vec![
            Item::Label(self.status_line()),
            Item::Separator,
            toggle,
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
        ]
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
                "-",
                "Disconnect",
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
}
