//! The exit: Automatic, a Satmux region, one of the user's servers, or a VPN that carries
//! everything. The same rules as the iPhone and Mac apps (SatmuxKit `Exits.swift`).

use std::collections::HashMap;

use satmux_core::Profile;
use serde_json::Value;

/// Where traffic leaves. Stored as "auto", "relay:<host>", "vpn:<id>" or "rvpn:<server>~<id>".
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum ExitChoice {
    /// The fastest relay (a Satmux region or one of the user's servers).
    #[default]
    Automatic,
    /// One relay, by host.
    Relay(String),
    /// A VPN on this PC that carries everything, by id.
    DeviceVpn(String),
    /// A VPN one of the user's servers runs, by its key.
    RelayVpn(String),
}

impl ExitChoice {
    pub fn parse(raw: &str) -> Option<Self> {
        let rest = |p: &str| {
            raw.strip_prefix(p)
                .filter(|r| !r.is_empty())
                .map(String::from)
        };
        if raw == "auto" {
            Some(Self::Automatic)
        } else if let Some(h) = rest("relay:") {
            Some(Self::Relay(h))
        } else if let Some(id) = rest("vpn:") {
            Some(Self::DeviceVpn(id))
        } else {
            rest("rvpn:").map(Self::RelayVpn)
        }
    }

    pub fn raw(&self) -> String {
        match self {
            Self::Automatic => "auto".into(),
            Self::Relay(h) => format!("relay:{h}"),
            Self::DeviceVpn(id) => format!("vpn:{id}"),
            Self::RelayVpn(k) => format!("rvpn:{k}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Satmux,
    /// The home relay or another server the user runs.
    Own,
}

/// One relay Automatic can pick.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub host: String,
    pub kind: Kind,
    /// Measured connect time; None when unknown or not answering.
    pub ms: Option<f64>,
    /// A Satmux region that is off and would be started first.
    pub stopped: bool,
}

/// An own server wins when it is within this of the fastest Satmux region.
pub const OWN_MARGIN_MS: f64 = 20.0;
/// A stopped region takes about a minute to start.
pub const START_COST_MS: f64 = 60_000.0;

impl Candidate {
    pub fn cost(&self) -> Option<f64> {
        match self.ms {
            Some(ms) => Some(ms + if self.stopped { START_COST_MS } else { 0.0 }),
            None if self.stopped => Some(START_COST_MS),
            None => None,
        }
    }
}

/// Best first; those with no known cost last, in their order.
pub fn rank(candidates: &[Candidate]) -> Vec<Candidate> {
    let mut known: Vec<(usize, &Candidate)> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.cost().is_some())
        .collect();
    known.sort_by(|a, b| {
        let (x, y) = (a.1.cost().unwrap_or(0.0), b.1.cost().unwrap_or(0.0));
        x.total_cmp(&y).then(a.0.cmp(&b.0))
    });
    let mut ranked: Vec<Candidate> = known.into_iter().map(|(_, c)| c.clone()).collect();
    if let Some(fastest) = ranked.first().filter(|c| c.kind == Kind::Satmux).cloned() {
        if let Some(i) = ranked.iter().position(|c| c.kind == Kind::Own) {
            let (own, top) = (ranked[i].cost(), fastest.cost());
            if let (Some(own), Some(top)) = (own, top) {
                if own - top <= OWN_MARGIN_MS {
                    let c = ranked.remove(i);
                    ranked.insert(0, c);
                }
            }
        }
    }
    ranked.extend(candidates.iter().filter(|c| c.cost().is_none()).cloned());
    ranked
}

pub fn best(candidates: &[Candidate]) -> Option<Candidate> {
    rank(candidates).into_iter().find(|c| c.cost().is_some())
}

/// What the region list (`regions.json` on the tunnel gateway) says about a Satmux region.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Region {
    pub city: String,
    /// "on", "starting" or "off".
    pub state: String,
}

/// `regions.json` by host (lower-cased).
pub fn parse_regions(doc: &Value) -> HashMap<String, Region> {
    doc["regions"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some((
                        r["host"].as_str()?.to_lowercase(),
                        Region {
                            city: r["city"].as_str()?.to_string(),
                            state: r["state"].as_str().unwrap_or("on").to_string(),
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Region cities by a host's first label, until the region list is known.
pub const KNOWN_CITIES: [(&str, &str); 8] = [
    ("us", "New York"),
    ("usw", "Los Angeles"),
    ("dfw", "Dallas"),
    ("de", "Frankfurt"),
    ("gb", "London"),
    ("sg", "Singapore"),
    ("jp", "Tokyo"),
    ("au", "Sydney"),
];

/// The exits' names, which a VPN may not take: Automatic, Home, the regions, the user's servers.
pub fn exit_names(p: Option<&Profile>, regions: &HashMap<String, Region>) -> Vec<String> {
    let mut out: Vec<String> = ["Automatic", "Home"].map(String::from).to_vec();
    out.extend(KNOWN_CITIES.iter().map(|(_, c)| c.to_string()));
    out.extend(regions.values().map(|r| r.city.clone()));
    if let Some(p) = p {
        out.extend(p.relays.iter().map(|r| city(&r.host, regions)));
        out.extend(p.servers.iter().map(|s| s.label.clone()));
    }
    out
}

/// The city of a Satmux region: from the region list, else from its host's first label.
pub fn city(host: &str, regions: &HashMap<String, Region>) -> String {
    if let Some(r) = regions.get(&host.to_lowercase()) {
        return r.city.clone();
    }
    let key = host.split('.').next().unwrap_or("").to_lowercase();
    KNOWN_CITIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, c)| c.to_string())
        .unwrap_or_else(|| host.to_string())
}

/// One row of the Exit menu.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitOption {
    pub choice: ExitChoice,
    /// "Singapore", "Home", "Parents' House", "Office VPN".
    pub title: String,
    /// "Singapore (Satmux)", "Home", "Office VPN": after "Automatic ·" in the status line.
    pub place: String,
    pub ms: Option<f64>,
    pub kind: Option<Kind>,
    pub stopped: bool,
    pub enabled: bool,
}

impl ExitOption {
    pub fn candidate(&self) -> Option<Candidate> {
        match (&self.choice, self.kind) {
            (ExitChoice::Relay(host), Some(kind)) => Some(Candidate {
                host: host.clone(),
                kind,
                ms: self.ms,
                stopped: self.stopped,
            }),
            _ => None,
        }
    }
}

/// The Satmux regions (`relay=`), fastest first.
pub fn satmux_exits(
    p: &Profile,
    latencies: &HashMap<String, f64>,
    regions: &HashMap<String, Region>,
) -> Vec<ExitOption> {
    let mut rows: Vec<ExitOption> = p
        .relays
        .iter()
        .map(|r| {
            let city = city(&r.host, regions);
            ExitOption {
                choice: ExitChoice::Relay(r.host.clone()),
                place: format!("{city} (Satmux)"),
                title: city,
                ms: latencies.get(&r.host.to_lowercase()).copied(),
                kind: Some(Kind::Satmux),
                stopped: regions
                    .get(&r.host.to_lowercase())
                    .is_some_and(|g| g.state == "off"),
                enabled: true,
            }
        })
        .collect();
    // stable: equal or unknown latencies keep the profile's order
    rows.sort_by(|a, b| match (a.ms, b.ms) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    rows
}

/// The fastest region that answered and is running (marked "Fastest").
pub fn fastest(rows: &[ExitOption]) -> Option<&ExitOption> {
    rows.iter()
        .filter(|r| r.ms.is_some() && !r.stopped)
        .min_by(|a, b| a.ms.unwrap_or(0.0).total_cmp(&b.ms.unwrap_or(0.0)))
}

/// The home relay and the user's other servers (`srv=`).
pub fn server_exits(p: &Profile, latencies: &HashMap<String, f64>) -> Vec<ExitOption> {
    let row = |host: &str, title: &str| ExitOption {
        choice: ExitChoice::Relay(host.to_string()),
        title: title.to_string(),
        place: title.to_string(),
        ms: latencies.get(&host.to_lowercase()).copied(),
        kind: Some(Kind::Own),
        stopped: false,
        enabled: true,
    };
    std::iter::once(row(&p.host, "Home"))
        .chain(p.servers.iter().map(|s| row(&s.name, &s.label)))
        .collect()
}

/// The label of a server that runs a VPN ("Home" for the home relay).
pub fn server_label(p: &Profile, host: &str) -> String {
    if host.eq_ignore_ascii_case(&p.host) {
        return "Home".into();
    }
    p.servers
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(host))
        .map(|s| s.label.clone())
        .unwrap_or_else(|| host.to_string())
}

/// Every relay of the profile as a candidate for Automatic.
pub fn candidates(
    p: &Profile,
    latencies: &HashMap<String, f64>,
    regions: &HashMap<String, Region>,
) -> Vec<Candidate> {
    satmux_exits(p, latencies, regions)
        .iter()
        .chain(server_exits(p, latencies).iter())
        .filter_map(ExitOption::candidate)
        .collect()
}

/// "35 ms".
pub fn format_ms(ms: f64) -> String {
    format!("{} ms", ms.round().max(1.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(host: &str, kind: Kind, ms: Option<f64>) -> Candidate {
        Candidate {
            host: host.into(),
            kind,
            ms,
            stopped: false,
        }
    }

    #[test]
    fn choices_round_trip() {
        for raw in [
            "auto",
            "relay:sg.example.com",
            "vpn:office",
            "rvpn:home~office",
        ] {
            assert_eq!(ExitChoice::parse(raw).unwrap().raw(), raw);
        }
        assert_eq!(ExitChoice::parse("relay:"), None);
        assert_eq!(ExitChoice::parse("nope"), None);
    }

    #[test]
    fn own_server_wins_within_twenty_ms() {
        let sg = c("sg", Kind::Satmux, Some(30.0));
        let home = c("home", Kind::Own, Some(49.0));
        assert_eq!(best(&[sg.clone(), home.clone()]).unwrap().host, "home");
        let far = c("home", Kind::Own, Some(51.0));
        assert_eq!(best(&[sg.clone(), far]).unwrap().host, "sg");
        // nothing answered: no pick; unknowns last, in order
        let dead = c("x", Kind::Satmux, None);
        assert_eq!(best(std::slice::from_ref(&dead)), None);
        let r = rank(&[dead.clone(), sg.clone(), home]);
        assert_eq!(
            r.iter().map(|c| c.host.as_str()).collect::<Vec<_>>(),
            ["home", "sg", "x"]
        );
        // a stopped region costs a minute more
        let stopped = Candidate {
            stopped: true,
            ..c("jp", Kind::Satmux, Some(5.0))
        };
        assert_eq!(best(&[stopped, sg]).unwrap().host, "sg");
    }

    #[test]
    fn cities_and_rows() {
        let pin = "11".repeat(32);
        let p = Profile::parse(&format!(
            "satmux://{}@home.example.com?pin={pin}&relay=sg.example.com:8444~{pin}&relay=jp.example.com:8444~{pin}&srv=p.example.net:8444~{pin}~Parents",
            "22".repeat(16)
        ))
        .unwrap();
        let lat = HashMap::from([
            ("jp.example.com".to_string(), 20.0),
            ("sg.example.com".to_string(), 40.0),
        ]);
        let regions = parse_regions(&serde_json::json!({"regions": [
            {"host": "SG.example.com", "city": "Singapore", "state": "on"},
            {"host": "jp.example.com", "city": "Tokyo", "state": "off"}]}));
        let rows = satmux_exits(&p, &lat, &regions);
        assert_eq!(rows[0].title, "Tokyo");
        assert_eq!(rows[1].place, "Singapore (Satmux)");
        // Tokyo is off: Singapore is the fastest that runs
        assert_eq!(fastest(&rows).unwrap().title, "Singapore");
        let servers = server_exits(&p, &lat);
        assert_eq!(servers[0].title, "Home");
        assert_eq!(servers[1].title, "Parents");
        assert_eq!(server_label(&p, "P.example.net"), "Parents");
        assert_eq!(city("usw.example.com", &HashMap::new()), "Los Angeles");
        assert_eq!(city("zz.example.com", &HashMap::new()), "zz.example.com");
        assert_eq!(format_ms(34.6), "35 ms");
        assert_eq!(candidates(&p, &lat, &regions).len(), 4);
    }
}
