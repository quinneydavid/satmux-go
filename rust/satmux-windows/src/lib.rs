//! satmux for Windows. The app core (`satmux-tunnel`, packet mode) runs on a Wintun adapter; the
//! tray app (`satmux.exe`) and the command line (`satmux-cli.exe`) share this crate. Everything
//! here except [`win`] is plain logic that builds and is tested on any platform.

use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use satmux_core::Profile;
use satmux_tunnel::Relay;
use serde_json::Value;

#[cfg(windows)]
pub mod win;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The adapter's name, as Windows shows it under Network Connections.
pub const ADAPTER: &str = "Satmux";
/// IPv6 goes into the tunnel too so it cannot leak (the relay is IPv4 only; the core answers IPv6
/// connects with a reset). Same address as the Android app.
pub const ULA6: &str = "fd00:5a7:6d75::2";

/// A profile link: its display name and relays, the profile's own first.
pub struct Link {
    pub name: String,
    pub relays: Vec<Relay>,
}

pub fn parse_link(link: &str) -> Result<Link, String> {
    let p = Profile::parse(link.trim()).map_err(|_| "Not a satmux link.".to_string())?;
    let relays = p
        .endpoints()
        .into_iter()
        .map(|ep| Relay {
            ports: p.ports(ep.port),
            host: ep.host,
            psk: ep.psk,
            pin: ep.pin,
            proto: p.proto,
        })
        .collect::<Vec<_>>();
    if relays.is_empty() {
        return Err("Not a satmux link.".into());
    }
    let name = if p.name.is_empty() {
        p.host.clone()
    } else {
        p.name.clone()
    };
    Ok(Link { name, relays })
}

/// Relays in the order to try them: the ones that answered a TCP connect, fastest first, then the
/// rest in profile order.
pub fn rank(relays: &[Relay], timeout: Duration) -> Vec<Relay> {
    let threads: Vec<_> = relays
        .iter()
        .cloned()
        .map(|r| std::thread::spawn(move || connect_ms(&r, timeout)))
        .collect();
    let mut out: Vec<(Option<f64>, usize, Relay)> = threads
        .into_iter()
        .zip(relays)
        .enumerate()
        .map(|(i, (t, r))| (t.join().ok().flatten(), i, r.clone()))
        .collect();
    out.sort_by(|a, b| match (a.0, b.0) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.1.cmp(&b.1),
    });
    out.into_iter().map(|(_, _, r)| r).collect()
}

fn connect_ms(r: &Relay, timeout: Duration) -> Option<f64> {
    for port in &r.ports {
        for addr in (r.host.as_str(), *port).to_socket_addrs().ok()? {
            let t = Instant::now();
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                return Some(t.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    None
}

/// The relay's IPv4 addresses: they keep the original route, so the carriers never loop into the
/// adapter (Windows has no per-app exclusion like Android's).
pub fn relay_ips(r: &Relay) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = (r.host.as_str(), r.ports.first().copied().unwrap_or(443))
        .to_socket_addrs()
        .map(|a| {
            a.filter_map(|s| match s.ip() {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            })
            .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// The tunnel settings from the relay (the core's "config" event).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub ipv4: Ipv4Addr,
    pub prefix: u8,
    pub dns: Vec<Ipv4Addr>,
    pub mtu: u32,
}

impl TunnelConfig {
    /// From an event's "config" object; the same defaults as the Android app.
    pub fn parse(o: &Value) -> Option<Self> {
        let ipv4 = o["ipv4"].as_str()?.parse().ok()?;
        let prefix = o["prefix"].as_u64().unwrap_or(24).min(32) as u8;
        let mut dns: Vec<Ipv4Addr> = o["dns"]
            .as_array()
            .map(|a| a.iter().filter_map(|d| d.as_str()?.parse().ok()).collect())
            .unwrap_or_default();
        if dns.is_empty() {
            dns.push(Ipv4Addr::new(1, 1, 1, 1));
        }
        let mtu = o["mtu"].as_u64().unwrap_or(1380).clamp(576, 9000) as u32;
        Some(Self {
            ipv4,
            prefix,
            dns,
            mtu,
        })
    }
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    })
}

/// The commands that put the adapter in place: its address, MTU and DNS; all IPv4 through it as
/// two /1 routes (more specific than the default route, less than the LAN's own subnets, which
/// stay direct); the relay's addresses through the original gateway; IPv6 into the adapter.
/// `ifindex` is the adapter's interface index, `gateway` the default route's next hop before.
pub fn up_commands(
    cfg: &TunnelConfig,
    ifindex: u32,
    gateway: Option<Ipv4Addr>,
    relays: &[Ipv4Addr],
) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let i = ifindex.to_string();
    let mut out = vec![
        s(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={i}"),
            "source=static",
            &format!("address={}", cfg.ipv4),
            &format!("mask={}", mask(cfg.prefix)),
            "gateway=none",
        ]),
        s(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &i,
            &format!("mtu={}", cfg.mtu),
            "store=active",
        ]),
        s(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &format!("name={i}"),
            "source=static",
            &format!("address={}", cfg.dns[0]),
            "register=none",
            "validate=no",
        ]),
    ];
    for d in &cfg.dns[1..] {
        out.push(s(&[
            "netsh",
            "interface",
            "ipv4",
            "add",
            "dnsservers",
            &format!("name={i}"),
            &format!("address={d}"),
            "validate=no",
        ]));
    }
    if let Some(gw) = gateway {
        for r in relays {
            out.push(s(&[
                "route",
                "add",
                &r.to_string(),
                "mask",
                "255.255.255.255",
                &gw.to_string(),
                "metric",
                "1",
            ]));
        }
    }
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        out.push(s(&[
            "netsh",
            "interface",
            "ipv4",
            "add",
            "route",
            net,
            &format!("interface={i}"),
            "metric=1",
            "store=active",
        ]));
    }
    out.push(s(&[
        "netsh",
        "interface",
        "ipv6",
        "add",
        "address",
        &format!("interface={i}"),
        ULA6,
        "store=active",
    ]));
    for net in ["::/1", "8000::/1"] {
        out.push(s(&[
            "netsh",
            "interface",
            "ipv6",
            "add",
            "route",
            net,
            &format!("interface={i}"),
            "metric=1",
            "store=active",
        ]));
    }
    out
}

/// What [`up_commands`] added outside the adapter (the adapter's own routes go with it).
pub fn down_commands(relays: &[Ipv4Addr]) -> Vec<Vec<String>> {
    relays
        .iter()
        .map(|r| {
            vec![
                "route".into(),
                "delete".into(),
                r.to_string(),
                "mask".into(),
                "255.255.255.255".into(),
            ]
        })
        .collect()
}

/// The default route's next hop from `route print -4` (the lowest metric wins).
pub fn default_gateway(route_print: &str) -> Option<Ipv4Addr> {
    route_print
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
                let gw: Ipv4Addr = f[2].parse().ok()?;
                let metric: u32 = f[4].parse().ok()?;
                Some((metric, gw))
            } else {
                None
            }
        })
        .min_by_key(|(m, _)| *m)
        .map(|(_, gw)| gw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_from_the_relay_with_android_defaults() {
        let c = TunnelConfig::parse(
            &json!({"ipv4": "192.0.2.7", "prefix": 24, "dns": ["192.0.2.1"], "mtu": 1400}),
        )
        .unwrap();
        assert_eq!(
            c,
            TunnelConfig {
                ipv4: "192.0.2.7".parse().unwrap(),
                prefix: 24,
                dns: vec!["192.0.2.1".parse().unwrap()],
                mtu: 1400
            }
        );
        let d = TunnelConfig::parse(&json!({"ipv4": "192.0.2.7"})).unwrap();
        assert_eq!(
            (d.prefix, d.mtu, d.dns[0]),
            (24, 1380, Ipv4Addr::new(1, 1, 1, 1))
        );
        assert!(TunnelConfig::parse(&json!({"dns": []})).is_none());
    }

    #[test]
    fn routes_send_everything_through_the_adapter_except_the_relay() {
        let c = TunnelConfig::parse(
            &json!({"ipv4": "192.0.2.7", "prefix": 24, "dns": ["192.0.2.1", "192.0.2.2"]}),
        )
        .unwrap();
        let relay = [Ipv4Addr::new(203, 0, 113, 9)];
        let up = up_commands(&c, 42, Some(Ipv4Addr::new(198, 51, 100, 1)), &relay);
        let lines: Vec<String> = up.iter().map(|c| c.join(" ")).collect();
        assert!(lines.contains(&"netsh interface ipv4 set address name=42 source=static address=192.0.2.7 mask=255.255.255.0 gateway=none".into()));
        assert!(lines
            .contains(&"route add 203.0.113.9 mask 255.255.255.255 198.51.100.1 metric 1".into()));
        assert!(lines.contains(
            &"netsh interface ipv4 add route 0.0.0.0/1 interface=42 metric=1 store=active".into()
        ));
        assert!(lines.contains(
            &"netsh interface ipv4 add route 128.0.0.0/1 interface=42 metric=1 store=active".into()
        ));
        assert!(lines.contains(
            &"netsh interface ipv4 add dnsservers name=42 address=192.0.2.2 validate=no".into()
        ));
        assert!(lines.iter().any(|l| l.contains("ipv6 add route ::/1")));
        // the relay route comes before the /1 routes, so no carrier ever dials into the adapter
        let r = lines
            .iter()
            .position(|l| l.starts_with("route add"))
            .unwrap();
        let d = lines.iter().position(|l| l.contains("0.0.0.0/1")).unwrap();
        assert!(r < d);
        // no LAN routes: the LAN's own subnets are more specific than /1 and stay direct
        assert!(!lines.iter().any(|l| l.contains("0.0.0.0/0")));
        assert_eq!(
            down_commands(&relay)[0].join(" "),
            "route delete 203.0.113.9 mask 255.255.255.255"
        );
        // without a known gateway, no relay route (and nothing would work anyway; the caller refuses)
        assert!(!up_commands(&c, 42, None, &relay)
            .iter()
            .any(|c| c[0] == "route"));
    }

    #[test]
    fn default_gateway_from_route_print() {
        let out = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      198.51.100.1    198.51.100.20     35\n          0.0.0.0          0.0.0.0      192.0.2.1       192.0.2.50        25\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n";
        assert_eq!(default_gateway(out), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(default_gateway("nothing"), None);
    }

    #[test]
    fn links_parse_or_say_what_is_wrong() {
        let psk = "11".repeat(32);
        let pin = "22".repeat(32);
        let l = parse_link(&format!("satmux://{psk}@relay.example.com:8444?pin={pin}&name=Home%20Relay&proto=5&alt=993,443&relay=nl.example.com:8444~{pin}")).unwrap();
        assert_eq!(l.name, "Home Relay");
        assert_eq!(l.relays.len(), 2);
        assert_eq!(l.relays[0].host, "relay.example.com");
        assert_eq!(l.relays[0].ports, vec![8444, 993, 443]);
        assert_eq!(l.relays[0].proto, 5);
        assert_eq!(
            parse_link("https://example.com").err().unwrap(),
            "Not a satmux link."
        );
        assert_eq!(mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(mask(0), Ipv4Addr::new(0, 0, 0, 0));
    }
}
