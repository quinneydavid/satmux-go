//! satmux for Windows. The app core (`satmux-tunnel`, packet mode) runs on a Wintun adapter; the
//! tray app (`satmux.exe`) and the command line (`satmux-cli.exe`) share this crate. Everything
//! here except [`win`] is plain logic that builds and is tested on any platform.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use satmux_core::Profile;
use satmux_tunnel::Relay;
use serde_json::Value;

pub mod device_vpns;
pub mod exits;
pub mod http;
pub mod menu;
pub mod network;
pub mod relay_vpns;
pub mod routes;
pub mod settings;
#[cfg(windows)]
pub mod win;
pub mod wireguard;

use exits::{ExitChoice, Region};
pub use routes::*;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The adapter's name, as Windows shows it under Network Connections.
pub const ADAPTER: &str = "Satmux";
/// IPv6 goes into the tunnel too so it cannot leak (the relay is IPv4 only; the core answers IPv6
/// connects with a reset). Same address as the Android app.
pub const ULA6: &str = "fd00:5a7:6d75::2";
/// The adapter's address while traffic is held (Can't Connect): nothing leaves.
pub const HOLD_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 255, 255, 2);

/// A profile link: its display name, the profile, and every relay (the profile's own first, then
/// the Satmux regions, then the user's other servers).
pub struct Link {
    pub name: String,
    pub profile: Profile,
    pub relays: Vec<Relay>,
}

impl Link {
    /// The relay with this host.
    pub fn relay(&self, host: &str) -> Option<&Relay> {
        self.relays
            .iter()
            .find(|r| r.host.eq_ignore_ascii_case(host))
    }
}

pub fn parse_link(link: &str) -> Result<Link, String> {
    let p = Profile::parse(link.trim()).map_err(|_| "Not a Satmux link.".to_string())?;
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
        return Err("Not a Satmux link.".into());
    }
    let name = if p.name.is_empty() {
        p.host.clone()
    } else {
        p.name.clone()
    };
    Ok(Link {
        name,
        profile: p,
        relays,
    })
}

/// The connect time of every relay, by host (lower-cased); those that didn't answer are left out.
pub fn measure(relays: &[Relay], timeout: Duration) -> HashMap<String, f64> {
    let threads: Vec<_> = relays
        .iter()
        .cloned()
        .map(|r| std::thread::spawn(move || (r.host.to_lowercase(), connect_ms(&r, timeout))))
        .collect();
    threads
        .into_iter()
        .filter_map(|t| t.join().ok())
        .filter_map(|(h, ms)| Some((h, ms?)))
        .collect()
}

/// Relays in the order to try them: the ones that answered a TCP connect, fastest first, then the
/// rest in profile order.
pub fn rank(relays: &[Relay], timeout: Duration) -> Vec<Relay> {
    let ms = measure(relays, timeout);
    let mut out: Vec<(usize, &Relay)> = relays.iter().enumerate().collect();
    out.sort_by(|a, b| {
        match (
            ms.get(&a.1.host.to_lowercase()),
            ms.get(&b.1.host.to_lowercase()),
        ) {
            (Some(x), Some(y)) => x.total_cmp(y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.0.cmp(&b.0),
        }
    });
    out.into_iter().map(|(_, r)| r.clone()).collect()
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

/// Does any of these addresses answer on any of these ports? For Can't Connect, where names may
/// not resolve: the addresses were looked up before traffic was held.
pub fn any_answers(addrs: &[Ipv4Addr], ports: &[u16], timeout: Duration) -> bool {
    let threads: Vec<_> = addrs
        .iter()
        .flat_map(|a| ports.iter().map(move |p| SocketAddr::from((*a, *p))))
        .map(|sa| std::thread::spawn(move || TcpStream::connect_timeout(&sa, timeout).is_ok()))
        .collect();
    threads.into_iter().any(|t| t.join().unwrap_or(false))
}

/// The relays to try for an exit, in order. Automatic: the best first (an own server wins within
/// 20 ms of the fastest region), then the rest that answered, then those that didn't. One relay:
/// only that one. A server-run VPN: the server that runs it.
pub fn plan(
    link: &Link,
    exit: &ExitChoice,
    latencies: &HashMap<String, f64>,
    regions: &HashMap<String, Region>,
) -> Result<Vec<Relay>, String> {
    let p = &link.profile;
    let one = |host: &str| {
        link.relay(host)
            .cloned()
            .map(|r| vec![r])
            .ok_or_else(|| "This exit isn’t in your link anymore.".to_string())
    };
    match exit {
        ExitChoice::Automatic => {
            let ranked = exits::rank(&exits::candidates(p, latencies, regions));
            Ok(ranked
                .iter()
                .filter_map(|c| link.relay(&c.host).cloned())
                .collect())
        }
        ExitChoice::Relay(host) => one(host),
        ExitChoice::RelayVpn(key) => match p.vpns.iter().find(|v| &v.key() == key) {
            Some(v) => one(&v.server),
            None => Err("This VPN isn’t in your link anymore.".into()),
        },
        // a VPN on this PC: Satmux runs as for Automatic, to carry the VPN when UDP is blocked
        ExitChoice::DeviceVpn(_) => plan(link, &ExitChoice::Automatic, latencies, regions),
    }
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
    /// The tunnel gateway's page (`http://<gateway>:8445/`): stats, regions, the server's VPNs.
    pub stats_url: Option<String>,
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
        let stats_url = o["stats_url"]
            .as_str()
            .filter(|u| http::split_url(u).is_some())
            .map(String::from)
            .or_else(|| {
                let gw: Ipv4Addr = o["gateway"].as_str()?.parse().ok()?;
                Some(format!("http://{gw}:8445/"))
            });
        Some(Self {
            ipv4,
            prefix,
            dns,
            mtu,
            stats_url,
        })
    }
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
                mtu: 1400,
                stats_url: None,
            }
        );
        let g = TunnelConfig::parse(&json!({"ipv4": "192.0.2.7", "gateway": "192.0.2.1"})).unwrap();
        assert_eq!(g.stats_url.as_deref(), Some("http://192.0.2.1:8445/"));
        let s = TunnelConfig::parse(
            &json!({"ipv4": "192.0.2.7", "gateway": "192.0.2.1", "stats_url": "http://192.0.2.1:9000/"}),
        )
        .unwrap();
        assert_eq!(s.stats_url.as_deref(), Some("http://192.0.2.1:9000/"));
        let d = TunnelConfig::parse(&json!({"ipv4": "192.0.2.7"})).unwrap();
        assert_eq!(
            (d.prefix, d.mtu, d.dns[0]),
            (24, 1380, Ipv4Addr::new(1, 1, 1, 1))
        );
        assert!(TunnelConfig::parse(&json!({"dns": []})).is_none());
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
            "Not a Satmux link."
        );
    }

    #[test]
    fn which_relays_to_try() {
        let psk = "11".repeat(32);
        let pin = "22".repeat(32);
        let l = parse_link(&format!(
            "satmux://{psk}@home.example.com?pin={pin}&kd=1\
             &relay=sg.example.com:8444~{pin}&relay=jp.example.com:8444~{pin}\
             &srv=p.example.net:8444~{pin}~Parents\
             &vpn=p.example.net~pvpn~Parents%20VPN~1~0.0.0.0/0"
        ))
        .unwrap();
        assert_eq!(l.relays.len(), 4);
        let hosts = |r: Vec<Relay>| r.into_iter().map(|r| r.host).collect::<Vec<_>>();
        let lat = HashMap::from([
            ("sg.example.com".to_string(), 30.0),
            ("jp.example.com".to_string(), 90.0),
            ("home.example.com".to_string(), 45.0),
        ]);
        let none = HashMap::new();
        // home is within 20 ms of Singapore; Parents didn't answer and comes last
        assert_eq!(
            hosts(plan(&l, &ExitChoice::Automatic, &lat, &none).unwrap()),
            [
                "home.example.com",
                "sg.example.com",
                "jp.example.com",
                "p.example.net"
            ]
        );
        assert_eq!(
            hosts(plan(&l, &ExitChoice::Relay("JP.example.com".into()), &lat, &none).unwrap()),
            ["jp.example.com"]
        );
        assert_eq!(
            hosts(
                plan(
                    &l,
                    &ExitChoice::RelayVpn("p.example.net~pvpn".into()),
                    &lat,
                    &none
                )
                .unwrap()
            ),
            ["p.example.net"]
        );
        assert!(plan(
            &l,
            &ExitChoice::Relay("gone.example.com".into()),
            &lat,
            &none
        )
        .is_err());
        assert_eq!(
            hosts(plan(&l, &ExitChoice::DeviceVpn("travel".into()), &lat, &none).unwrap())[0],
            "home.example.com"
        );
    }

    #[test]
    fn answers_by_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let lo = [Ipv4Addr::LOCALHOST];
        assert!(any_answers(&lo, &[port], Duration::from_secs(2)));
        drop(listener);
        assert!(!any_answers(&lo, &[port], Duration::from_secs(2)));
    }
}
