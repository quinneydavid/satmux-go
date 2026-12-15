//! The routes and addresses the app sets (netsh and route, as administrator), as plain commands
//! so they can be tested anywhere.

use std::net::Ipv4Addr;

use crate::network::Outside;
use crate::{TunnelConfig, HOLD_ADDRESS, ULA6};

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

pub fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32) as u32)
    })
}

/// The commands that put the adapter in place: its address, MTU and DNS ([`adapter_commands`]);
/// the routes outside it ([`Outside::up`]: the relays through the original gateway, the local
/// network, the travel router's page); then all IPv4 through it as two /1 routes (more specific
/// than the default route, less than the LAN's own subnets) and IPv6 into it.
pub fn up_commands(cfg: &TunnelConfig, ifindex: u32, outside: &Outside) -> Vec<Vec<String>> {
    let mut out = adapter_commands(cfg, ifindex);
    out.extend(outside.up(ifindex));
    out.extend(catch_all(ifindex));
    out
}

/// The adapter's address, MTU and DNS servers from the relay's settings.
pub fn adapter_commands(cfg: &TunnelConfig, ifindex: u32) -> Vec<Vec<String>> {
    let i = ifindex.to_string();
    let mut out = vec![
        strings(&[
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
        strings(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &i,
            &format!("mtu={}", cfg.mtu),
            "store=active",
        ]),
    ];
    out.extend(dns_commands(ifindex, &cfg.dns));
    out
}

/// Sets the adapter's DNS servers (the first replaces, the others are added).
pub fn dns_commands(ifindex: u32, dns: &[Ipv4Addr]) -> Vec<Vec<String>> {
    let i = ifindex.to_string();
    let Some(first) = dns.first() else {
        return vec![];
    };
    let mut out = vec![strings(&[
        "netsh",
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        &format!("name={i}"),
        "source=static",
        &format!("address={first}"),
        "register=none",
        "validate=no",
    ])];
    for d in &dns[1..] {
        out.push(strings(&[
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
    out
}

/// The relays' addresses through the original gateway, so carriers never loop into the adapter
/// (Windows has no per-app exclusion like Android's) and latency is measured directly. The same
/// for the servers of the VPNs on this PC, so their UDP goes straight to them.
pub fn relay_routes(gateway: Option<Ipv4Addr>, relays: &[Ipv4Addr]) -> Vec<Vec<String>> {
    let Some(gw) = gateway else {
        return vec![];
    };
    relays
        .iter()
        .map(|r| {
            strings(&[
                "route",
                "add",
                &r.to_string(),
                "mask",
                "255.255.255.255",
                &gw.to_string(),
                "metric",
                "1",
            ])
        })
        .collect()
}

/// All IPv4 (two /1 routes) and IPv6 into the adapter.
fn catch_all(ifindex: u32) -> Vec<Vec<String>> {
    let i = format!("interface={ifindex}");
    let route = |v: &str, net: &str| {
        strings(&[
            "netsh",
            "interface",
            v,
            "add",
            "route",
            net,
            &i,
            "metric=1",
            "store=active",
        ])
    };
    vec![
        route("ipv4", "0.0.0.0/1"),
        route("ipv4", "128.0.0.0/1"),
        strings(&[
            "netsh",
            "interface",
            "ipv6",
            "add",
            "address",
            &i,
            ULA6,
            "store=active",
        ]),
        route("ipv6", "::/1"),
        route("ipv6", "8000::/1"),
    ]
}

/// The host routes [`relay_routes`] added (the VPN servers').
pub fn down_commands(relays: &[Ipv4Addr]) -> Vec<Vec<String>> {
    relays
        .iter()
        .map(|r| strings(&["route", "delete", &r.to_string(), "mask", "255.255.255.255"]))
        .collect()
}

/// The ranges of the VPNs on this PC into the adapter, so they win over the local network's own
/// routes where they are more specific (all IPv4 goes to the adapter anyway).
pub fn vpn_routes(ifindex: u32, prefixes: &[(Ipv4Addr, u8)]) -> Vec<Vec<String>> {
    prefixes
        .iter()
        .filter(|(_, l)| *l > 1)
        .map(|(net, l)| {
            strings(&[
                "netsh",
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("{net}/{l}"),
                &format!("interface={ifindex}"),
                "metric=1",
                "store=active",
            ])
        })
        .collect()
}

/// What [`vpn_routes`] added.
pub fn vpn_routes_down(ifindex: u32, prefixes: &[(Ipv4Addr, u8)]) -> Vec<Vec<String>> {
    prefixes
        .iter()
        .filter(|(_, l)| *l > 1)
        .map(|(net, l)| {
            strings(&[
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                &format!("{net}/{l}"),
                &format!("interface={ifindex}"),
            ])
        })
        .collect()
}

/// The adapter's MTU.
pub fn mtu_command(ifindex: u32, mtu: u32) -> Vec<String> {
    strings(&[
        "netsh",
        "interface",
        "ipv4",
        "set",
        "subinterface",
        &ifindex.to_string(),
        &format!("mtu={mtu}"),
        "store=active",
    ])
}

/// The MTU while VPNs on this PC run next to Satmux: room for WireGuard's 80 bytes when a VPN's
/// datagrams ride inside Satmux, and no more than the VPNs' own (`vpn_mtu`).
pub fn mtu_with_vpns(tunnel_mtu: u32, vpn_mtu: u32) -> u32 {
    tunnel_mtu.saturating_sub(80).min(vpn_mtu).max(576)
}

/// Can't Connect › Use <VPN>: the adapter takes the VPN's own address, DNS and MTU (everything
/// already goes into the adapter).
pub fn alone_commands(
    ifindex: u32,
    address: Ipv4Addr,
    dns: &[Ipv4Addr],
    mtu: u32,
) -> Vec<Vec<String>> {
    let mut out = vec![
        strings(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={ifindex}"),
            "source=static",
            &format!("address={address}"),
            "mask=255.255.255.255",
            "gateway=none",
        ]),
        mtu_command(ifindex, mtu),
    ];
    out.extend(dns_commands(ifindex, dns));
    out
}

/// Can't Connect: everything into the adapter, where it is dropped, except what `outside` keeps
/// out (the relays, so they can be tried again, and the travel router's page) and the local
/// network.
pub fn hold_commands(ifindex: u32, outside: &Outside) -> Vec<Vec<String>> {
    let mut out = vec![strings(&[
        "netsh",
        "interface",
        "ipv4",
        "set",
        "address",
        &format!("name={ifindex}"),
        "source=static",
        &format!("address={HOLD_ADDRESS}"),
        "mask=255.255.255.255",
        "gateway=none",
    ])];
    out.extend(outside.up(ifindex));
    out.extend(catch_all(ifindex));
    out
}

/// The default route before the tunnel: its next hop and this PC's address on that network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRoute {
    pub gateway: Ipv4Addr,
    pub local: Ipv4Addr,
}

/// The default route from `route print -4` (the lowest metric wins).
pub fn default_route(route_print: &str) -> Option<DefaultRoute> {
    route_print
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
                let gateway: Ipv4Addr = f[2].parse().ok()?;
                let local: Ipv4Addr = f[3].parse().ok()?;
                let metric: u32 = f[4].parse().ok()?;
                Some((metric, DefaultRoute { gateway, local }))
            } else {
                None
            }
        })
        .min_by_key(|(m, _)| *m)
        .map(|(_, r)| r)
}

/// The default route's next hop from `route print -4`.
pub fn default_gateway(route_print: &str) -> Option<Ipv4Addr> {
    default_route(route_print).map(|r| r.gateway)
}

/// The local network's subnets: the on-link routes of the default route's interface (not single
/// addresses, broadcast or multicast).
pub fn local_subnets(route_print: &str, local: Ipv4Addr) -> Vec<(Ipv4Addr, u8)> {
    let local = local.to_string();
    let mut out: Vec<(Ipv4Addr, u8)> = route_print
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 5 || f[2] != "On-link" || f[3] != local {
                return None;
            }
            let net: Ipv4Addr = f[0].parse().ok()?;
            let m: Ipv4Addr = f[1].parse().ok()?;
            let prefix = u32::from(m).leading_ones() as u8;
            if m != mask(prefix) || prefix == 0 || prefix >= 31 {
                return None;
            }
            if net.is_multicast() || net.is_loopback() || net.is_broadcast() {
                return None;
            }
            Some((net, prefix))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Each subnet as its two halves (more specific than its on-link route).
pub fn halves(subnets: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    subnets
        .iter()
        .flat_map(|(net, p)| {
            let n = u32::from(*net) & u32::from(mask(*p));
            let half = 1u32 << (31 - *p as u32);
            [
                (Ipv4Addr::from(n), p + 1),
                (Ipv4Addr::from(n | half), p + 1),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROUTE_PRINT: &str = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      198.51.100.1    198.51.100.20     35\n          0.0.0.0          0.0.0.0      192.0.2.1       192.0.2.50        25\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n        192.0.2.0    255.255.255.0         On-link        192.0.2.50    281\n       192.0.2.50  255.255.255.255         On-link        192.0.2.50    281\n      192.0.2.255  255.255.255.255         On-link        192.0.2.50    281\n     198.51.100.0    255.255.255.0         On-link     198.51.100.20    291\n        224.0.0.0        240.0.0.0         On-link        192.0.2.50    281\n";

    fn outside(gw: Ipv4Addr, local: Ipv4Addr, allow_local: bool) -> Outside {
        Outside {
            route: DefaultRoute { gateway: gw, local },
            bypass: vec![Ipv4Addr::new(203, 0, 113, 9)],
            subnets: vec![(Ipv4Addr::new(198, 51, 100, 0), 24)],
            allow_local,
            router_page: None,
        }
    }

    #[test]
    fn routes_send_everything_through_the_adapter_except_the_relay() {
        let c = TunnelConfig::parse(
            &json!({"ipv4": "192.0.2.7", "prefix": 24, "dns": ["192.0.2.1", "192.0.2.2"]}),
        )
        .unwrap();
        let relay = [Ipv4Addr::new(203, 0, 113, 9)];
        let o = outside(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 20),
            true,
        );
        let up = up_commands(&c, 42, &o);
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
        assert!(!lines.iter().any(|l| l.contains("198.51.100.0/25")));
        assert_eq!(
            down_commands(&relay)[0].join(" "),
            "route delete 203.0.113.9 mask 255.255.255.255"
        );
        assert_eq!(adapter_commands(&c, 42).len(), 4);
    }

    #[test]
    fn holding_traffic() {
        let mut o = outside(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 50),
            true,
        );
        o.router_page = Some(Ipv4Addr::new(192, 0, 2, 1));
        let lines: Vec<String> = hold_commands(7, &o).iter().map(|c| c.join(" ")).collect();
        assert_eq!(lines[0], format!("netsh interface ipv4 set address name=7 source=static address={HOLD_ADDRESS} mask=255.255.255.255 gateway=none"));
        assert_eq!(
            lines[1],
            "route add 203.0.113.9 mask 255.255.255.255 192.0.2.1 metric 1"
        );
        // the travel router's page stays reachable while traffic is held
        assert_eq!(
            lines[2],
            "route add 192.0.2.1 mask 255.255.255.255 192.0.2.50 metric 1"
        );
        assert!(lines.iter().any(|l| l.contains("0.0.0.0/1 interface=7")));
        assert!(lines.iter().any(|l| l.contains("8000::/1 interface=7")));
    }

    #[test]
    fn default_route_and_the_local_network() {
        let r = default_route(ROUTE_PRINT).unwrap();
        assert_eq!(r.gateway, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(r.local, Ipv4Addr::new(192, 0, 2, 50));
        assert_eq!(default_gateway(ROUTE_PRINT), Some(r.gateway));
        assert_eq!(default_gateway("nothing"), None);
        let subnets = local_subnets(ROUTE_PRINT, r.local);
        assert_eq!(subnets, vec![(Ipv4Addr::new(192, 0, 2, 0), 24)]);
        let o = Outside {
            route: r,
            bypass: vec![],
            subnets,
            allow_local: false,
            router_page: None,
        };
        let lines: Vec<String> = o.up(42).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            lines,
            [
                "route add 192.0.2.1 mask 255.255.255.255 192.0.2.50 metric 1",
                "netsh interface ipv4 add route 192.0.2.0/25 interface=42 metric=1 store=active",
                "netsh interface ipv4 add route 192.0.2.128/25 interface=42 metric=1 store=active",
            ]
        );
        assert_eq!(
            o.down(42)[0].join(" "),
            "route delete 192.0.2.1 mask 255.255.255.255 192.0.2.50"
        );
        assert_eq!(mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(mask(0), Ipv4Addr::new(0, 0, 0, 0));
    }

    #[test]
    fn vpns_on_this_pc() {
        let p = [
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(0, 0, 0, 0), 1),
        ];
        let up: Vec<String> = vpn_routes(9, &p).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            up,
            ["netsh interface ipv4 add route 198.51.100.0/24 interface=9 metric=1 store=active"]
        );
        assert_eq!(
            vpn_routes_down(9, &p)[0].join(" "),
            "netsh interface ipv4 delete route 198.51.100.0/24 interface=9"
        );
        let endpoint = [Ipv4Addr::new(203, 0, 113, 4)];
        assert_eq!(
            relay_routes(Some(Ipv4Addr::new(192, 0, 2, 1)), &endpoint)[0].join(" "),
            "route add 203.0.113.4 mask 255.255.255.255 192.0.2.1 metric 1"
        );
        assert_eq!(mtu_with_vpns(1380, 1420), 1300);
        assert_eq!(mtu_with_vpns(1380, 1280), 1280);
        let alone: Vec<String> = alone_commands(
            9,
            Ipv4Addr::new(192, 0, 2, 2),
            &[Ipv4Addr::new(192, 0, 2, 1)],
            1420,
        )
        .iter()
        .map(|c| c.join(" "))
        .collect();
        assert_eq!(alone[0], "netsh interface ipv4 set address name=9 source=static address=192.0.2.2 mask=255.255.255.255 gateway=none");
        assert_eq!(
            alone[1],
            "netsh interface ipv4 set subinterface 9 mtu=1420 store=active"
        );
        assert!(alone[2].contains("dnsservers name=9 source=static address=192.0.2.1"));
    }
}
