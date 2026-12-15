//! Following the network. After sleep or on another network (another Wi-Fi, a cable plugged in or
//! out) the routes outside the adapter are set again for the new gateway, the carriers dial again,
//! the VPNs on this PC start again and the server VPNs get their choice again. [`Watch`] decides
//! what to do, [`Outside`] plans the routes. Also the travel router's page (`satmux.router`), which
//! stays outside the tunnel when it is a private address, as in the iPhone and Mac apps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::routes::{halves, DefaultRoute};

/// The travel router's page.
pub const ROUTER_PAGE: &str = "satmux.router";
/// Asleep longer than this: the carriers are dialed again on wake (they rarely survive it).
pub const LONG_SLEEP: Duration = Duration::from_secs(60);
/// No carrier back this long after a change (with a network): connect from the start, which checks
/// the network outside the tunnel (a login page, Can't Connect).
pub const GIVE_UP: Duration = Duration::from_secs(30);
/// Carriers that answer this soon after a redial are the old ones closing.
pub const SETTLE: Duration = Duration::from_secs(1);
/// The timer stopped this long: the PC slept (Modern Standby sends no suspend message).
pub const TIMER_GAP: Duration = Duration::from_secs(30);

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn contains((net, len): (Ipv4Addr, u8), a: Ipv4Addr) -> bool {
    let m = crate::routes::mask(len);
    u32::from(a) & u32::from(m) == u32::from(net) & u32::from(m)
}

// MARK: The routes outside the adapter

/// Everything the app routes outside the adapter on one network: the relays (and VPN servers kept
/// with them) through the gateway, with Allow Local Network Access off the local subnets into the
/// adapter and the gateway on-link, and the travel router's page outside the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub route: DefaultRoute,
    /// Addresses that keep the original route (the relays).
    pub bypass: Vec<Ipv4Addr>,
    /// The local network's subnets (the on-link routes of the default route's interface).
    pub subnets: Vec<(Ipv4Addr, u8)>,
    pub allow_local: bool,
    /// satmux.router, when it is a private address.
    pub router_page: Option<Ipv4Addr>,
}

impl Outside {
    /// Host routes as (destination, next hop); the next hop is this PC's own address for on-link.
    /// Each destination once.
    pub fn host_routes(&self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        let r = self.route;
        let mut out: Vec<(Ipv4Addr, Ipv4Addr)> = vec![];
        let mut add = |d: Ipv4Addr, nh: Ipv4Addr| {
            if !out.iter().any(|(x, _)| *x == d) {
                out.push((d, nh));
            }
        };
        for b in &self.bypass {
            add(*b, r.gateway);
        }
        if !self.allow_local {
            // the subnets go into the adapter: the gateway itself stays on-link
            add(r.gateway, r.local);
        }
        if let Some(p) = self.router_page {
            let on_link = p == r.gateway || self.subnets.iter().any(|s| contains(*s, p));
            add(p, if on_link { r.local } else { r.gateway });
        }
        out
    }

    /// Allow Local Network Access off: each local subnet into the adapter as two halves (more
    /// specific than its on-link route).
    pub fn adapter_routes(&self) -> Vec<(Ipv4Addr, u8)> {
        if self.allow_local {
            vec![]
        } else {
            halves(&self.subnets)
        }
    }

    /// The commands that put these routes in place. The host routes come first, so the relays
    /// never loop into the adapter.
    pub fn up(&self, ifindex: u32) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = self
            .host_routes()
            .iter()
            .map(|(d, nh)| {
                strings(&[
                    "route",
                    "add",
                    &d.to_string(),
                    "mask",
                    "255.255.255.255",
                    &nh.to_string(),
                    "metric",
                    "1",
                ])
            })
            .collect();
        for (net, len) in self.adapter_routes() {
            out.push(strings(&[
                "netsh",
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("{net}/{len}"),
                &format!("interface={ifindex}"),
                "metric=1",
                "store=active",
            ]));
        }
        out
    }

    /// What [`Outside::up`] added, each by its own next hop (nothing else to the same address goes).
    pub fn down(&self, ifindex: u32) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = self
            .host_routes()
            .iter()
            .map(|(d, nh)| {
                strings(&[
                    "route",
                    "delete",
                    &d.to_string(),
                    "mask",
                    "255.255.255.255",
                    &nh.to_string(),
                ])
            })
            .collect();
        for (net, len) in self.adapter_routes() {
            out.push(strings(&[
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                &format!("{net}/{len}"),
                &format!("interface={ifindex}"),
            ]));
        }
        out
    }
}

/// From the routes of `old` to those of `new`: nothing when they are the same (unless `force`,
/// after the network went away and Windows may have dropped them), else every old route out
/// before any new one goes in, so no address ever has two routes.
pub fn reroute(old: &Outside, new: &Outside, ifindex: u32, force: bool) -> Vec<Vec<String>> {
    if old == new && !force {
        return vec![];
    }
    let mut out = old.down(ifindex);
    out.extend(new.up(ifindex));
    out
}

// MARK: When to reconnect

/// What the app does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The routes outside the adapter for this default route (`force`: set again even if the same).
    Reroute { route: DefaultRoute, force: bool },
    /// Every carrier closes and dials again at once.
    Redial,
    /// The VPNs on this PC start again (directly first, through the new gateway).
    RestartVpns,
    /// The carriers are back: the server VPNs get their choice again (`/vpn/select`).
    Reselect,
    /// Nothing came back: connect from the start (the network check, Can't Connect).
    StartOver,
}

/// Follows sleep and the default route while connected.
#[derive(Debug, Clone)]
pub struct Watch {
    /// The default route the routes outside the adapter are set for.
    route: DefaultRoute,
    /// The default route went away (no network); it may come back as the same one.
    lost: bool,
    /// Reconnecting since.
    since: Option<Instant>,
}

impl Watch {
    pub fn new(route: DefaultRoute) -> Self {
        Self {
            route,
            lost: false,
            since: None,
        }
    }

    pub fn route(&self) -> DefaultRoute {
        self.route
    }

    /// No network now.
    pub fn lost(&self) -> bool {
        self.lost
    }

    /// The tray shows Reconnecting… meanwhile.
    pub fn reconnecting(&self) -> bool {
        self.since.is_some() || self.lost
    }

    /// The PC woke after `slept`. A long sleep, or no carrier left: dial again. A second wake
    /// message while reconnecting changes nothing.
    pub fn resumed(&mut self, now: Instant, slept: Duration, ready: u64) -> Vec<Step> {
        if self.since.is_some() || (slept <= LONG_SLEEP && ready > 0) {
            return vec![];
        }
        self.since = Some(now);
        vec![Step::Redial, Step::RestartVpns]
    }

    /// The default route now (`None`: no network).
    pub fn route_seen(&mut self, now: Instant, seen: Option<DefaultRoute>) -> Vec<Step> {
        let Some(r) = seen else {
            self.lost = true;
            return vec![];
        };
        if r == self.route && !self.lost {
            return vec![];
        }
        let force = r == self.route;
        self.route = r;
        self.lost = false;
        self.since = Some(now);
        vec![
            Step::Reroute { route: r, force },
            Step::Redial,
            Step::RestartVpns,
        ]
    }

    /// Every second, with the carriers ready now.
    pub fn tick(&mut self, now: Instant, ready: u64) -> Vec<Step> {
        let Some(s) = self.since else {
            return vec![];
        };
        let waited = now.saturating_duration_since(s);
        if ready > 0 && waited >= SETTLE {
            self.since = None;
            return vec![Step::Reselect];
        }
        // without a network, wait for one
        if ready == 0 && waited > GIVE_UP && !self.lost {
            self.since = None;
            return vec![Step::StartOver];
        }
        vec![]
    }
}

// MARK: The travel router's page

/// satmux.router's private IPv4 address; a public answer isn't the travel router.
pub fn router_page_address(addrs: impl IntoIterator<Item = IpAddr>) -> Option<Ipv4Addr> {
    addrs.into_iter().find_map(|a| match a {
        IpAddr::V4(v) if v.is_private() => Some(v),
        _ => None,
    })
}

/// satmux.router through this PC's resolver (before the tunnel takes the DNS).
pub fn resolve_router_page() -> Option<Ipv4Addr> {
    let addrs = (ROUTER_PAGE, 80).to_socket_addrs().ok()?;
    router_page_address(addrs.map(|s| s.ip()))
}

/// A DNS query for `name`'s IPv4 address.
pub fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, 1 question
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // A, IN
    q
}

/// Past a name at `i` (labels or a pointer).
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *b.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += len + 1;
    }
}

/// The IPv4 addresses in an answer to [`dns_query`] with this `id`.
pub fn dns_answer(id: u16, b: &[u8]) -> Vec<Ipv4Addr> {
    let parse = || -> Option<Vec<Ipv4Addr>> {
        if b.len() < 12 || b[0..2] != id.to_be_bytes() || b[2] & 0x80 == 0 || b[3] & 0x0f != 0 {
            return None;
        }
        let qd = u16::from_be_bytes([b[4], b[5]]);
        let an = u16::from_be_bytes([b[6], b[7]]);
        let mut i = 12;
        for _ in 0..qd {
            i = skip_name(b, i)? + 4;
        }
        let mut out = vec![];
        for _ in 0..an {
            i = skip_name(b, i)?;
            let h = b.get(i..i + 10)?;
            let (ty, class) = (
                u16::from_be_bytes([h[0], h[1]]),
                u16::from_be_bytes([h[2], h[3]]),
            );
            let len = u16::from_be_bytes([h[8], h[9]]) as usize;
            let data = b.get(i + 10..i + 10 + len)?;
            if ty == 1 && class == 1 && len == 4 {
                out.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            i += 10 + len;
        }
        Some(out)
    };
    parse().unwrap_or_default()
}

/// satmux.router asked of the gateway itself (the travel router answers for it), for a new
/// network while connected: the PC's resolver is the tunnel's then. The gateway is reachable
/// outside the tunnel (on-link, or the local network stays direct).
pub fn ask_gateway(gateway: Ipv4Addr) -> Option<Ipv4Addr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).ok()?;
    let id = u16::from_be_bytes(id);
    let to = SocketAddr::from((gateway, 53));
    s.send_to(&dns_query(id, ROUTER_PAGE), to).ok()?;
    let mut buf = [0u8; 512];
    loop {
        let (n, from) = s.recv_from(&mut buf).ok()?;
        if from == to {
            return router_page_address(dns_answer(id, &buf[..n]).into_iter().map(IpAddr::V4));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(gw: [u8; 4], local: [u8; 4]) -> DefaultRoute {
        DefaultRoute {
            gateway: Ipv4Addr::from(gw),
            local: Ipv4Addr::from(local),
        }
    }

    fn outside(r: DefaultRoute, subnet: (Ipv4Addr, u8), allow_local: bool) -> Outside {
        Outside {
            route: r,
            bypass: vec![
                Ipv4Addr::new(203, 0, 113, 9),
                Ipv4Addr::new(203, 0, 113, 10),
            ],
            subnets: vec![subnet],
            allow_local,
            router_page: None,
        }
    }

    fn lines(cmds: &[Vec<String>]) -> Vec<String> {
        cmds.iter().map(|c| c.join(" ")).collect()
    }

    const NET_A: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 0, 2, 0), 24);
    const NET_B: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 51, 100, 0), 24);

    #[test]
    fn routes_for_one_network() {
        let o = outside(route([192, 0, 2, 1], [192, 0, 2, 50]), NET_A, false);
        assert_eq!(
            lines(&o.up(42)),
            [
                "route add 203.0.113.9 mask 255.255.255.255 192.0.2.1 metric 1",
                "route add 203.0.113.10 mask 255.255.255.255 192.0.2.1 metric 1",
                "route add 192.0.2.1 mask 255.255.255.255 192.0.2.50 metric 1",
                "netsh interface ipv4 add route 192.0.2.0/25 interface=42 metric=1 store=active",
                "netsh interface ipv4 add route 192.0.2.128/25 interface=42 metric=1 store=active",
            ]
        );
        assert_eq!(
            lines(&o.down(42)),
            [
                "route delete 203.0.113.9 mask 255.255.255.255 192.0.2.1",
                "route delete 203.0.113.10 mask 255.255.255.255 192.0.2.1",
                "route delete 192.0.2.1 mask 255.255.255.255 192.0.2.50",
                "netsh interface ipv4 delete route 192.0.2.0/25 interface=42",
                "netsh interface ipv4 delete route 192.0.2.128/25 interface=42",
            ]
        );
        // Allow Local Network Access on: only the relays
        let on = outside(route([192, 0, 2, 1], [192, 0, 2, 50]), NET_A, true);
        assert_eq!(on.up(42).len(), 2);
        assert!(on.adapter_routes().is_empty());
    }

    #[test]
    fn a_new_gateway_moves_every_route() {
        let a = outside(route([192, 0, 2, 1], [192, 0, 2, 50]), NET_A, false);
        let b = outside(route([198, 51, 100, 1], [198, 51, 100, 20]), NET_B, false);
        let l = lines(&reroute(&a, &b, 42, false));
        // all of the old network's routes go before any of the new one's
        let last_delete = l.iter().rposition(|x| x.contains(" delete ")).unwrap();
        let first_add = l.iter().position(|x| x.contains(" add ")).unwrap();
        assert!(last_delete < first_add);
        assert!(l.contains(&"route delete 203.0.113.9 mask 255.255.255.255 192.0.2.1".into()));
        assert!(
            l.contains(&"route add 203.0.113.9 mask 255.255.255.255 198.51.100.1 metric 1".into())
        );
        // Allow Local Network Access off still holds on the new network, and the old LAN is free
        assert!(l.contains(
            &"route add 198.51.100.1 mask 255.255.255.255 198.51.100.20 metric 1".into()
        ));
        assert!(l.contains(
            &"netsh interface ipv4 add route 198.51.100.128/25 interface=42 metric=1 store=active"
                .into()
        ));
        assert!(l.contains(&"netsh interface ipv4 delete route 192.0.2.0/25 interface=42".into()));
        // each address gets one route
        for o in [&a, &b] {
            let mut d: Vec<_> = o.host_routes().iter().map(|(d, _)| *d).collect();
            let n = d.len();
            d.dedup();
            assert_eq!(d.len(), n);
        }
    }

    #[test]
    fn rerouting_is_idempotent() {
        let a = outside(route([192, 0, 2, 1], [192, 0, 2, 50]), NET_A, false);
        assert!(reroute(&a, &a.clone(), 42, false).is_empty());
        // back after no network: the same routes again, each out before it goes in
        let l = lines(&reroute(&a, &a, 42, true));
        assert_eq!(l.len(), 10);
        assert_eq!(l[..5], lines(&a.down(42))[..]);
        assert_eq!(l[5..], lines(&a.up(42))[..]);
    }

    #[test]
    fn the_router_page_stays_outside() {
        let r = route([192, 0, 2, 1], [192, 0, 2, 50]);
        // on the local network: on-link, also with Allow Local Network Access on
        let mut o = outside(r, NET_A, true);
        o.router_page = Some(Ipv4Addr::new(192, 0, 2, 8));
        assert_eq!(
            o.host_routes().last(),
            Some(&(Ipv4Addr::new(192, 0, 2, 8), r.local))
        );
        // the gateway itself, Allow Local Network Access off: its on-link route is there already
        let mut g = outside(r, NET_A, false);
        g.router_page = Some(r.gateway);
        assert_eq!(
            g.host_routes()
                .iter()
                .filter(|(d, _)| *d == r.gateway)
                .count(),
            1
        );
        // elsewhere (a router behind the gateway): through the gateway
        let mut far = outside(r, NET_A, false);
        far.router_page = Some(Ipv4Addr::new(198, 51, 100, 77));
        assert!(lines(&far.up(7))
            .contains(&"route add 198.51.100.77 mask 255.255.255.255 192.0.2.1 metric 1".into()));
        assert!(lines(&far.down(7))
            .contains(&"route delete 198.51.100.77 mask 255.255.255.255 192.0.2.1".into()));
        // another network: the page is asked again; a new answer moves the route
        let mut b = outside(route([198, 51, 100, 1], [198, 51, 100, 20]), NET_B, true);
        b.router_page = Some(Ipv4Addr::new(198, 51, 100, 1));
        let l = lines(&reroute(&o, &b, 42, false));
        assert!(l.contains(&"route delete 192.0.2.8 mask 255.255.255.255 192.0.2.50".into()));
        assert!(l.contains(
            &"route add 198.51.100.1 mask 255.255.255.255 198.51.100.20 metric 1".into()
        ));
    }

    #[test]
    fn router_page_only_when_private() {
        let v = |a: [u8; 4]| IpAddr::V4(Ipv4Addr::from(a));
        assert_eq!(
            router_page_address([v([192, 168, 8, 1])]),
            Some(Ipv4Addr::new(192, 168, 8, 1))
        );
        assert_eq!(
            router_page_address([v([10, 1, 2, 3])]),
            Some(Ipv4Addr::new(10, 1, 2, 3))
        );
        assert_eq!(
            router_page_address([v([172, 20, 0, 1])]),
            Some(Ipv4Addr::new(172, 20, 0, 1))
        );
        assert_eq!(router_page_address([v([203, 0, 113, 5])]), None);
        assert_eq!(
            router_page_address([IpAddr::V6("2001:db8::1".parse().unwrap())]),
            None
        );
    }

    #[test]
    fn asking_the_gateway() {
        let q = dns_query(0x1234, ROUTER_PAGE);
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..], b"\x06satmux\x06router\x00\x00\x01\x00\x01");
        // an answer: the question, then a CNAME-free A record by pointer
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1; // one answer
        a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 8, 1]);
        assert_eq!(dns_answer(0x1234, &a), [Ipv4Addr::new(192, 168, 8, 1)]);
        // another id, an error, or cut short: nothing
        assert!(dns_answer(0x1235, &a).is_empty());
        let mut err = a.clone();
        err[3] = 0x83;
        assert!(dns_answer(0x1234, &err).is_empty());
        assert!(dns_answer(0x1234, &a[..a.len() - 2]).is_empty());
        assert!(dns_answer(0x1234, &q).is_empty()); // a query, not an answer
    }

    #[test]
    fn wake_after_a_long_sleep_dials_again() {
        let t = Instant::now();
        let mut w = Watch::new(route([192, 0, 2, 1], [192, 0, 2, 50]));
        // a short nap with carriers alive: nothing
        assert!(w.resumed(t, Duration::from_secs(5), 2).is_empty());
        assert!(!w.reconnecting());
        // a long sleep
        assert_eq!(
            w.resumed(t, Duration::from_secs(600), 2),
            [Step::Redial, Step::RestartVpns]
        );
        assert!(w.reconnecting());
        // the second wake message changes nothing
        assert!(w.resumed(t, Duration::from_secs(600), 0).is_empty());
        // old carriers in the first second don't count; then the carriers are back
        assert!(w.tick(t + Duration::from_millis(200), 1).is_empty());
        assert_eq!(w.tick(t + Duration::from_secs(3), 1), [Step::Reselect]);
        assert!(!w.reconnecting());
        // a short nap that killed every carrier dials too
        assert_eq!(
            w.resumed(t, Duration::from_secs(5), 0),
            [Step::Redial, Step::RestartVpns]
        );
    }

    #[test]
    fn another_network_moves_the_routes() {
        let t = Instant::now();
        let a = route([192, 0, 2, 1], [192, 0, 2, 50]);
        let b = route([198, 51, 100, 1], [198, 51, 100, 20]);
        let mut w = Watch::new(a);
        assert!(w.route_seen(t, Some(a)).is_empty());
        assert_eq!(
            w.route_seen(t, Some(b)),
            [
                Step::Reroute {
                    route: b,
                    force: false
                },
                Step::Redial,
                Step::RestartVpns
            ]
        );
        assert_eq!(w.route(), b);
        // seen again (our own route changes notify too): nothing
        assert!(w.route_seen(t, Some(b)).is_empty());
        assert_eq!(w.tick(t + Duration::from_secs(2), 3), [Step::Reselect]);
    }

    #[test]
    fn cable_out_and_back_in() {
        let t = Instant::now();
        let a = route([192, 0, 2, 1], [192, 0, 2, 50]);
        let mut w = Watch::new(a);
        // no network: wait, however long
        assert!(w.route_seen(t, None).is_empty());
        assert!(w.reconnecting());
        assert!(w.tick(t + Duration::from_secs(300), 0).is_empty());
        // the same network back: its routes are set again (Windows drops them with the link)
        assert_eq!(
            w.route_seen(t + Duration::from_secs(300), Some(a)),
            [
                Step::Reroute {
                    route: a,
                    force: true
                },
                Step::Redial,
                Step::RestartVpns
            ]
        );
        assert!(w.route_seen(t, Some(a)).is_empty());
    }

    #[test]
    fn nothing_back_starts_over() {
        let t = Instant::now();
        let mut w = Watch::new(route([192, 0, 2, 1], [192, 0, 2, 50]));
        w.route_seen(t, Some(route([198, 51, 100, 1], [198, 51, 100, 20])));
        assert!(w.tick(t + Duration::from_secs(10), 0).is_empty());
        assert_eq!(w.tick(t + GIVE_UP + SETTLE, 0), [Step::StartOver]);
        assert!(!w.reconnecting());
        assert!(w.tick(t + GIVE_UP * 2, 0).is_empty());
    }
}
