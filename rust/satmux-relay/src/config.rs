//! Command line: the same flags as `satmux.py server`.

use std::net::IpAddr;

#[derive(Clone, Debug)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
    v4_net: u32,
    v4_mask: u32,
    v6_net: u128,
    v6_mask: u128,
}

impl Net {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|_| format!("bad network {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().map_err(|_| format!("bad network {s}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("bad network {s}"));
        }
        let (v4_net, v4_mask, v6_net, v6_mask) = match addr {
            IpAddr::V4(n) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix as u32)
                };
                (u32::from(n) & mask, mask, 0, 0)
            }
            IpAddr::V6(n) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix as u32)
                };
                (0, 0, u128::from(n) & mask, mask)
            }
        };
        Ok(Self {
            addr,
            prefix,
            v4_net,
            v4_mask,
            v6_net,
            v6_mask,
        })
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(i)) => (u32::from(i) & self.v4_mask) == self.v4_net,
            (IpAddr::V6(_), IpAddr::V6(i)) => (u128::from(i) & self.v6_mask) == self.v6_net,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Args {
    pub host: String,
    pub port: u16,
    pub legacy_port: u16,
    pub accept_v4: bool,
    pub clock_skew: f64,
    pub admin_pubkey: String,
    pub admin_from: Vec<String>,
    pub relay_name: String,
    pub psk_hex: String,
    pub keyring: String,
    pub cert: String,
    pub key: String,
    pub state_dir: String,
    pub health_host: String,
    pub health_port: u16,
    pub handshake_timeout: f64,
    pub handshake_rate: f64,
    pub handshake_burst: f64,
    pub max_handshakes: usize,
    pub max_auth_failures: usize,
    pub ban_seconds: f64,
    pub max_carriers_per_key: usize,
    pub max_streams: usize,
    pub open_rate: f64,
    pub open_burst: f64,
    pub max_pending: usize,
    pub max_stream_up_bytes: usize,
    pub max_carrier_up_bytes: usize,
    pub stream_up_stall_secs: f64,
    pub drain_timeout_secs: f64,
    pub connect_timeout: f64,
    pub idle_timeout: f64,
    pub ping_interval: f64,
    pub allow_private: bool,
    pub allow_cidr: Vec<String>,
    pub deny_cidr: Vec<String>,
    pub deny_port: Vec<u16>,
    pub tun: bool,
    pub tun_backend: String,
    pub tun_name: String,
    pub tun_net: String,
    pub tun_dns: String,
    pub tun_mtu: u16,
    pub tun_setup: bool,
    pub tun_queue_bytes: usize,
    pub tun_session_linger: f64,
    pub stats_file: String,
    pub rtt_probe_interval: f64,
    pub initcwnd: u32,
    pub stats_on_tunnel: bool,
    pub geoip_url: String,
    pub geoip_private: bool,
    pub ground_probe: bool,
    pub vpn_backend: String,
    pub vpn_wireguard_go: String,
    pub vpn_amneziawg_go: String,
    pub vpn_openvpn: String,
    pub verbose: bool,
}

impl Default for Args {
    fn default() -> Self {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        Self {
            host: "0.0.0.0".into(),
            port: 8444,
            legacy_port: 0,
            accept_v4: true,
            clock_skew: 300.0,
            admin_pubkey: String::new(),
            admin_from: vec![],
            relay_name: String::new(),
            psk_hex: String::new(),
            keyring: env("SATMUX_KEYRING"),
            cert: env("SATMUX_CERT"),
            key: env("SATMUX_KEY"),
            state_dir: env("SATMUX_STATE_DIR"),
            health_host: "127.0.0.1".into(),
            health_port: 0,
            handshake_timeout: 10.0,
            handshake_rate: 5.0,
            handshake_burst: 60.0,
            max_handshakes: 256,
            max_auth_failures: 10,
            ban_seconds: 3600.0,
            max_carriers_per_key: 64,
            max_streams: 512,
            open_rate: 100.0,
            open_burst: 400.0,
            max_pending: 524288,
            max_stream_up_bytes: 4 * 1024 * 1024,
            max_carrier_up_bytes: 32 * 1024 * 1024,
            stream_up_stall_secs: 30.0,
            drain_timeout_secs: 2.0,
            connect_timeout: 8.0,
            idle_timeout: 75.0,
            ping_interval: 15.0,
            allow_private: false,
            allow_cidr: vec![],
            deny_cidr: vec![],
            deny_port: vec![],
            tun: false,
            tun_backend: "tun".into(),
            tun_name: "satmux0".into(),
            tun_net: "10.77.0.0/24".into(),
            tun_dns: "1.1.1.1,9.9.9.9".into(),
            tun_mtu: 1380,
            tun_setup: true,
            tun_queue_bytes: 262144,
            tun_session_linger: 180.0,
            stats_file: String::new(),
            rtt_probe_interval: 30.0,
            initcwnd: 64,
            stats_on_tunnel: true,
            geoip_url: "https://ipinfo.io/{ip}/json".into(),
            geoip_private: false,
            ground_probe: true,
            vpn_backend: "wg".into(),
            vpn_wireguard_go: "wireguard-go".into(),
            vpn_amneziawg_go: "amneziawg-go".into(),
            vpn_openvpn: "openvpn".into(),
            verbose: false,
        }
    }
}

pub const USAGE: &str =
    "usage: satmux-relay [server] [--host H] [--port N] [--keyring FILE] [--cert PEM] \
[--key PEM] [--state-dir DIR] [--health-port N] [--tun] ... (the flags of `satmux.py server`)";

fn num<T: std::str::FromStr>(flag: &str, v: &str) -> Result<T, String> {
    v.parse::<T>()
        .map_err(|_| format!("{flag}: not a number: {v}"))
}

pub fn parse<I: IntoIterator<Item = String>>(argv: I) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = argv.into_iter().peekable();
    if it.peek().map(String::as_str) == Some("server") {
        it.next();
    }
    while let Some(raw) = it.next() {
        let (flag, inline) = match raw.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (raw.clone(), None),
        };
        let mut val = || -> Result<String, String> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => it.next().ok_or_else(|| format!("{flag} needs a value")),
            }
        };
        match flag.as_str() {
            "--host" => a.host = val()?,
            "--port" => a.port = num(&flag, &val()?)?,
            "--legacy-port" => a.legacy_port = num(&flag, &val()?)?,
            "--no-v4" => a.accept_v4 = false,
            "--clock-skew" => a.clock_skew = num(&flag, &val()?)?,
            "--admin-pubkey" => a.admin_pubkey = val()?,
            "--admin-from" => a.admin_from.push(val()?),
            "--relay-name" => a.relay_name = val()?,
            "--psk-hex" => a.psk_hex = val()?,
            "--keyring" => a.keyring = val()?,
            "--cert" => a.cert = val()?,
            "--key" => a.key = val()?,
            "--state-dir" => a.state_dir = val()?,
            "--health-host" => a.health_host = val()?,
            "--health-port" => a.health_port = num(&flag, &val()?)?,
            "--handshake-timeout" => a.handshake_timeout = num(&flag, &val()?)?,
            "--handshake-rate" => a.handshake_rate = num(&flag, &val()?)?,
            "--handshake-burst" => a.handshake_burst = num(&flag, &val()?)?,
            "--max-handshakes" => a.max_handshakes = num(&flag, &val()?)?,
            "--max-auth-failures" => a.max_auth_failures = num(&flag, &val()?)?,
            "--ban-seconds" => a.ban_seconds = num(&flag, &val()?)?,
            "--max-carriers-per-key" => a.max_carriers_per_key = num(&flag, &val()?)?,
            "--max-streams" => a.max_streams = num(&flag, &val()?)?,
            "--open-rate" => a.open_rate = num(&flag, &val()?)?,
            "--open-burst" => a.open_burst = num(&flag, &val()?)?,
            "--max-pending" => a.max_pending = num(&flag, &val()?)?,
            "--max-carrier-up-bytes" => a.max_carrier_up_bytes = num(&flag, &val()?)?,
            "--connect-timeout" => a.connect_timeout = num(&flag, &val()?)?,
            "--idle-timeout" => a.idle_timeout = num(&flag, &val()?)?,
            "--ping-interval" => a.ping_interval = num(&flag, &val()?)?,
            "--allow-private" => a.allow_private = true,
            "--allow-cidr" => a.allow_cidr.push(val()?),
            "--deny-cidr" => a.deny_cidr.push(val()?),
            "--deny-port" => a.deny_port.push(num(&flag, &val()?)?),
            "--tun" => a.tun = true,
            "--tun-backend" => {
                a.tun_backend = val()?;
                if !matches!(a.tun_backend.as_str(), "tun" | "loopback") {
                    return Err("--tun-backend: tun or loopback".into());
                }
            }
            "--tun-name" => a.tun_name = val()?,
            "--tun-net" => a.tun_net = val()?,
            "--tun-dns" => a.tun_dns = val()?,
            "--tun-mtu" => a.tun_mtu = num(&flag, &val()?)?,
            "--tun-setup" => a.tun_setup = true,
            "--no-tun-setup" => a.tun_setup = false,
            "--tun-queue-bytes" => a.tun_queue_bytes = num(&flag, &val()?)?,
            "--tun-session-linger" => a.tun_session_linger = num(&flag, &val()?)?,
            "--stats-file" => a.stats_file = val()?,
            "--rtt-probe-interval" => a.rtt_probe_interval = num(&flag, &val()?)?,
            "--initcwnd" => a.initcwnd = num(&flag, &val()?)?,
            "--stats-on-tunnel" => a.stats_on_tunnel = true,
            "--no-stats-on-tunnel" => a.stats_on_tunnel = false,
            "--geoip-url" => a.geoip_url = val()?,
            "--geoip-private" => a.geoip_private = true,
            "--ground-probe" => a.ground_probe = true,
            "--no-ground-probe" => a.ground_probe = false,
            "--vpn-backend" => {
                a.vpn_backend = val()?;
                if !matches!(a.vpn_backend.as_str(), "wg" | "test") {
                    return Err("--vpn-backend: wg or test".into());
                }
            }
            "--vpn-wireguard-go" => a.vpn_wireguard_go = val()?,
            "--vpn-amneziawg-go" => a.vpn_amneziawg_go = val()?,
            "--vpn-openvpn" => a.vpn_openvpn = val()?,
            "-v" | "--verbose" => a.verbose = true,
            // Pairing is a one-time step at install, done by `satmux.py pair` next to either relay
            // (deploy/ground-relay.sh install --pair); the Rust relay only answers pairing requests.
            "--pair" | "--pair-pin" | "--pair-addr" => {
                return Err(format!(
                    "{flag}: the Rust relay does not send pairing requests; run `satmux.py pair` \
                     (deploy/ground-relay.sh install --pair does)"
                ))
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }
    if a.deny_port.is_empty() {
        a.deny_port.push(25);
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Args {
        parse(args.iter().map(|s| s.to_string())).unwrap()
    }

    #[test]
    fn flags_like_python() {
        let a = p(&[
            "server",
            "--port",
            "9000",
            "--no-v4",
            "--allow-cidr",
            "127.0.0.0/8",
            "-v",
        ]);
        assert_eq!(a.port, 9000);
        assert!(!a.accept_v4 && a.verbose);
        assert_eq!(a.allow_cidr, vec!["127.0.0.0/8"]);
        assert_eq!(a.deny_port, vec![25]);
        let a = p(&["--relay-args=x", "--geoip-url", ""].map(|s| s).as_slice()[1..]);
        assert_eq!(a.geoip_url, "");
        assert!(parse(["--nope".to_string()]).is_err());
        let a = p(&["--vpn-backend", "test", "--vpn-amneziawg-go", "/opt/awg"]);
        assert_eq!(
            (a.vpn_backend.as_str(), a.vpn_amneziawg_go.as_str()),
            ("test", "/opt/awg")
        );
        assert!(parse(["--vpn-backend".to_string(), "kernel".to_string()]).is_err());
        let e = parse(["--pair".to_string(), "K7XQ@vpn.example.com".to_string()]).unwrap_err();
        assert!(e.contains("satmux.py pair"));
    }

    #[test]
    fn networks() {
        let n = Net::parse("198.51.100.0/24").unwrap();
        assert!(n.contains("198.51.100.4".parse().unwrap()));
        assert!(!n.contains("198.51.101.1".parse().unwrap()));
        assert!(Net::parse("::1").unwrap().contains("::1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0")
            .unwrap()
            .contains("8.8.8.8".parse().unwrap()));
    }
}
