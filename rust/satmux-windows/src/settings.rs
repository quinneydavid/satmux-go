//! What the app keeps in %APPDATA%\Satmux: the link (`link`), the settings (`settings.json`) and
//! the VPNs added on this PC (their configs, private key inside, encrypted for this Windows user).

use serde_json::{json, Value};

use crate::exits::ExitChoice;

/// A WireGuard or AmneziaWG client config (wg-quick format): what the app needs from it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireGuardConfig {
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
    /// It sets AmneziaWG fields (Jc, S1, H1...).
    pub amnezia: bool,
}

const AMNEZIA_KEYS: [&str; 16] = [
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5",
];

impl WireGuardConfig {
    /// None when the text is not a client config (no private key, no peer with a public key).
    pub fn parse(text: &str) -> Option<Self> {
        let mut c = Self::default();
        let (mut section, mut has_key, mut has_peer) = (String::new(), false, false);
        for raw in text.lines() {
            let line = raw.split(['#', ';']).next().unwrap_or("").trim();
            if line.starts_with('[') {
                section = line
                    .trim_matches(|ch| ch == '[' || ch == ']' || ch == ' ')
                    .to_lowercase();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim().to_lowercase(), v.trim());
            let list = || {
                v.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect::<Vec<_>>()
            };
            match (section.as_str(), k.as_str()) {
                ("interface", "privatekey") => has_key = !v.is_empty(),
                ("interface", "address") => c.addresses.extend(list()),
                ("interface", "dns") => c.dns.extend(list()),
                ("interface", k) if AMNEZIA_KEYS.contains(&k) => c.amnezia = true,
                ("peer", "publickey") => has_peer |= !v.is_empty(),
                ("peer", "endpoint") if c.endpoint.is_none() => c.endpoint = Some(v.to_string()),
                ("peer", "allowedips") => c.allowed_ips.extend(list()),
                _ => {}
            }
        }
        (has_key && has_peer).then_some(c)
    }

    pub fn type_name(&self) -> &'static str {
        if self.amnezia {
            "AmneziaWG"
        } else {
            "WireGuard"
        }
    }

    /// The endpoint's host.
    pub fn server(&self) -> String {
        let e = self.endpoint.as_deref().unwrap_or("");
        if let Some(rest) = e.strip_prefix('[') {
            return rest.split(']').next().unwrap_or("").to_string();
        }
        e.rsplit_once(':').map(|(h, _)| h).unwrap_or(e).to_string()
    }

    /// The IPv4 AllowedIPs.
    pub fn ipv4_allowed(&self) -> Vec<String> {
        self.allowed_ips
            .iter()
            .filter(|c| ipv4_prefix(c).is_some())
            .cloned()
            .collect()
    }

    /// AllowedIPs carry all IPv4 traffic (0.0.0.0/0, or its two halves).
    pub fn carries_everything(&self) -> bool {
        let p: Vec<(u32, u8)> = self
            .allowed_ips
            .iter()
            .filter_map(|c| ipv4_prefix(c))
            .collect();
        p.iter().any(|(_, l)| *l == 0) || (p.contains(&(0, 1)) && p.contains(&(0x8000_0000, 1)))
    }
}

/// "198.51.100.0/24" as (network, length); None when it is not an IPv4 prefix.
pub fn ipv4_prefix(text: &str) -> Option<(u32, u8)> {
    let (a, l) = text.trim().split_once('/').unwrap_or((text.trim(), "32"));
    let ip: std::net::Ipv4Addr = a.parse().ok()?;
    let l: u8 = l.parse().ok().filter(|l| *l <= 32)?;
    let mask = if l == 0 {
        0
    } else {
        u32::MAX << (32 - l as u32)
    };
    Some((u32::from(ip) & mask, l))
}

/// A VPN added on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceVpn {
    pub id: String,
    pub name: String,
    /// "WireGuard" or "AmneziaWG".
    pub kind: String,
    pub server: String,
    pub reaches: Vec<String>,
    pub full_tunnel: bool,
    pub on: bool,
}

impl DeviceVpn {
    /// From a config file: its name is the file's name ("Office.conf" is "Office").
    pub fn from_config(file_name: &str, text: &str, taken: &[String]) -> Result<Self, String> {
        let c = WireGuardConfig::parse(text).ok_or("Not a WireGuard configuration.")?;
        let stem = file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_name)
            .trim_end_matches(".conf")
            .trim();
        let name = if stem.is_empty() { "VPN" } else { stem }.to_string();
        let base: String = name
            .to_lowercase()
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
            .collect();
        let base = if base.trim_matches('-').is_empty() {
            "vpn".to_string()
        } else {
            base.trim_matches('-').to_string()
        };
        let mut id = base.clone();
        let mut n = 2;
        while taken.contains(&id) {
            id = format!("{base}-{n}");
            n += 1;
        }
        Ok(Self {
            id,
            name,
            kind: c.type_name().into(),
            server: c.server(),
            reaches: c.ipv4_allowed(),
            full_tunnel: c.carries_everything(),
            on: false,
        })
    }

    fn to_json(&self) -> Value {
        json!({"id": self.id, "name": self.name, "type": self.kind, "server": self.server,
               "reaches": self.reaches, "fullTunnel": self.full_tunnel, "on": self.on})
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            id: v["id"].as_str()?.into(),
            name: v["name"].as_str()?.into(),
            kind: v["type"].as_str().unwrap_or("WireGuard").into(),
            server: v["server"].as_str().unwrap_or("").into(),
            reaches: v["reaches"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            full_tunnel: v["fullTunnel"].as_bool().unwrap_or(false),
            on: v["on"].as_bool().unwrap_or(false),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    pub exit: ExitChoice,
    /// Printers and TVs on this network stay reachable.
    pub allow_local_network: bool,
    /// Server-run VPNs turned off on this PC (by key); the others are on.
    pub relay_vpns_off: Vec<String>,
    pub device_vpns: Vec<DeviceVpn>,
}

impl Settings {
    pub fn parse(text: &str) -> Self {
        let Ok(v) = serde_json::from_str::<Value>(text) else {
            return Self::default();
        };
        Self {
            exit: v["exit"]
                .as_str()
                .and_then(ExitChoice::parse)
                .unwrap_or_default(),
            allow_local_network: v["allowLocalNetwork"].as_bool().unwrap_or(false),
            relay_vpns_off: v["relayVPNsOff"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            device_vpns: v["vpns"]
                .as_array()
                .map(|a| a.iter().filter_map(DeviceVpn::from_json).collect())
                .unwrap_or_default(),
        }
    }

    pub fn to_text(&self) -> String {
        let v = json!({
            "exit": self.exit.raw(),
            "allowLocalNetwork": self.allow_local_network,
            "relayVPNsOff": self.relay_vpns_off,
            "vpns": self.device_vpns.iter().map(DeviceVpn::to_json).collect::<Vec<_>>(),
        });
        serde_json::to_string_pretty(&v).unwrap_or_default()
    }

    pub fn relay_vpn_on(&self, key: &str) -> bool {
        !self.relay_vpns_off.iter().any(|k| k == key)
    }

    pub fn set_relay_vpn(&mut self, key: &str, on: bool) {
        self.relay_vpns_off.retain(|k| k != key);
        if !on {
            self.relay_vpns_off.push(key.to_string());
            self.relay_vpns_off.sort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "[Interface]\nPrivateKey = aaaa\nAddress = 192.0.2.2/32, fd00::2/128\nDNS = 192.0.2.1\n\n[Peer]\nPublicKey = bbbb # comment\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/0\n";

    #[test]
    fn configs() {
        let c = WireGuardConfig::parse(CONF).unwrap();
        assert_eq!(c.server(), "vpn.example.com");
        assert!(c.carries_everything());
        assert_eq!(c.ipv4_allowed(), vec!["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(c.type_name(), "WireGuard");
        let split = CONF.replace("0.0.0.0/1, 128.0.0.0/1, ::/0", "198.51.100.0/24")
            + "[Interface]\nJc = 4\n";
        let s = WireGuardConfig::parse(&split).unwrap();
        assert!(!s.carries_everything());
        assert_eq!(s.type_name(), "AmneziaWG");
        assert!(WireGuardConfig::parse("[Interface]\nAddress = 192.0.2.2/32\n").is_none());
        let v6 = WireGuardConfig {
            endpoint: Some("[2001:db8::1]:51820".into()),
            ..Default::default()
        };
        assert_eq!(v6.server(), "2001:db8::1");
        assert_eq!(ipv4_prefix("203.0.113.7/24"), Some((0xcb00_7100, 24)));
        assert_eq!(ipv4_prefix("fd00::/8"), None);
    }

    #[test]
    fn device_vpns_get_a_name_and_a_free_id() {
        let v = DeviceVpn::from_config("C:\\Users\\me\\Office VPN.conf", CONF, &[]).unwrap();
        assert_eq!(
            (v.name.as_str(), v.id.as_str()),
            ("Office VPN", "office-vpn")
        );
        assert!(v.full_tunnel);
        let w = DeviceVpn::from_config("Office VPN.conf", CONF, &["office-vpn".into()]).unwrap();
        assert_eq!(w.id, "office-vpn-2");
        assert_eq!(
            DeviceVpn::from_config("x.conf", "hello", &[]).unwrap_err(),
            "Not a WireGuard configuration."
        );
    }

    #[test]
    fn settings_round_trip() {
        let mut s = Settings {
            exit: ExitChoice::RelayVpn("home~office".into()),
            allow_local_network: true,
            ..Default::default()
        };
        s.set_relay_vpn("home~lab", false);
        s.device_vpns
            .push(DeviceVpn::from_config("Office.conf", CONF, &[]).unwrap());
        let back = Settings::parse(&s.to_text());
        assert_eq!(back, s);
        assert!(!back.relay_vpn_on("home~lab"));
        assert!(back.relay_vpn_on("home~office"));
        assert_eq!(Settings::parse("not json"), Settings::default());
    }
}
