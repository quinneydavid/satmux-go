//! `satmux://<psk hex>@<host>:<port>?pin=<hex>&name=&proto=5&alt=993,443&kd=1&relay=<host:port~pin>`
//!
//! `srv=<name>:<port>~<pin>~<label>` (repeatable): a server the user runs besides the home relay.
//! `vpn=<server>~<id>~<label>~<exit 0|1>~<cidrs>` (repeatable): a VPN one of the user's servers runs.
//! Their parts are percent-encoded; malformed `srv` and `vpn` values are skipped.

use std::fmt;

use crate::handshake::relay_key;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEntry {
    pub host: String,
    pub port: u16,
    pub pin: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub host: String,
    pub port: u16,
    pub psk: Vec<u8>,
    pub pin: [u8; 32],
    pub name: String,
    pub proto: u8,
    pub alt_ports: Vec<u16>,
    /// `psk` is a device key; each relay's key is `relay_key(psk, relay host)`.
    pub kd: bool,
    pub relays: Vec<RelayEntry>,
    /// Servers the user runs besides the home relay (`srv=`).
    pub servers: Vec<OwnServer>,
    /// VPNs the user's servers run (`vpn=`).
    pub vpns: Vec<RelayVpn>,
}

/// A server the user runs besides the home relay. Its key is derived for its name like a region's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnServer {
    pub name: String,
    pub port: u16,
    pub pin: [u8; 32],
    /// What people call it ("Parents' House"); the name when the profile gives none.
    pub label: String,
}

impl OwnServer {
    /// From the raw (still percent-encoded) value; None when malformed.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.splitn(3, '~');
        let (where_, pin_hex) = (parts.next()?, parts.next()?);
        let label = parts.next().map(percent_decode).unwrap_or_default();
        let (hostpart, port_s) = where_.rsplit_once(':')?;
        let name = hostpart
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(hostpart);
        let (port, pin) = (port_of(port_s)?, pin32(pin_hex)?);
        if name.is_empty() {
            return None;
        }
        let label = label.trim();
        Some(Self {
            name: name.to_string(),
            port,
            pin,
            label: if label.is_empty() { name } else { label }.to_string(),
        })
    }
}

/// A VPN one of the user's servers runs, chosen through that server's tunnel gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayVpn {
    /// The server that runs it (its name, as in `srv=`, or the home relay's host).
    pub server: String,
    pub id: String,
    pub label: String,
    /// It carries everything: it can be the exit.
    pub exit: bool,
    pub cidrs: Vec<String>,
}

impl RelayVpn {
    /// From the raw (still percent-encoded) value; None when malformed. A label may hold "~", so
    /// the server and id come from the front, the exit flag and CIDRs from the back.
    pub fn parse(raw: &str) -> Option<Self> {
        let parts: Vec<String> = raw.split('~').map(percent_decode).collect();
        let n = parts.len();
        if n < 5 || parts[0].is_empty() || parts[1].is_empty() {
            return None;
        }
        let flag = parts[n - 2].as_str();
        if flag != "0" && flag != "1" {
            return None;
        }
        let cidrs: Vec<String> = parts[n - 1]
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect();
        let label = parts[2..n - 2].join("~");
        let everything = cidrs.iter().any(|c| c == "0.0.0.0/0" || c == "::/0");
        Some(Self {
            server: parts[0].clone(),
            id: parts[1].clone(),
            label: if label.is_empty() {
                parts[1].clone()
            } else {
                label
            },
            exit: flag == "1" || everything,
            cidrs,
        })
    }

    /// "<server>~<id>": how the apps refer to it.
    pub fn key(&self) -> String {
        format!("{}~{}", self.server, self.id)
    }
}

/// `%XX` and `+` decoded; an invalid escape stays as it is.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = || std::str::from_utf8(b.get(i + 1..i + 3)?).ok();
        match (b[i], hex().and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 2;
            }
            (b'+', _) => out.push(b' '),
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One relay to try, with the key to use there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub pin: [u8; 32],
    pub psk: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError(msg.into()))
}

fn pin32(hex_text: &str) -> Option<[u8; 32]> {
    hex::decode(hex_text).ok()?.try_into().ok()
}

fn port_of(text: &str) -> Option<u16> {
    text.parse::<u16>().ok().filter(|p| *p > 0)
}

fn parse_relay(value: &str) -> Result<RelayEntry, ProfileError> {
    let bad = || ProfileError(format!("bad relay entry {value:?}: need host:port~pin"));
    let (where_, pin_hex) = value.rsplit_once('~').ok_or_else(bad)?;
    let (hostpart, port_s) = where_.rsplit_once(':').ok_or_else(bad)?;
    let host = hostpart
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(hostpart);
    match (pin32(pin_hex), port_of(port_s)) {
        (Some(pin), Some(port)) if !host.is_empty() => Ok(RelayEntry {
            host: host.to_string(),
            port,
            pin,
        }),
        _ => Err(bad()),
    }
}

impl Profile {
    pub fn parse(uri: &str) -> Result<Self, ProfileError> {
        let u = url::Url::parse(uri.trim())
            .map_err(|e| ProfileError(format!("not a satmux:// profile: {e}")))?;
        if u.scheme() != "satmux" {
            return err("not a satmux:// profile");
        }
        let host = match u.host_str() {
            Some(h) if !h.is_empty() => h
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_lowercase(),
            _ => return err("profile needs a host"),
        };
        let pairs: Vec<(String, String)> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let get = |k: &str| {
            pairs
                .iter()
                .rev()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        let psk = hex::decode(u.username()).unwrap_or_default();
        let pin = get("pin").and_then(pin32);
        let (psk, pin) = match (psk, pin) {
            (psk, Some(pin)) if psk.len() >= 16 => (psk, pin),
            _ => return err("profile needs a psk (>=16 bytes hex), host and a 32-byte pin"),
        };
        let proto = match get("proto").filter(|s| !s.is_empty()) {
            None => 4,
            Some(s) => match s.parse::<u8>() {
                Ok(p @ (4 | 5)) => p,
                _ => return err(format!("unsupported profile proto {s}")),
            },
        };
        let mut alt_ports = Vec::new();
        for x in get("alt")
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
        {
            alt_ports.push(port_of(x).ok_or_else(|| ProfileError("bad alt port".into()))?);
        }
        let relays = pairs
            .iter()
            .filter(|(k, _)| k == "relay")
            .map(|(_, v)| parse_relay(v))
            .collect::<Result<Vec<_>, _>>()?;
        // srv= and vpn= split their raw value before decoding (a label may hold an encoded "~")
        let raw = |k: &str| -> Vec<String> {
            u.query()
                .unwrap_or("")
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .filter(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
                .collect()
        };
        let servers = raw("srv")
            .iter()
            .filter_map(|v| OwnServer::parse(v))
            .collect();
        let vpns = raw("vpn")
            .iter()
            .filter_map(|v| RelayVpn::parse(v))
            .collect();
        Ok(Self {
            host,
            port: u.port().unwrap_or(8444),
            psk,
            pin,
            name: get("name").unwrap_or("").to_string(),
            proto,
            alt_ports,
            kd: get("kd") == Some("1"),
            relays,
            servers,
            vpns,
        })
    }

    /// The home relay and the user's other servers (not Satmux regions), lower-cased.
    pub fn own_hosts(&self) -> Vec<String> {
        std::iter::once(self.host.to_lowercase())
            .chain(self.servers.iter().map(|s| s.name.to_lowercase()))
            .collect()
    }

    /// Every relay of the profile, each with the key to use there: its own relay first, then the
    /// Satmux regions, then the user's other servers.
    pub fn endpoints(&self) -> Vec<Endpoint> {
        std::iter::once(RelayEntry {
            host: self.host.clone(),
            port: self.port,
            pin: self.pin,
        })
        .chain(self.relays.iter().cloned())
        .chain(self.servers.iter().map(|s| RelayEntry {
            host: s.name.clone(),
            port: s.port,
            pin: s.pin,
        }))
        .map(|r| {
            let psk = if self.kd {
                relay_key(&self.psk, &r.host).to_vec()
            } else {
                self.psk.clone()
            };
            Endpoint {
                host: r.host,
                port: r.port,
                pin: r.pin,
                psk,
            }
        })
        .collect()
    }

    /// The ports to try on a relay: its own port, then the profile's alternates.
    pub fn ports(&self, port: u16) -> Vec<u16> {
        let mut out = vec![port];
        out.extend(self.alt_ports.iter().copied().filter(|p| *p != port));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    const PSK: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn parses_everything() {
        let uri = format!("satmux://{PSK}@Relay.Example.com:8444?pin={PIN}&name=Home%20Relay&proto=5&alt=993,443&kd=1&relay=[2001:db8::1]:443~{PIN}&relay=nl.example.com:8444~{PIN}");
        let p = Profile::parse(&uri).unwrap();
        assert_eq!(p.host, "relay.example.com");
        assert_eq!((p.port, p.proto, p.kd), (8444, 5, true));
        assert_eq!(p.name, "Home Relay");
        assert_eq!(p.alt_ports, vec![993, 443]);
        assert_eq!(p.relays[0].host, "2001:db8::1");
        assert_eq!(p.relays[1].port, 8444);
        let eps = p.endpoints();
        assert_eq!(eps.len(), 3);
        assert_eq!(eps[0].psk, relay_key(&p.psk, "relay.example.com").to_vec());
        assert_ne!(eps[0].psk, eps[2].psk);
        assert_eq!(p.ports(443), vec![443, 993]);
    }

    #[test]
    fn own_servers_and_their_vpns() {
        let uri = format!(
            "satmux://{PSK}@home.example.com?pin={PIN}&kd=1\
             &srv=parents.example.net:8444~{PIN}~Parents%E2%80%99%20House\
             &srv=[2001:db8::2]:443~{PIN}\
             &srv=bad.example.net~{PIN}\
             &vpn=home.example.com~office~Office%7EHQ~0~198.51.100.0/24,%20192.0.2.0/24\
             &vpn=parents.example.net~pvpn~~0~0.0.0.0/0\
             &vpn=home.example.com~x~Bad~2~203.0.113.0/24\
             &vpn=home.example.com~short~1~"
        );
        let p = Profile::parse(&uri).unwrap();
        assert_eq!(p.servers.len(), 2);
        assert_eq!(p.servers[0].name, "parents.example.net");
        assert_eq!(p.servers[0].label, "Parents\u{2019} House");
        assert_eq!(p.servers[1].name, "2001:db8::2");
        assert_eq!(p.servers[1].label, "2001:db8::2");
        assert_eq!(p.vpns.len(), 2);
        let office = &p.vpns[0];
        assert_eq!(office.label, "Office~HQ");
        assert_eq!(office.cidrs, vec!["198.51.100.0/24", "192.0.2.0/24"]);
        assert!(!office.exit);
        assert_eq!(office.key(), "home.example.com~office");
        // an empty label is the id; 0.0.0.0/0 makes it an exit whatever the flag says
        assert_eq!((p.vpns[1].label.as_str(), p.vpns[1].exit), ("pvpn", true));
        // servers come last, with their own derived key
        let eps = p.endpoints();
        assert_eq!(eps.len(), 3);
        assert_eq!(eps[1].host, "parents.example.net");
        assert_eq!(
            eps[1].psk,
            relay_key(&p.psk, "parents.example.net").to_vec()
        );
        assert_eq!(
            p.own_hosts(),
            vec!["home.example.com", "parents.example.net", "2001:db8::2"]
        );
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("a+b%7e"), "a b~");
    }

    #[test]
    fn defaults_and_refusals() {
        let p = Profile::parse(&format!("satmux://{PSK}@relay.example.com?pin={PIN}")).unwrap();
        assert_eq!((p.port, p.proto, p.kd), (8444, 4, false));
        assert_eq!(p.endpoints()[0].psk, p.psk);
        assert!(Profile::parse(&format!("https://{PSK}@relay.example.com?pin={PIN}")).is_err());
        assert!(Profile::parse(&format!("satmux://00@relay.example.com?pin={PIN}")).is_err());
        assert!(Profile::parse(&format!("satmux://{PSK}@relay.example.com?pin=00")).is_err());
        assert!(Profile::parse(&format!(
            "satmux://{PSK}@relay.example.com?pin={PIN}&proto=3"
        ))
        .is_err());
        assert!(
            Profile::parse(&format!("satmux://{PSK}@relay.example.com?pin={PIN}&alt=0")).is_err()
        );
        assert!(Profile::parse(&format!(
            "satmux://{PSK}@relay.example.com?pin={PIN}&relay=nope"
        ))
        .is_err());
    }
}
