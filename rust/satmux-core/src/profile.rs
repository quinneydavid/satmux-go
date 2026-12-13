//! `satmux://<psk hex>@<host>:<port>?pin=<hex>&name=&proto=5&alt=993,443&kd=1&relay=<host:port~pin>`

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
        })
    }

    /// Every relay of the profile, its own relay first, each with the key to use there.
    pub fn endpoints(&self) -> Vec<Endpoint> {
        std::iter::once(RelayEntry {
            host: self.host.clone(),
            port: self.port,
            pin: self.pin,
        })
        .chain(self.relays.iter().cloned())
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
