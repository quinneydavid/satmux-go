//! VPNs the user's servers run (`vpn=` in the link), through the tunnel gateway of the server the
//! tunnel runs through: `GET /vpn.json` for their state, `POST /vpn/select` with this PC's choice.
//! The server keeps the choice in memory, so it is sent again after every reconnect. Same rules as
//! SatmuxKit `RelayVPNs.swift`.

use satmux_core::RelayVpn;
use serde_json::{json, Value};

/// The body of `POST /vpn/select`: `{"exit": "<id>" or null, "on": [...]}` (`exit` written as null
/// so the server turns it off).
pub fn selection_body(exit: Option<&str>, on: &[String]) -> String {
    json!({"exit": exit, "on": on}).to_string()
}

/// This PC's choice for the VPNs of one server: the exit (when it is one of that server's) and the
/// split VPNs that are on.
pub fn selection<'a>(
    vpns: &'a [RelayVpn],
    server: &str,
    exit_key: Option<&str>,
    is_on: impl Fn(&RelayVpn) -> bool,
) -> Option<(Option<&'a str>, Vec<String>)> {
    let mine: Vec<&RelayVpn> = vpns
        .iter()
        .filter(|v| v.server.eq_ignore_ascii_case(server))
        .collect();
    if mine.is_empty() {
        return None;
    }
    let exit = mine
        .iter()
        .find(|v| v.exit && Some(v.key().as_str()) == exit_key)
        .map(|v| v.id.as_str());
    let on = mine
        .iter()
        .filter(|v| !v.exit && is_on(v))
        .map(|v| v.id.clone())
        .collect();
    Some((exit, on))
}

/// Whether an answer means the server runs VPNs; None for an error worth retrying.
pub fn supported(status: Option<u16>) -> Option<bool> {
    match status? {
        200..=299 => Some(true),
        404 | 405 | 501 => Some(false),
        _ => None,
    }
}

/// One VPN in `vpn.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocVpn {
    pub id: String,
    pub label: String,
    pub exit: bool,
    pub dns: Vec<String>,
    pub domains: Vec<String>,
    /// "up", "connecting" or "error".
    pub state: String,
}

/// `vpn.json` (also the answer to `vpn/select`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Doc {
    pub vpns: Vec<DocVpn>,
    pub exit: Option<String>,
    pub on: Vec<String>,
    /// (first id, second id, range) for two chosen VPNs whose ranges overlap.
    pub overlaps: Vec<(String, String, String)>,
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

impl Doc {
    pub fn parse(text: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(text).ok()?;
        if !v.is_object() {
            return None;
        }
        let vpns = v["vpns"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        let id = x["id"].as_str()?.to_string();
                        Some(DocVpn {
                            label: x["label"].as_str().unwrap_or(&id).to_string(),
                            exit: x["exit"].as_bool().unwrap_or(false),
                            dns: strings(&x["dns"]),
                            domains: strings(&x["domains"]),
                            state: x["state"].as_str().unwrap_or("connecting").to_string(),
                            id,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let overlaps = v["overlaps"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|o| {
                        let cidr = o["cidr_b"].as_str().or(o["cidr_a"].as_str()).unwrap_or("");
                        Some((
                            o["a"].as_str()?.to_string(),
                            o["b"].as_str()?.to_string(),
                            cidr.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            vpns,
            exit: v["exit"].as_str().map(String::from),
            on: strings(&v["on"]),
            overlaps,
        })
    }

    /// "Office and Lab both use 198.51.100.0/24.", by label.
    pub fn overlap_message(&self) -> Option<String> {
        let (a, b, cidr) = self.overlaps.first()?;
        let name = |id: &str| {
            self.vpns
                .iter()
                .find(|v| v.id == id)
                .map(|v| v.label.clone())
                .unwrap_or_else(|| id.to_string())
        };
        Some(format!("{} and {} both use {cidr}.", name(a), name(b)))
    }

    /// With an exit chosen: its resolvers answer every name.
    pub fn exit_dns(&self) -> Vec<String> {
        self.vpns
            .iter()
            .find(|v| v.exit && Some(&v.id) == self.exit.as_ref())
            .map(|v| v.dns.clone())
            .unwrap_or_default()
    }

    /// (domains, resolvers) for each chosen split VPN that has both.
    pub fn dns_rules(&self) -> Vec<(Vec<String>, Vec<String>)> {
        self.vpns
            .iter()
            .filter(|v| self.on.contains(&v.id) && !v.exit)
            .filter(|v| !v.domains.is_empty() && !v.dns.is_empty())
            .map(|v| (v.domains.clone(), v.dns.clone()))
            .collect()
    }
}

/// The Name Resolution Policy commands for the split VPNs' domains: the old Satmux rules out, then
/// one rule per domain (the name itself and everything under it).
pub fn nrpt_commands(rules: &[(Vec<String>, Vec<String>)]) -> Vec<Vec<String>> {
    let ps = |script: String| {
        vec![
            "powershell".to_string(),
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            script,
        ]
    };
    let mut out = vec![ps(
        "Get-DnsClientNrptRule | Where-Object Comment -eq 'Satmux' | Remove-DnsClientNrptRule -Force"
            .into(),
    )];
    let safe = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c))
            && !s.is_empty()
    };
    for (domains, servers) in rules {
        let servers: Vec<&String> = servers.iter().filter(|s| safe(s)).collect();
        if servers.is_empty() {
            continue;
        }
        let list = servers
            .iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        for d in domains {
            let d = d.trim().trim_matches('.').to_lowercase();
            if !safe(&d) {
                continue;
            }
            out.push(ps(format!(
                "Add-DnsClientNrptRule -Namespace '{d}','.{d}' -NameServers {list} -Comment 'Satmux'"
            )));
        }
    }
    out
}

/// "Connected", "Connecting…", "Not Reachable" from the server; "Unavailable" when it doesn't run
/// VPNs; otherwise "On" or "Off".
pub fn status_text(
    supported: Option<bool>,
    chosen: bool,
    connected: bool,
    state: Option<&str>,
) -> &'static str {
    if supported == Some(false) {
        return "Unavailable";
    }
    match (chosen, connected, state) {
        (true, true, Some("up")) => "Connected",
        (true, true, Some("error")) => "Not Reachable",
        (true, true, Some(_)) => "Connecting…",
        (true, _, _) => "On",
        _ => "Off",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn(server: &str, id: &str, exit: bool) -> RelayVpn {
        RelayVpn {
            server: server.into(),
            id: id.into(),
            label: id.to_uppercase(),
            exit,
            cidrs: vec![],
        }
    }

    #[test]
    fn selection_for_the_connected_server_only() {
        let vpns = [
            vpn("home", "office", false),
            vpn("home", "lab", false),
            vpn("home", "full", true),
            vpn("parents", "pvpn", false),
        ];
        let (exit, on) = selection(&vpns, "HOME", Some("home~full"), |v| v.id != "lab").unwrap();
        assert_eq!(exit, Some("full"));
        assert_eq!(on, vec!["office"]);
        assert_eq!(
            selection_body(exit, &on),
            r#"{"exit":"full","on":["office"]}"#
        );
        // another server's exit is not this one's
        let (exit, _) = selection(&vpns, "home", Some("parents~pvpn"), |_| true).unwrap();
        assert_eq!(selection_body(exit, &[]), r#"{"exit":null,"on":[]}"#);
        assert!(selection(&vpns, "elsewhere", None, |_| true).is_none());
    }

    #[test]
    fn answers_and_status() {
        assert_eq!(supported(Some(200)), Some(true));
        assert_eq!(supported(Some(404)), Some(false));
        assert_eq!(supported(Some(503)), None);
        assert_eq!(supported(None), None);
        assert_eq!(
            status_text(Some(false), true, true, Some("up")),
            "Unavailable"
        );
        assert_eq!(status_text(Some(true), true, true, Some("up")), "Connected");
        assert_eq!(
            status_text(None, true, true, Some("error")),
            "Not Reachable"
        );
        assert_eq!(
            status_text(None, true, true, Some("connecting")),
            "Connecting…"
        );
        assert_eq!(status_text(None, true, false, Some("up")), "On");
        assert_eq!(status_text(None, false, true, None), "Off");
    }

    #[test]
    fn the_document() {
        let d = Doc::parse(
            r#"{"vpns":[{"id":"office","label":"Office","cidrs":["198.51.100.0/25"],"dns":["198.51.100.53"],"domains":["corp.example.com"],"state":"up"},
                {"id":"lab","dns":["203.0.113.53"],"domains":["lab.example"]},
                {"id":"full","label":"Full","exit":true,"dns":["192.0.2.53"]}],
               "exit":"full","on":["office"],
               "overlaps":[{"a":"office","b":"lab","cidr_a":"198.51.100.0/24","cidr_b":"198.51.100.0/25"}]}"#,
        )
        .unwrap();
        assert_eq!(d.vpns[1].label, "lab");
        assert_eq!(d.vpns[1].state, "connecting");
        assert_eq!(d.exit_dns(), vec!["192.0.2.53"]);
        assert_eq!(
            d.dns_rules(),
            vec![(
                vec!["corp.example.com".to_string()],
                vec!["198.51.100.53".to_string()]
            )]
        );
        assert_eq!(
            d.overlap_message().unwrap(),
            "Office and lab both use 198.51.100.0/25."
        );
        assert!(Doc::parse("[]").is_none());
        let cmds = nrpt_commands(&d.dns_rules());
        assert_eq!(cmds.len(), 2);
        assert!(cmds[1][4].contains(
            "-Namespace 'corp.example.com','.corp.example.com' -NameServers '198.51.100.53'"
        ));
        // nothing that could break out of the quotes
        let bad = nrpt_commands(&[(vec!["a';calc;'".into()], vec!["192.0.2.1".into()])]);
        assert_eq!(bad.len(), 1);
    }
}
