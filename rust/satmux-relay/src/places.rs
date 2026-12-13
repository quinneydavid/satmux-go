//! Where the relay is and where each client's traffic reaches the internet (its exit address),
//! plus the relay -> exit round trip: what a better-placed relay saves. Locations come from an
//! IP-location service (default ipinfo.io; '' turns lookups off). Only the relay's own address
//! and client exit addresses are sent to it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use tokio::net::TcpStream;

use crate::httpc;
use crate::policy::{is_global, now_s};
use crate::server::Relay;

const REFRESH_S: f64 = 6.0 * 3600.0;
const PROBE_REFRESH_S: f64 = 600.0;

fn wanted(relay: &Relay, ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(a) => relay.args.geoip_private || is_global(a),
        Err(_) => false,
    }
}

/// The network an exit address belongs to, coarse enough to name no device: /24 (IPv4) or /48.
pub fn exit_net(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => {
            let o = a.octets();
            Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
            Some(format!("{net}/48"))
        }
    }
}

fn entry_ts(e: Option<&Value>, k: &str) -> f64 {
    e.and_then(|e| e.get(k))
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
}

/// A carrier came from `ip`: refresh its location and round trip when stale.
pub fn see(relay: &Arc<Relay>, ip: &str) {
    if !wanted(relay, ip) || relay.places_pending.lock().unwrap().contains(ip) {
        return;
    }
    let (geo_stale, probe_stale) = {
        let st = relay.stats.lock().unwrap();
        let e = st.extra.get("places").and_then(|p| p.get(ip));
        let now = now_s();
        (
            !relay.args.geoip_url.is_empty() && now - entry_ts(e, "geo_ts") > REFRESH_S,
            relay.args.ground_probe && now - entry_ts(e, "probe_ts") > PROBE_REFRESH_S,
        )
    };
    if geo_stale || probe_stale {
        relay.places_pending.lock().unwrap().insert(ip.to_string());
        tokio::spawn(refresh(
            relay.clone(),
            ip.to_string(),
            geo_stale,
            probe_stale,
        ));
    }
}

async fn refresh(relay: Arc<Relay>, ip: String, geo: bool, probe: bool) {
    let mut entry: Map<String, Value> = {
        let st = relay.stats.lock().unwrap();
        st.extra
            .get("places")
            .and_then(|p| p.get(&ip))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    if geo {
        if let Some(g) = fetch_geo(&relay, &ip).await {
            entry.insert("geo".into(), g);
            entry.insert("geo_ts".into(), json!(now_s()));
        }
    }
    if probe {
        let (ms, method) = measure(&ip).await;
        entry.insert("ground_ms".into(), ms.map_or(Value::Null, |m| json!(m)));
        entry.insert("method".into(), json!(method));
        entry.insert("probe_ts".into(), json!(now_s()));
    }
    {
        let mut st = relay.stats.lock().unwrap();
        let places = st.extra.entry("places").or_insert_with(|| json!({}));
        if let Some(p) = places.as_object_mut() {
            p.insert(ip.clone(), Value::Object(entry));
            if p.len() > 500 {
                let mut by_age: Vec<(String, f64)> = p
                    .iter()
                    .map(|(k, v)| (k.clone(), entry_ts(Some(v), "probe_ts")))
                    .collect();
                by_age.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                for (k, _) in by_age.into_iter().take(100) {
                    p.remove(&k);
                }
            }
        }
    }
    relay.places_pending.lock().unwrap().remove(&ip);
}

pub async fn locate_relay(relay: Arc<Relay>) {
    if relay.args.geoip_url.is_empty() {
        return;
    }
    let stale = {
        let st = relay.stats.lock().unwrap();
        now_s()
            - st.extra
                .get("relay_ts")
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
            > REFRESH_S
    };
    if !stale {
        return;
    }
    if let Some(g) = fetch_geo(&relay, "").await {
        let mut st = relay.stats.lock().unwrap();
        st.extra.insert("relay".into(), g);
        st.extra.insert("relay_ts".into(), json!(now_s()));
    }
}

async fn fetch_geo(relay: &Relay, ip: &str) -> Option<Value> {
    let tpl = &relay.args.geoip_url;
    let url = if ip.is_empty() {
        tpl.replace("{ip}/", "").replace("{ip}", "")
    } else {
        tpl.replace("{ip}", ip)
    };
    let body = match httpc::get(&url, &relay.upstream_tls, 65536).await {
        Ok(b) => b,
        Err(e) => {
            relay.log(&format!("location lookup failed: {e}"));
            return None;
        }
    };
    let d: Value = serde_json::from_slice(&body).ok()?;
    let d = d.as_object()?;
    let mut out = Map::new();
    for k in ["ip", "city", "region", "country", "org"] {
        if let Some(v) = d.get(k) {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Null => continue,
                other => other.to_string(),
            };
            if !s.is_empty() {
                out.insert(k.into(), json!(s.chars().take(120).collect::<String>()));
            }
        }
    }
    if let Some(loc) = d.get("loc").and_then(Value::as_str) {
        let mut it = loc.split(',').map(|x| x.trim().parse::<f64>());
        if let (Some(Ok(lat)), Some(Ok(lon))) = (it.next(), it.next()) {
            out.insert(
                "loc".into(),
                json!([
                    (lat * 1000.0).round() / 1000.0,
                    (lon * 1000.0).round() / 1000.0
                ]),
            );
        }
    }
    Some(Value::Object(out))
}

/// Relay -> exit address round trip: TCP connect timing (an answer or a reset both count), else ping.
async fn measure(ip: &str) -> (Option<f64>, &'static str) {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return (None, "no answer");
    };
    let mut best: Option<f64> = None;
    for port in [443u16, 80] {
        for _ in 0..3 {
            let t0 = Instant::now();
            match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((addr, port)))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                    ) => {}
                _ => break,
            }
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            best = Some(best.map_or(ms, |b: f64| b.min(ms)));
        }
        if let Some(b) = best {
            return (Some((b * 10.0).round() / 10.0), "tcp");
        }
    }
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        tokio::process::Command::new("ping")
            .args(["-n", "-q", "-c", "3", "-W", "2", ip])
            .output(),
    )
    .await;
    if let Ok(Ok(o)) = out {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if line.contains("min/avg") {
                if let Some(v) = line
                    .split('=')
                    .nth(1)
                    .and_then(|r| r.trim().split('/').next())
                    .and_then(|x| x.parse::<f64>().ok())
                {
                    return (Some((v * 10.0).round() / 10.0), "ping");
                }
            }
        }
    }
    (None, "no answer")
}

#[cfg(test)]
mod tests {
    use super::exit_net;

    #[test]
    fn exit_net_names_the_network_not_the_address() {
        assert_eq!(exit_net("98.97.12.34").as_deref(), Some("98.97.12.0/24"));
        assert_eq!(
            exit_net("2a0d:3344:5800:1::7").as_deref(),
            Some("2a0d:3344:5800::/48")
        );
        assert_eq!(exit_net("nope"), None);
    }
}
