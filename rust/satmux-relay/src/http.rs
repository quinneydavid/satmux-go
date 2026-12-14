//! The health port (/healthz, /metrics, the stats page, regions for devices), and what anyone
//! without a key sees on the carrier port: a web server's 404, or, from the admin network, the
//! signed keyring push.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::policy::{now_s, parse_keyring};
use crate::server::Relay;
use crate::stats::describe_places;
use crate::tun::Backend;
use crate::{tls, VERSION};

const STATS_HTML: &str = include_str!("stats.html");
const DECOY_BODY: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
const ADMIN_PATH: &str = "/.well-known/satmux/keyring";
const ADMIN_LABEL: &str = "satmux/keyring/1\n";
const REGIONS_LABEL: &str = "satmux/regions/1\n";
const ADMIN_MAX_BODY: usize = 65536;
const ADMIN_MAX_AGE: f64 = 600.0;
const HEALTH_COUNTERS: &[&str] = &[
    "handshakes_ok",
    "handshakes_failed",
    "handshakes_aborted",
    "carriers_idle_closed",
    "carriers_refused_limit",
    "protocol_errors",
    "bans",
    "streams_opened",
    "streams_denied_policy",
    "tun_sessions_created",
    "tun_packets_up",
    "tun_packets_down",
    "tun_drops_no_session",
    "tun_drops_policy",
    "tun_drops_gateway",
    "tun_drops_spoofed",
    "tun_drops_malformed",
    "tun_drops_queue",
];

fn decoy_response() -> Vec<u8> {
    format!(
        "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DECOY_BODY}",
        DECOY_BODY.len()
    )
    .into_bytes()
}

// ---------------- canonical JSON (Python json.dumps(sort_keys=True, separators=(",", ":"))) ----------------

pub fn canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push('"');
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{8}' => out.push_str("\\b"),
                    '\u{c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                        let mut buf = [0u16; 2];
                        for u in c.encode_utf16(&mut buf) {
                            out.push_str(&format!("\\u{:04x}", u));
                        }
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(x, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(&Value::String((*k).clone()), out);
                out.push(':');
                canonical(&o[*k], out);
            }
            out.push('}');
        }
    }
}

fn signed_message(label: &str, doc: &Map<String, Value>, fields: &[&str]) -> Vec<u8> {
    let body: Map<String, Value> = fields
        .iter()
        .map(|k| (k.to_string(), doc.get(*k).cloned().unwrap_or(Value::Null)))
        .collect();
    let mut s = label.to_string();
    canonical(&Value::Object(body), &mut s);
    s.into_bytes()
}

// ---------------- the carrier port, without a key ----------------

/// A web server's 404 for anyone without a key. Reads the rest of an HTTP request head first
/// (bounded). True when it was an accepted keyring push from the admin network.
pub async fn decoy<S: AsyncRead + AsyncWrite + Unpin>(
    relay: &Relay,
    s: &mut S,
    peer: IpAddr,
    head: &[u8],
) -> bool {
    let mut data = head.to_vec();
    let deadline = Instant::now() + Duration::from_secs(5);
    if !head.is_empty() {
        let mut chunk = [0u8; 4096];
        while find(&data, b"\r\n\r\n").is_none() && data.len() < 8192 && Instant::now() < deadline {
            let left = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(100));
            match tokio::time::timeout(left, s.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => data.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
    }
    if relay.admin.is_some()
        && data.starts_with(format!("POST {} ", crate::pair::PAIR_PATH).as_bytes())
        && pair_post(relay, s, peer, &data).await
    {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nServer: nginx\r\nConnection: close\r\n\r\n")
                .await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        })
        .await;
        return true;
    }
    let admin = relay
        .admin
        .as_ref()
        .is_some_and(|a| a.nets.iter().any(|n| n.contains(peer)));
    if admin
        && data.starts_with(format!("POST {ADMIN_PATH} ").as_bytes())
        && keyring_push(relay, s, &data).await
    {
        let hdr_end = find(&data, b"\r\n\r\n").unwrap_or(data.len());
        let wants_json = String::from_utf8_lossy(&data[..hdr_end])
            .to_lowercase()
            .contains("\r\naccept: application/json");
        let resp = if wants_json {
            let tun = match relay.backend.as_ref() {
                Some(Backend::Linux(t)) => {
                    let t = t.clone();
                    tokio::task::spawn_blocking(move || t.health()).await.ok()
                }
                _ => None,
            };
            let body = admin_report(relay, tun).to_string();
            format!(
                    "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
        } else {
            "HTTP/1.1 204 No Content\r\nServer: nginx\r\nConnection: close\r\n\r\n".to_string()
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        })
        .await;
        return true;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = s.write_all(&decoy_response()).await;
        let _ = s.flush().await;
        let _ = s.shutdown().await;
    })
    .await;
    relay.inc("decoy_responses");
    false
}

/// A pairing request from a new relay (anyone may send one): kept when satmuxctl issued its code,
/// anything else dropped without a word (the decoy answers).
async fn pair_post<S: AsyncRead + Unpin>(
    relay: &Relay,
    s: &mut S,
    peer: IpAddr,
    head: &[u8],
) -> bool {
    let ok = async {
        if !relay.pairing.lock().unwrap().take_token() {
            return Err("rate".to_string());
        }
        let body = read_body(s, head, crate::pair::PAIR_MAX_BODY, 5).await?;
        let req = crate::pair::parse(&body)?;
        let seen = crate::policy::unmap(peer).to_string();
        let name = if req.name.is_empty() {
            "a new server".to_string()
        } else {
            req.name.clone()
        };
        if !relay.pairing.lock().unwrap().add(req, seen.clone()) {
            return Err("unknown code".into());
        }
        relay.log(&format!("pairing request from {seen} for {name}"));
        Ok(())
    }
    .await;
    relay.inc(if ok.is_ok() {
        "pairing_requests"
    } else {
        "pairing_requests_dropped"
    });
    ok.is_ok()
}

/// The body of a request whose head (and maybe the start of the body) is in `head`, at most `max` bytes.
async fn read_body<S: AsyncRead + Unpin>(
    s: &mut S,
    head: &[u8],
    max: usize,
    secs: u64,
) -> Result<Vec<u8>, String> {
    let split = find(head, b"\r\n\r\n").ok_or("bad request")?;
    let mut length = 0usize;
    for line in String::from_utf8_lossy(&head[..split])
        .split("\r\n")
        .skip(1)
    {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                length = v.trim().parse().map_err(|_| "bad length")?;
            }
        }
    }
    if length == 0 || length > max {
        return Err("bad length".into());
    }
    let mut body = head[split + 4..].to_vec();
    let mut chunk = vec![0u8; 16384];
    while body.len() < length {
        let n = tokio::time::timeout(Duration::from_secs(secs), s.read(&mut chunk))
            .await
            .map_err(|_| "short body")?
            .map_err(|_| "short body")?;
        if n == 0 {
            return Err("short body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Ok(body)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

async fn keyring_push<S: AsyncRead + Unpin>(relay: &Relay, s: &mut S, head: &[u8]) -> bool {
    match apply_push(relay, s, head).await {
        Ok(()) => true,
        Err(e) => {
            relay.inc("keyring_pushes_refused");
            relay.log(&format!("keyring push refused: {e}"));
            false
        }
    }
}

async fn apply_push<S: AsyncRead + Unpin>(
    relay: &Relay,
    s: &mut S,
    head: &[u8],
) -> Result<(), String> {
    let admin = relay.admin.as_ref().ok_or("no admin key")?;
    let body = read_body(s, head, ADMIN_MAX_BODY, 10).await?;
    let doc: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let doc = doc.as_object().ok_or("bad fields")?;
    let (Some(serial), Some(issued), Some(keyring), Some(sig)) = (
        doc.get("serial").and_then(Value::as_i64),
        doc.get("issued").and_then(Value::as_i64),
        doc.get("keyring").and_then(Value::as_str),
        doc.get("sig").and_then(Value::as_str),
    ) else {
        return Err("bad fields".into());
    };
    let relay_field = doc.get("relay").and_then(Value::as_str).unwrap_or("");
    if relay_field.to_lowercase() != relay.args.relay_name.to_lowercase() {
        return Err(format!("for another relay ({relay_field})"));
    }
    if (now_s() - issued as f64).abs() > ADMIN_MAX_AGE {
        return Err("stale".into());
    }
    let current = *admin.serial.lock().unwrap();
    if serial <= current as i64 {
        return Err(format!("serial {serial} not newer than {current}"));
    }
    let sig = hex::decode(sig).map_err(|_| "bad signature")?;
    if !tls::ed25519_verify(
        &admin.pubkey,
        &signed_message(ADMIN_LABEL, doc, &["relay", "serial", "issued", "keyring"]),
        &sig,
    ) {
        return Err("bad signature".into());
    }
    if parse_keyring(keyring)
        .map_err(|e| e.to_string())?
        .is_empty()
    {
        return Err("empty keyring".into());
    }
    if let Some(codes) = doc.get("pair_codes") {
        // satmuxctl from 0.9: its open pairing codes (it alone issues them)
        relay.pairing.lock().unwrap().set_codes(codes);
    }
    if let (Some(regions), Some(rsig)) = (
        doc.get("regions").filter(|r| r.is_object()),
        doc.get("regions_sig").and_then(Value::as_str),
    ) {
        let ok = hex::decode(rsig)
            .map(|rs| {
                tls::ed25519_verify(
                    &admin.pubkey,
                    &signed_message(REGIONS_LABEL, doc, &["relay", "serial", "regions"]),
                    &rs,
                )
            })
            .unwrap_or(false);
        if ok {
            *relay.regions_doc.lock().unwrap() = Some(regions.clone());
        } else {
            relay.log("regions document refused: bad signature");
        }
    }
    let mut vpns = None;
    if let (Some(list), Some(vsig)) = (
        doc.get("vpns").and_then(Value::as_array),
        doc.get("vpns_sig").and_then(Value::as_str),
    ) {
        let ok = hex::decode(vsig)
            .map(|vs| {
                tls::ed25519_verify(
                    &admin.pubkey,
                    &signed_message(crate::vpn::VPNS_LABEL, doc, &["relay", "serial", "vpns"]),
                    &vs,
                )
            })
            .unwrap_or(false);
        if ok {
            vpns = Some(list.clone()); // kept in memory only (VpnManager); never written below
        } else {
            relay.log("VPN list refused: bad signature");
        }
    }
    let path = &relay.args.keyring;
    let unchanged = std::fs::read_to_string(path)
        .map(|t| t == keyring)
        .unwrap_or(false);
    let tmp = format!("{path}.new");
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        f.write_all(keyring.as_bytes()).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    *admin.serial.lock().unwrap() = serial as u64;
    std::fs::write(&admin.serial_path, serial.to_string()).map_err(|e| e.to_string())?;
    relay.inc("keyring_pushes");
    if let Some(v) = vpns {
        relay.vpn_push(v);
    }
    if !unchanged {
        relay.log(&format!("keyring push {serial} applied"));
        relay.reload_keys();
    }
    Ok(())
}

/// The answer to an accepted push: where this relay is, where its clients reached the internet in
/// the last hour (city level and the exit's /24, no addresses), its health, and the device wishes since the last push.
fn admin_report(relay: &Relay, tun: Option<Value>) -> Value {
    relay.flush_stats();
    let (extra, egress) = {
        let st = relay.stats.lock().unwrap();
        let snap = st.snapshot(60);
        (
            st.extra.clone(),
            snap.get("egress")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        )
    };
    let places = describe_places(&extra, &egress, !relay.args.geoip_url.is_empty());
    let exits: Vec<Value> = places["exits"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(20)
                .map(|r| {
                    let g = &r["geo"];
                    json!({"last_seen": r.get("last_seen").cloned().unwrap_or(json!(0)),
                           "carriers": r.get("carriers").cloned().unwrap_or(json!(0)),
                           "ground_ms": r["ground_ms"],
                           "net": r.get("ip").and_then(Value::as_str).and_then(crate::places::exit_net),
                           "city": g.get("city"), "country": g.get("country"),
                           "org": g.get("org"), "loc": g.get("loc")})
                })
                .collect()
        })
        .unwrap_or_default();
    let r = &places["relay"];
    let wants: Vec<Value> = std::mem::take(&mut *relay.region_wants.lock().unwrap());
    json!({"relay": {"city": r.get("city"), "country": r.get("country"), "loc": r.get("loc")},
           "exits": exits, "health": health_report(relay, tun), "wants": wants,
           "devices": relay.device_report(), "pairing": relay.pairing.lock().unwrap().report(),
           "vpns": relay.vpns.report()})
}

fn health_report(relay: &Relay, tun: Option<Value>) -> Value {
    let counters: Map<String, Value> = HEALTH_COUNTERS
        .iter()
        .map(|k| (k.to_string(), json!(relay.metrics.get(k))))
        .collect();
    let mut h = json!({"version": VERSION, "uptime_s": relay.started.elapsed().as_secs(),
                       "carriers": relay.carriers.lock().unwrap().len(),
                       "tun_sessions": relay.tun.as_ref().map_or(0, |t| t.read().unwrap().by_ip.len()),
                       "counters": counters});
    if let Some(t) = tun {
        h["tun"] = t;
    }
    h
}

// ---------------- the health port ----------------

pub async fn serve_health(relay: Arc<Relay>, l: TcpListener) {
    loop {
        if let Ok((s, _)) = l.accept().await {
            let r = relay.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(15), handle_health(r, s)).await;
            });
        }
    }
}

fn tunnel_device(relay: &Relay, s: &TcpStream) -> Option<String> {
    let IpAddr::V4(ip) = crate::policy::unmap(s.peer_addr().ok()?.ip()) else {
        return None;
    };
    relay.tun.as_ref()?.read().unwrap().device_at(ip)
}

async fn handle_health(relay: Arc<Relay>, s: TcpStream) {
    let device = tunnel_device(&relay, &s);
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let t = Duration::from_secs(5);
    if !matches!(tokio::time::timeout(t, r.read_line(&mut line)).await, Ok(Ok(n)) if n > 0) {
        return;
    }
    let mut length = 0usize;
    for _ in 0..100 {
        let mut h = String::new();
        match tokio::time::timeout(t, r.read_line(&mut h)).await {
            Ok(Ok(n)) if n > 0 && h != "\r\n" && h != "\n" => {
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        length = v.trim().parse::<usize>().unwrap_or(0).min(8192);
                    }
                }
            }
            _ => break,
        }
    }
    let parts: Vec<&str> = line.split(' ').collect();
    let method = parts.first().copied().unwrap_or("");
    let target = parts.get(1).copied().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = if path.is_empty() { "/" } else { path };
    let q: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let mut code = "200 OK";
    let mut extra = "";
    let (body, ctype): (Vec<u8>, &str) = if method == "POST"
        && matches!(path, "/regions/start" | "/regions/stop" | "/regions/choose")
    {
        let mut b = vec![0u8; length];
        if length > 0 && tokio::time::timeout(t, r.read_exact(&mut b)).await.is_err() {
            return;
        }
        let (c, answer) = region_wish(&relay, device.as_deref(), path, &b);
        code = c;
        (answer.to_string().into_bytes(), "application/json")
    } else if path == "/vpn.json" || (method == "POST" && path == "/vpn/select") {
        let mut b = vec![0u8; if method == "POST" { length } else { 0 }];
        if !b.is_empty() && tokio::time::timeout(t, r.read_exact(&mut b)).await.is_err() {
            return;
        }
        extra = "Cache-Control: no-store\r\n";
        let (c, answer) = match device.clone() {
            None => ("403 Forbidden", json!({"error": "only through the tunnel"})),
            Some(d) => {
                let m = relay.vpns.clone();
                let post = method == "POST";
                let res = tokio::task::spawn_blocking(move || {
                    if post {
                        m.select(Some(&d), &b)
                    } else {
                        ("200 OK", m.device_doc(&d))
                    }
                })
                .await;
                let Ok((c, answer)) = res else {
                    return;
                };
                if post && c.starts_with("200") {
                    relay.vpn_sync();
                }
                (c, answer)
            }
        };
        code = c;
        (answer.to_string().into_bytes(), "application/json")
    } else if path == "/regions.json" {
        extra = "Cache-Control: no-store\r\n";
        (
            regions_for(&relay, device.as_deref())
                .to_string()
                .into_bytes(),
            "application/json",
        )
    } else if path == "/metrics" {
        let g = relay.gauges();
        let text = relay.metrics.render(&g, relay.started);
        (text.into_bytes(), "text/plain; version=0.0.4")
    } else if path == "/healthz" {
        (format!("ok {VERSION}\n").into_bytes(), "text/plain")
    } else if path == "/stats.json" {
        let minutes = q
            .iter()
            .find(|(k, _)| k == "minutes")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(60);
        extra = "Cache-Control: no-store\r\n";
        (
            live_stats(&relay, minutes).to_string().into_bytes(),
            "application/json",
        )
    } else if path == "/" || path == "/stats" {
        extra = "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'\r\n";
        (STATS_HTML.as_bytes().to_vec(), "text/html; charset=utf-8")
    } else {
        code = "404 Not Found";
        (b"not found\n".to_vec(), "text/plain")
    };
    let mut out = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend(body);
    let s = r.get_mut();
    let _ = s.write_all(&out).await;
    let _ = s.shutdown().await;
}

fn live_stats(relay: &Relay, minutes: i64) -> Value {
    relay.flush_stats();
    let (mut snap, extra) = {
        let st = relay.stats.lock().unwrap();
        (st.snapshot(minutes), st.extra.clone())
    };
    let egress = snap
        .remove("egress")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let now = now_s();
    let carriers: Vec<Value> = relay
        .carriers
        .lock()
        .unwrap()
        .values()
        .map(|c| {
            json!({"id": c.cid, "key": c.key_name, "peer": c.peer, "version": c.version,
                   "age": (now - c.started) as i64,
                   "rtt_ms": c.rtt_ms.lock().unwrap().map(|r| (r * 10.0).round() / 10.0),
                   "streams": c.stream_count(), "packet": c.tun_session.lock().unwrap().is_some(),
                   "tx": c.tx_bytes.load(Ordering::Relaxed), "rx": c.rx_bytes.load(Ordering::Relaxed)})
        })
        .collect();
    let sessions: std::collections::HashSet<(String, [u8; 16])> = relay
        .carriers
        .lock()
        .unwrap()
        .values()
        .map(|c| c.session_key.clone())
        .collect();
    snap.insert("server".into(), json!(format!("satmux/{VERSION}")));
    snap.insert("impl".into(), json!("rust"));
    snap.insert("uptime".into(), json!(relay.started.elapsed().as_secs()));
    snap.insert("now".into(), json!(now as i64));
    snap.insert("carriers".into(), Value::Array(carriers));
    snap.insert("sessions".into(), json!(sessions.len()));
    snap.insert(
        "tun_sessions".into(),
        json!(relay
            .tun
            .as_ref()
            .map_or(0, |t| t.read().unwrap().sessions.len())),
    );
    let keys: Vec<String> = relay
        .keyring
        .lock()
        .unwrap()
        .active()
        .into_iter()
        .map(|k| k.name)
        .collect();
    snap.insert("keys_active".into(), json!(keys));
    snap.insert(
        "places".into(),
        describe_places(&extra, &egress, !relay.args.geoip_url.is_empty()),
    );
    snap.insert(
        "features".into(),
        json!({"tun": relay.args.tun, "legacy": relay.args.legacy_port != 0}),
    );
    Value::Object(snap)
}

/// What one device sees: its regions with state, the recommended ones, the catalog.
fn regions_for(relay: &Relay, device: Option<&str>) -> Value {
    let doc_opt = relay.regions_doc.lock().unwrap().clone();
    let available = doc_opt.is_some();
    let doc = doc_opt.unwrap_or_else(|| json!({}));
    let mut regions = doc.get("regions").cloned().unwrap_or_else(|| json!([]));
    if let Some(mine) = device
        .and_then(|d| doc.get("devices").and_then(|ds| ds.get(d)))
        .and_then(Value::as_array)
    {
        let all = regions.as_array().cloned().unwrap_or_default();
        regions = Value::Array(
            mine.iter()
                .filter_map(|k| all.iter().find(|r| r.get("key") == Some(k)).cloned())
                .collect(),
        );
    }
    let default = device
        .and_then(|d| doc.get("defaults").and_then(|x| x.get(d)).cloned())
        .unwrap_or(json!("auto"));
    let can_start = device.is_some_and(|d| {
        doc.get("starters")
            .and_then(Value::as_array)
            .is_some_and(|s| s.iter().any(|x| x.as_str() == Some(d)))
    });
    json!({"regions": regions, "catalog": doc.get("catalog").cloned().unwrap_or(json!([])),
           "recommended": doc.get("recommended").cloned().unwrap_or(json!([])), "default": default,
           "max": doc.get("max").cloned().unwrap_or(json!(10)),
           "idle_minutes": doc.get("idle_minutes").cloned().unwrap_or(json!(15)),
           "can_start": can_start, "available": available})
}

fn region_wish(
    relay: &Relay,
    device: Option<&str>,
    path: &str,
    body: &[u8],
) -> (&'static str, Value) {
    let Some(device) = device else {
        return ("403 Forbidden", json!({"error": "only through the tunnel"}));
    };
    let doc = relay
        .regions_doc
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| json!({}));
    let starter = doc
        .get("starters")
        .and_then(Value::as_array)
        .is_some_and(|s| s.iter().any(|x| x.as_str() == Some(device)));
    if !starter {
        return (
            "403 Forbidden",
            json!({"error": "this device may not start regions"}),
        );
    }
    let Ok(req) = serde_json::from_slice::<Value>(if body.is_empty() { b"{}" } else { body })
    else {
        return ("400 Bad Request", json!({"error": "not JSON"}));
    };
    let keys = |v: &Value| -> Vec<Value> {
        v.as_array()
            .map(|a| a.iter().filter_map(|r| r.get("key").cloned()).collect())
            .unwrap_or_default()
    };
    let known = keys(doc.get("catalog").unwrap_or(&json!([])));
    let offered = keys(&regions_for(relay, Some(device))["regions"]);
    let t = now_s() as i64;
    let wish = if matches!(path, "/regions/start" | "/regions/stop")
        && req.get("region").is_some_and(|r| offered.contains(r))
    {
        json!({"device": device, "action": path.rsplit('/').next().unwrap_or(""), "region": req["region"], "t": t})
    } else if path == "/regions/choose"
        && req
            .get("regions")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().all(|k| known.contains(k)))
    {
        let max = doc.get("max").and_then(Value::as_u64).unwrap_or(10) as usize;
        let list: Vec<Value> = req["regions"]
            .as_array()
            .unwrap()
            .iter()
            .take(max)
            .cloned()
            .collect();
        json!({"device": device, "action": "choose", "regions": list, "t": t})
    } else {
        return ("400 Bad Request", json!({"error": "unknown region"}));
    };
    let mut w = relay.region_wants.lock().unwrap();
    w.push(wish);
    let n = w.len();
    if n > 20 {
        w.drain(..n - 20);
    }
    ("202 Accepted", json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_like_python() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":"São\n","c":[true,null,1.5]}"#).unwrap();
        let mut s = String::new();
        canonical(&v, &mut s);
        assert_eq!(s, "{\"a\":\"S\\u00e3o\\n\",\"b\":1,\"c\":[true,null,1.5]}");
    }
}
