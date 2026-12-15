//! The router page API's logic, line for line with routerapi.py's `Router`.

use crate::crypto;
use crate::json::{self, py_round, py_round_to, Obj, Value};
use crate::obj;
use crate::sys::{jload, jload_obj, Sys};
use std::net::Ipv4Addr;

pub const PROFILE: &str = "/etc/satmux/profile";
pub const ADMIN: &str = "/etc/satmux/admin.json";
pub const SPEEDTESTS: &str = "/etc/satmux/speedtests.json";
pub const SESSIONS: &str = "/tmp/satmux-sessions.json";
pub const STATUS: &str = "/tmp/satmux-status.json";
pub const LATENCY: &str = "/tmp/satmux-latency.json";
pub const DAILY: &str = "/tmp/satmux-daily.json";
pub const ACCT: &str = "/tmp/satmux-acct.json";
pub const UPLINK_CACHE: &str = "/tmp/satmux-uplinks.json";
pub const SPEED_RUN: &str = "/tmp/satmux-speedtest.json";
pub const LEASES: &str = "/tmp/dhcp.leases";
/// Satmux Can't Connect: {"state": ok | blocked | direct, ...}
pub const REACH: &str = "/tmp/satmux-reach.json";
/// Can't Connect: block, direct <iface>, off
pub const GUARD: &str = "/usr/libexec/satmux/guard.sh";
/// tried on the relay before Can't Connect
const RELAY_PORTS: [i64; 3] = [8444, 993, 443];
/// uplinks in route-metric order (the one carrying traffic first)
const BY_METRIC: [(&str, &str); 4] = [
    ("ethernet", "wan"),
    ("wifi", "wwan"),
    ("wifi2", "wwan2"),
    ("phone", "tethering"),
];
const SSID_MAX: usize = 32;
/// The speed test stays in Python for now.
pub const SPEEDTEST_PY: &str = "/usr/share/satmux/routerapi.py";
const NFT_ACCT: &str = "satmux_acct";
/// The second network (<name>-home, or <name>-<server>: exits through its exit) keeps the uci name "shared"
/// (network.shared, br-shared, firewall zone shared, wireless satmux_shared_*, satmux.shared).
// Product and vendor defaults (not internal addresses): the -home network's fixed subnet, and the LAN
// address GL.iNet routers ship with.
const SHARED_NET: &str = "192.168.10.1";
const GL_LAN_IP: &str = "192.168.8.1";
// OpenWrt's LAN interface and its DHCP pool (uci sections named "lan", not host names)
const LAN_IP: &str = "network.lan.ipaddr"; // gitleaks:allow
const LAN_MASK: &str = "network.lan.netmask"; // gitleaks:allow
const DHCP_START: &str = "dhcp.lan.start"; // gitleaks:allow
const DHCP_LIMIT: &str = "dhcp.lan.limit"; // gitleaks:allow
/// dBm for our own networks: a few rows, not the cabin.
/// wifi reload, then our networks checked (and started again if a radio failed to)
pub const WIFI_RELOAD: &str = "/usr/libexec/satmux/wifi-reload.sh";
pub const AP_TXPOWER: i64 = 12;
pub const SESSION_S: i64 = 7 * 86400;
/// Characters of a new -home password (no 0/o, 1/l/i).
const PASS_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const UPLINKS: [(&str, &str, &str); 4] = [
    ("wifi", "wifi", "wwan"),
    ("wifi2", "wifi", "wwan2"),
    ("phone", "phone", "tethering"),
    ("ethernet", "ethernet", "wan"),
];

// ---------------------------------------------------------------- errors
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// ApiError in routerapi.py: its message goes to the page
    Api,
    /// ValueError: 400 "Bad request."
    Value,
    /// Where routerapi.py would crash
    Internal,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub msg: String,
    pub kind: Kind,
}

pub type R<T> = Result<T, ApiError>;

pub fn err<T>(msg: impl Into<String>) -> R<T> {
    Err(ApiError {
        status: 400,
        msg: msg.into(),
        kind: Kind::Api,
    })
}
pub fn err_at<T>(msg: impl Into<String>, status: u16) -> R<T> {
    Err(ApiError {
        status,
        msg: msg.into(),
        kind: Kind::Api,
    })
}
pub fn bad() -> ApiError {
    ApiError {
        status: 400,
        msg: "Bad request.".into(),
        kind: Kind::Value,
    }
}
pub fn internal() -> ApiError {
    ApiError {
        status: 500,
        msg: String::new(),
        kind: Kind::Internal,
    }
}
impl From<std::io::Error> for ApiError {
    fn from(_: std::io::Error) -> ApiError {
        internal()
    }
}

// ---------------------------------------------------------------- small helpers
/// {key: [up, down]}
pub type Pairs = OMap<[i64; 2]>;

/// A Python dict of anything, in insertion order.
pub struct OMap<T>(pub Vec<(String, T)>);

impl<T> OMap<T> {
    pub fn new() -> Self {
        OMap(Vec::new())
    }
    pub fn get(&self, k: &str) -> Option<&T> {
        self.0.iter().find(|(key, _)| key == k).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut T> {
        self.0.iter_mut().find(|(key, _)| key == k).map(|(_, v)| v)
    }
    pub fn contains(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
    pub fn set(&mut self, k: String, v: T) {
        match self.get_mut(&k) {
            Some(slot) => *slot = v,
            None => self.0.push((k, v)),
        }
    }
}

fn ip(v: &str) -> Option<Ipv4Addr> {
    v.parse().ok()
}

/// The /24 an address is in (base address), or ValueError.
fn net24(v: &str) -> R<u32> {
    Ok(u32::from(ip(v).ok_or_else(bad)?) & 0xffff_ff00)
}

fn in_net(net: u32, a: Ipv4Addr) -> bool {
    u32::from(a) & 0xffff_ff00 == net
}

fn net_str(net: u32) -> String {
    Ipv4Addr::from(net).to_string()
}

fn prefix(net: u32) -> String {
    let s = net_str(net);
    s.rsplit_once('.').map(|(a, _)| a.to_string()).unwrap_or(s)
}

fn last_octet(v: &str) -> R<i64> {
    v.rsplit_once('.')
        .and_then(|(_, b)| b.parse().ok())
        .ok_or_else(bad)
}

/// valid_ip(v): str(v).strip() as an IPv4 address.
fn valid_ip(v: &Value) -> Option<String> {
    ip(v.py_str().trim()).map(|a| a.to_string())
}

/// ipaddress.IPv4Address.is_private
fn is_private(a: Ipv4Addr) -> bool {
    let n = u32::from(a);
    let within = |base: [u8; 4], bits: u32| {
        n >> (32 - bits) == u32::from(Ipv4Addr::from(base)) >> (32 - bits)
    };
    if within([192, 0, 0, 0], 24) {
        return !(n == u32::from(Ipv4Addr::new(192, 0, 0, 9))
            || n == u32::from(Ipv4Addr::new(192, 0, 0, 10)));
    }
    within([0, 0, 0, 0], 8)
        || within([10, 0, 0, 0], 8)
        || within([127, 0, 0, 0], 8)
        || within([169, 254, 0, 0], 16)
        || within([172, 16, 0, 0], 12)
        || within([192, 0, 2, 0], 24)
        || within([192, 168, 0, 0], 16)
        || within([198, 18, 0, 0], 15)
        || within([198, 51, 100, 0], 24)
        || within([203, 0, 113, 0], 24)
        || within([240, 0, 0, 0], 4)
}

pub fn mac_ok(m: &str) -> bool {
    let m = m.to_lowercase();
    let b = m.as_bytes();
    b.len() == 17
        && b.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b':'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            }
        })
}

/// Python's len(str): code points.
fn clen(s: &str) -> usize {
    s.chars().count()
}

fn chars_upto(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn check_pass(v: Option<&Value>, required: bool) -> R<()> {
    if !required && !v.is_some_and(Value::truthy) {
        return Ok(());
    }
    match v.and_then(Value::as_str) {
        Some(s) if clen(s) < 8 => err("At least 8 characters."),
        None => err("At least 8 characters."),
        Some(s) if clen(s) > 63 => err("At most 63 characters."),
        Some(_) => Ok(()),
    }
}

fn check_ssid(v: Option<&Value>) -> R<()> {
    match v.and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => {
            if s.len() > 32 {
                err("Name too long.")
            } else {
                Ok(())
            }
        }
        _ => err("Enter a name."),
    }
}

pub fn guess_kind(name: &str) -> &'static str {
    let n = name.to_lowercase();
    let kinds: [(&str, &[&str]); 5] = [
        ("phone", &["iphone", "pixel", "galaxy", "android", "phone"]),
        ("tablet", &["ipad", "tab", "kindle"]),
        (
            "laptop",
            &[
                "macbook", "laptop", "thinkpad", "-pc", "desktop", "imac", "mac",
            ],
        ),
        ("watch", &["watch"]),
        ("tv", &["tv", "fire", "roku", "chromecast", "shield"]),
    ];
    for (kind, words) in kinds {
        if words.iter().any(|w| n.contains(w)) {
            return kind;
        }
    }
    "other"
}

/// int(v) for a JSON value or a string, else ValueError.
fn py_int(v: &Value) -> R<i64> {
    match v {
        Value::Int(n) => Ok(*n),
        Value::Float(f) if f.is_finite() => Ok(f.trunc() as i64),
        Value::Bool(b) => Ok(*b as i64),
        Value::Str(s) => s.trim().replace('_', "").parse().map_err(|_| bad()),
        _ => Err(bad()),
    }
}

fn num(o: &Obj, k: &str, default: f64) -> f64 {
    o.get(k).and_then(Value::num).unwrap_or(default)
}

/// "%Y-%m-%d" in local time.
#[allow(deprecated)] // libc::time_t on 32-bit musl: localtime_r here is the 32-bit symbol, which matches it
pub fn local_date(t: f64) -> String {
    extern "C" {
        fn tzset();
    }
    let secs = t.floor() as libc::time_t;
    // SAFETY: tzset and localtime_r with valid pointers
    unsafe {
        tzset();
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return "1970-01-01".into();
        }
        format!(
            "{:04}-{:02}-{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        )
    }
}

/// "usb" in path (a string, or a list of them).
fn has_usb(sec: &Obj) -> bool {
    match sec.get("path") {
        Some(Value::Str(s)) => s.contains("usb"),
        Some(Value::List(l)) => l.iter().any(|x| x.as_str() == Some("usb")),
        _ => false,
    }
}

/// The query of a satmux:// link as [(name, value)], percent-decoded, empty values left out.
pub fn query_pairs(link: &str) -> Vec<(String, String)> {
    let q = link.trim().split_once('?').map_or("", |(_, q)| q);
    q.split('&')
        .filter_map(|nv| nv.split_once('='))
        .filter(|(_, v)| !v.is_empty())
        .map(|(n, v)| (crate::http::unquote_plus(n), crate::http::unquote_plus(v)))
        .collect()
}

/// A TCP port from text ("8444"), or None.
fn port_num(v: &str) -> Option<i64> {
    let v = v.trim();
    if v.is_empty() || v.len() > 5 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    v.parse().ok().filter(|p| (1..65536).contains(p))
}

/// (host, port) of a satmux:// link's own relay, or None.
pub fn profile_relay(link: &str) -> Option<(String, i64)> {
    let rest = link.trim().strip_prefix("satmux://")?;
    let auth = rest.split_once('?').map_or(rest, |(a, _)| a);
    let hostport = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let (host, port) = if hostport.starts_with('[') {
        let (h, r) = hostport.split_once(']').unwrap_or((hostport, ""));
        (format!("{h}]"), r.get(1..).unwrap_or("").to_string())
    } else {
        let (h, r) = hostport.split_once(':').unwrap_or((hostport, ""));
        (h.to_string(), r.to_string())
    };
    if host.is_empty() || host == "]" {
        return None;
    }
    Some((host, port_num(&port).unwrap_or(8444)))
}

/// A Wi-Fi name part from an exit's name: "Parents’ House" -> "parents-house".
pub fn name_slug(label: &str) -> String {
    let (mut out, mut sep) = (String::new(), false);
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            if sep && !out.is_empty() {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
            sep = false;
        } else if !"’'`".contains(c) {
            sep = true;
        }
    }
    if out.is_empty() {
        "server".into()
    } else {
        out
    }
}

/// <main network>-<exit>, the exit cut to fit 32 bytes.
pub fn follow_name(base: &str, slug: &str) -> String {
    let room = SSID_MAX.saturating_sub(base.len() + 1);
    let slug = slug[..room.min(slug.len())].trim_end_matches('-');
    if slug.is_empty() {
        base.to_string()
    } else {
        format!("{base}-{slug}")
    }
}

/// The uplink carrying traffic.
pub struct Uplink {
    pub iface: String,
    pub dev: String,
    /// changes when the uplink network does (another uplink, or Wi-Fi joined to another network)
    pub key: String,
}

fn sec_name(key: &str) -> &str {
    key.split('.').nth(1).unwrap_or("")
}

pub struct Lan {
    pub router_ip: String,
    pub dhcp_start: String,
    pub dhcp_end: String,
}

impl Lan {
    fn to_value(&self) -> Value {
        Value::Obj(
            obj! {"router_ip" => self.router_ip.as_str(), "dhcp_start" => self.dhcp_start.as_str(), "dhcp_end" => self.dhcp_end.as_str()},
        )
    }
}

pub struct Ssids {
    pub home: Value,
    pub shared: Value,
    pub shared_enabled: bool,
    pub sta: Option<Obj>,
    pub sta2: Option<Obj>,
}

pub struct Res {
    pub section: String,
    pub ip: String,
    pub name: Value,
}

pub struct Known {
    pub section: String,
    pub name: Value,
    pub kind: Value,
    pub last_seen: i64,
}

pub struct Login {
    pub dev: String,
    pub seconds: i64,
}

// ---------------------------------------------------------------- the API
pub struct Router<'a> {
    pub s: &'a dyn Sys,
}

impl Router<'_> {
    fn set(&self, kv: &str) {
        self.s.uci(&["set", kv]);
    }

    // ---- config
    pub fn opt_opt(&self, key: &str) -> Option<String> {
        self.s.uci(&["get", key]).filter(|v| !v.is_empty())
    }
    pub fn opt(&self, key: &str, default: &str) -> String {
        self.opt_opt(key).unwrap_or_else(|| default.to_string())
    }
    pub fn flag(&self, key: &str, default: bool) -> bool {
        self.opt_opt(key).map_or(default, |v| v == "1")
    }
    pub fn setup_step(&self) -> i64 {
        self.opt("satmux.main.setup_step", "1")
            .trim()
            .parse()
            .unwrap_or(1)
    }

    // ---- identity: serial, default names and the label password
    pub fn serial(&self) -> String {
        for p in [
            "/proc/gl-hw-info/device_sn",
            "/proc/gl-hw-info/device_sn_bak",
            "/proc/gl-hw-info/device_ddns",
        ] {
            let v = self.s.read(p).unwrap_or_default();
            let v = v.trim();
            if v.len() >= 6 && v.bytes().all(|c| c.is_ascii_alphanumeric()) {
                return v.to_string();
            }
        }
        let mac = self
            .s
            .read("/sys/class/net/eth0/address")
            .unwrap_or_default()
            .trim()
            .replace(':', "")
            .to_uppercase();
        if mac.is_empty() {
            "0000".into()
        } else {
            mac
        }
    }

    pub fn suffix(&self) -> String {
        let s: Vec<char> = self
            .serial()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        s[s.len().saturating_sub(4)..]
            .iter()
            .collect::<String>()
            .to_uppercase()
    }

    /// The Wi-Fi password the router came with (the one on its label): the first access point in
    /// the stock wireless config, read before setup replaces it.
    pub fn label_password(&self) -> String {
        if let Some(saved) = self.opt_opt("satmux.main.label_key") {
            return saved;
        }
        for (name, sec) in self.s.uci_show("wireless").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            if sec.str(".type") == "wifi-iface"
                && sec.str("mode") == "ap"
                && !sec_name(name).starts_with("satmux_")
            {
                if let Some(Value::Str(key)) = sec.get("key") {
                    if (8..=63).contains(&clen(key)) {
                        return key.clone();
                    }
                }
            }
        }
        String::new()
    }

    /// A new password for the -home network: three groups of four, easy to type (59 bits).
    pub fn home_password(&self) -> String {
        let group = || {
            (0..4)
                .map(|_| PASS_CHARS[crypto::randbelow(PASS_CHARS.len() as u32) as usize] as char)
                .collect::<String>()
        };
        format!("{}-{}-{}", group(), group(), group())
    }

    /// A home connection: a profile (its own relay is the home relay), unless this build has none.
    pub fn has_home(&self) -> bool {
        self.s.read(PROFILE).is_some_and(|p| !p.is_empty())
            && self.flag("satmux.main.home_exit", true)
    }

    // ---- the second network (uci "shared"): its exit and its name
    /// Where the second network can exit: Home (the profile's own relay), the servers you run
    /// (the profile's srv=name:port~pin~label) and the VPNs on them that carry everything
    /// (vpn=server~id~label~1~cidrs, id "vpn:<id>"), as [(id, name, is a VPN)].
    pub fn exits(&self) -> Vec<(String, String, bool)> {
        let link = self.s.read(PROFILE).unwrap_or_default();
        let mut out = vec![("home".to_string(), "Home".to_string(), false)];
        let mut servers: Vec<String> = profile_relay(&link).map(|r| r.0).into_iter().collect();
        let mut vpns: Vec<String> = Vec::new();
        for (k, v) in query_pairs(&link) {
            if k == "vpn" {
                vpns.push(v.clone());
            }
            let parts: Vec<&str> = v.splitn(3, '~').collect();
            if k != "srv" || parts.len() != 3 {
                continue;
            }
            let Some((host, port)) = parts[0].rsplit_once(':') else {
                continue;
            };
            if host.is_empty() || port_num(port).is_none() || out.iter().any(|e| e.0 == host) {
                continue;
            }
            let label = parts[2].split_whitespace().collect::<Vec<_>>().join(" ");
            servers.push(host.to_string());
            out.push((
                host.to_string(),
                if label.is_empty() {
                    host.to_string()
                } else {
                    label
                },
                false,
            ));
        }
        // two fields from the left, two from the right: the label may hold "~"
        for v in vpns {
            let p: Vec<&str> = v.split('~').collect();
            let n = p.len();
            if n < 5
                || p[n - 2] != "1"
                || !servers.iter().any(|s| s == p[0])
                || !(1..=16).contains(&p[1].len())
                || !p[1]
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            {
                continue;
            }
            let id = format!("vpn:{}", p[1]);
            if out.iter().any(|e| e.0 == id) {
                continue;
            }
            let label = p[2..n - 2]
                .join("~")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            out.push((
                id,
                if label.is_empty() {
                    "VPN".into()
                } else {
                    label
                },
                true,
            ));
        }
        out
    }

    fn exits_value(&self) -> Value {
        Value::List(
            self.exits()
                .into_iter()
                .map(|(id, name, vpn)| {
                    let mut o = obj! {"id" => id, "name" => name};
                    if vpn {
                        o.set("vpn", true);
                    }
                    Value::Obj(o)
                })
                .collect(),
        )
    }

    /// The second network's exit: "home", a server's name or "vpn:<id>" (Home when it is gone).
    pub fn shared_exit(&self) -> String {
        let ex = self.opt("satmux.shared.exit", "home");
        if self.exits().iter().any(|e| e.0 == ex) {
            ex
        } else {
            "home".into()
        }
    }

    fn main_ssid(&self) -> String {
        let h = self.ssids().home;
        if h.truthy() {
            h.py_str()
        } else {
            format!("satmux-{}", self.suffix())
        }
    }

    /// The second network's name while it follows its exit: <main network>-<exit>.
    fn follow_ssid(&self, base: Option<&str>, exit_id: Option<&str>) -> String {
        let exit_id = exit_id
            .filter(|e| !e.is_empty())
            .map_or_else(|| self.shared_exit(), str::to_string);
        let label = self
            .exits()
            .into_iter()
            .find(|e| e.0 == exit_id)
            .map_or("Home".to_string(), |e| e.1);
        let base = base
            .filter(|b| !b.is_empty())
            .map_or_else(|| self.main_ssid(), str::to_string);
        let slug = if exit_id == "home" {
            "home".to_string()
        } else {
            name_slug(&label)
        };
        follow_name(&base, &slug)
    }

    fn custom_name(&self) -> bool {
        self.opt_opt("satmux.shared.custom_name").as_deref() == Some("1")
    }

    fn shared_ssid(&self) -> String {
        if self.custom_name() {
            let s = self.ssids().shared;
            if s.truthy() {
                return s.py_str();
            }
        }
        self.follow_ssid(None, None)
    }

    fn set_shared_ssid(&self, ssid: &str) {
        let w = self.s.uci_show("wireless");
        for r in self.radios() {
            if w.get(&format!("wireless.satmux_shared_{r}")).is_some() {
                self.set(&format!("wireless.satmux_shared_{r}.ssid={ssid}"));
            }
        }
    }

    // ---- auth: a session cookie plus a per-session token on every change
    pub fn admin(&self) -> Value {
        jload(self.s, ADMIN).unwrap_or(Value::Obj(Obj::new()))
    }

    fn admin_str(a: &Value, k: &str) -> R<String> {
        a.as_obj()
            .ok_or_else(internal)?
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(internal)
    }

    pub fn set_password(&self, pw: Option<&Value>) -> R<()> {
        check_pass(pw, true)?;
        let pw = pw.and_then(Value::as_str).unwrap_or("");
        let salt = crypto::token_hex(16);
        let h = crypto::hex(&crypto::pbkdf2_sha256(
            pw.as_bytes(),
            &crypto::unhex(&salt).unwrap(),
            60000,
        ));
        self.s.write(
            ADMIN,
            &json::dumps(&Value::Obj(obj! {"salt" => salt, "hash" => h})),
            0o600,
        )?;
        self.s
            .run(&["passwd", "root"], Some(&format!("{pw}\n{pw}\n")), 20.0);
        Ok(())
    }

    pub fn password_ok(&self, pw: &str) -> R<bool> {
        let a = self.admin();
        if !a.truthy() {
            return Ok(false);
        }
        let salt = crypto::unhex(&Self::admin_str(&a, "salt")?).ok_or_else(bad)?;
        let h = crypto::hex(&crypto::pbkdf2_sha256(pw.as_bytes(), &salt, 60000));
        Ok(crypto::same(
            h.as_bytes(),
            Self::admin_str(&a, "hash")?.as_bytes(),
        ))
    }

    pub fn sessions(&self) -> Obj {
        let now = self.s.now();
        let mut out = Obj::new();
        for (k, v) in jload_obj(self.s, SESSIONS).iter() {
            if v.num().is_some_and(|t| t > now) {
                out.set(k.clone(), v.clone());
            }
        }
        out
    }

    pub fn new_session(&self) -> R<String> {
        let mut ss = self.sessions();
        let tok = crypto::token_urlsafe(24);
        ss.set(tok.clone(), self.s.now() + SESSION_S as f64);
        self.s
            .write(SESSIONS, &json::dumps(&Value::Obj(ss)), 0o600)?;
        Ok(tok)
    }

    pub fn csrf(&self, session: Option<&str>) -> R<String> {
        let a = self.admin();
        let salt = match a.as_obj().ok_or_else(internal)?.get("salt") {
            None => "00".to_string(),
            Some(v) => v.as_str().ok_or_else(internal)?.to_string(),
        };
        let key = crypto::unhex(&salt).ok_or_else(bad)?;
        let msg = session.filter(|s| !s.is_empty()).unwrap_or("setup");
        Ok(crypto::hex(&crypto::hmac_sha256(&key, msg.as_bytes()))[..32].to_string())
    }

    pub fn client_network(&self, remote: &str) -> R<&'static str> {
        let lan = self.lan_info()?;
        let Some(a) = ip(remote) else {
            return Ok("other");
        };
        if in_net(net24(&lan.router_ip)?, a) {
            return Ok("home");
        }
        if in_net(net24(SHARED_NET)?, a) {
            return Ok("shared");
        }
        Ok("other")
    }

    /// Errs unless this request may read (GET) or change (POST) the router.
    pub fn authorize(
        &self,
        remote: &str,
        session: Option<&str>,
        token: Option<&str>,
        method: &str,
    ) -> R<()> {
        if self.client_network(remote)? == "shared" {
            return err_at("Not available on this network.", 403);
        }
        let open_setup = self.setup_step() < 4 && !self.admin().truthy();
        if !open_setup && !session.is_some_and(|s| self.sessions().contains(s)) {
            return err_at("Sign in.", 401);
        }
        if method == "POST" {
            let want = self.csrf(if open_setup { None } else { session })?;
            if !token.is_some_and(|t| crypto::same(t.as_bytes(), want.as_bytes())) {
                return err_at("Page expired. Reload and try again.", 403);
            }
        }
        Ok(())
    }

    // ---- network
    pub fn lan_info(&self) -> R<Lan> {
        let mut ip = self.opt(LAN_IP, GL_LAN_IP);
        if let Some((a, _)) = ip.split_once('/') {
            ip = a.to_string();
        }
        let base = prefix(net24(&ip)?);
        let start = py_int(&Value::Str(self.opt(DHCP_START, "100")))?;
        let limit = py_int(&Value::Str(self.opt(DHCP_LIMIT, "150")))?;
        Ok(Lan {
            router_ip: ip,
            dhcp_start: format!("{base}.{start}"),
            dhcp_end: format!("{base}.{}", 254.min(start + limit - 1)),
        })
    }

    pub fn ssids(&self) -> Ssids {
        let mut out = Ssids {
            home: Value::Null,
            shared: Value::Null,
            shared_enabled: false,
            sta: None,
            sta2: None,
        };
        for (name, sec) in self.s.uci_show("wireless").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            let sname = sec_name(name);
            let ssid = sec.get("ssid").cloned().unwrap_or(Value::Null);
            if sname.starts_with("satmux_home_") && out.home == Value::Null {
                out.home = ssid;
            } else if sname.starts_with("satmux_shared_") {
                if !out.shared.truthy() {
                    out.shared = ssid;
                }
                out.shared_enabled = out.shared_enabled
                    || sec.get("disabled").is_none_or(|d| d.as_str() != Some("1"));
            } else if sname == "satmux_sta" {
                out.sta = Some(sec.clone());
            } else if sname == "satmux_sta2" {
                out.sta2 = Some(sec.clone());
            }
        }
        out
    }

    /// The built-in radios (they serve our networks and the main Wi-Fi uplink).
    pub fn radios(&self) -> Vec<String> {
        let mut r: Vec<String> = self
            .s
            .uci_show("wireless")
            .iter()
            .filter(|(_, s)| {
                s.as_obj()
                    .is_some_and(|s| s.str(".type") == "wifi-device" && !has_usb(s))
            })
            .map(|(n, _)| sec_name(n).to_string())
            .collect();
        r.sort();
        r
    }

    /// 2 or 5 (GHz) for a built-in radio: its uci band, else hwmode, else the last radio is 5 GHz.
    pub fn radio_band(&self, r: &str) -> u8 {
        let w = self.s.uci_show("wireless");
        let sec = w
            .get(&format!("wireless.{r}"))
            .and_then(Value::as_obj)
            .cloned()
            .unwrap_or_default();
        let (band, hw) = (sec.str("band"), sec.str("hwmode"));
        if !band.is_empty() {
            return if band == "2g" { 2 } else { 5 };
        }
        if !hw.is_empty() {
            return if hw == "11a" { 5 } else { 2 };
        }
        let radios = self.radios();
        if radios.len() > 1 && radios.last().map(String::as_str) == Some(r) {
            5
        } else {
            2
        }
    }

    /// The radio the Wi-Fi uplink is joined on, or None.
    pub fn sta_radio(&self) -> Option<String> {
        let w = self.s.uci_show("wireless");
        let sec = w.get("wireless.satmux_sta").and_then(Value::as_obj)?;
        let dev = sec.str("device");
        (!sec.str("ssid").is_empty() && sec.str("disabled") != "1" && !dev.is_empty())
            .then(|| dev.to_string())
    }

    /// Our networks go on the radio the uplink doesn't use: 5 GHz while the uplink is on 2.4 GHz (or
    /// not joined), 2.4 GHz when it is on 5 GHz. Low power there; full power for the uplink.
    pub fn place_aps(&self, sta: Option<&str>) {
        let radios = self.radios();
        if radios.is_empty() {
            return;
        }
        let w = self.s.uci_show("wireless");
        let ap = match sta {
            Some(st) if radios.len() > 1 && radios.iter().any(|r| r == st) => radios
                .iter()
                .find(|r| *r != st)
                .cloned()
                .unwrap_or_default(),
            _ => radios
                .iter()
                .find(|r| self.radio_band(r) == 5)
                .unwrap_or(&radios[0])
                .clone(),
        };
        // Airplane Mode (the side switch) turns them off too; the uplink and Ethernet stay up
        let on = self.flag("satmux.main.wifi", true) && !self.flag("satmux.main.airplane", false);
        let shared =
            self.flag("satmux.main.shared_wifi", self.ssids().shared_enabled) && self.has_home();
        for r in &radios {
            for (net, want) in [("home", on), ("shared", on && shared)] {
                if w.get(&format!("wireless.satmux_{net}_{r}")).is_some() {
                    let dis = if want && *r == ap { "0" } else { "1" };
                    self.set(&format!("wireless.satmux_{net}_{r}.disabled={dis}"));
                }
            }
            let has_power = w
                .get(&format!("wireless.{r}"))
                .and_then(Value::as_obj)
                .is_some_and(|s| s.get("txpower").is_some());
            if *r == ap && Some(r.as_str()) != sta {
                self.set(&format!("wireless.{r}.txpower={AP_TXPOWER}"));
            } else if has_power {
                self.s.uci(&["delete", &format!("wireless.{r}.txpower")]);
            }
        }
    }

    /// A USB Wi-Fi adapter's radio (the second Wi-Fi uplink), or None.
    pub fn usb_radio(&self) -> Option<String> {
        let mut r: Vec<String> = self
            .s
            .uci_show("wireless")
            .iter()
            .filter(|(_, s)| {
                s.as_obj()
                    .is_some_and(|s| s.str(".type") == "wifi-device" && has_usb(s))
            })
            .map(|(n, _)| sec_name(n).to_string())
            .collect();
        r.sort();
        r.into_iter().next()
    }

    // ---- uplinks: what each one is doing, checked like an iPhone does, cached for 15 s
    fn iface_device(&self, iface: &str) -> (Option<String>, bool) {
        let (rc, out) = self.s.run(
            &[
                "ubus",
                "call",
                &format!("network.interface.{iface}"),
                "status",
            ],
            None,
            20.0,
        );
        if rc != 0 {
            return (None, false);
        }
        let Ok(Value::Obj(st)) = json::loads(&out) else {
            return (None, false);
        };
        let dev = [st.get("l3_device"), st.get("device")]
            .into_iter()
            .flatten()
            .find(|v| v.truthy())
            .map(Value::py_str);
        (dev, st.get("up").is_some_and(Value::truthy))
    }

    pub fn captive(&self, dev: &str) -> &'static str {
        let url = "http://captive.apple.com/hotspot-detect.html";
        // decided by the answer, not its body: many login pages send a bare redirect
        let (_, out) = self.s.run(
            &[
                "curl",
                "-s",
                "--interface",
                dev,
                "--max-time",
                "6",
                "-w",
                "\n%{http_code}",
                url,
            ],
            None,
            8.0,
        );
        let (body, code) = out.rsplit_once('\n').unwrap_or(("", out.as_str()));
        let code = code.trim();
        if code == "200" && body.contains("Success") {
            "online"
        } else if code.is_empty() || code == "000" {
            "down"
        } else {
            "portal"
        }
    }

    pub fn uplinks(&self, fresh: bool) -> R<Value> {
        let cache = jload_obj(self.s, UPLINK_CACHE);
        if !fresh && num(&cache, "t", 0.0) > self.s.now() - 15.0 {
            return cache.get("uplinks").cloned().ok_or_else(internal);
        }
        let login = self.login_status()?;
        let ssids = self.ssids();
        let usb = self.usb_radio();
        let status = jload_obj(self.s, STATUS);
        let mut out: Vec<Obj> = Vec::new();
        for (uid, kind, iface) in UPLINKS {
            if uid == "wifi2" && usb.is_none() {
                continue;
            }
            let (dev, up) = self.iface_device(iface);
            let mut u = obj! {"id" => uid, "kind" => kind, "state" => "down"};
            if kind == "wifi" {
                let sta = if uid == "wifi2" {
                    &ssids.sta2
                } else {
                    &ssids.sta
                }
                .clone()
                .unwrap_or_default();
                u.set("ssid", sta.get("ssid").cloned().unwrap_or("".into()));
                u.set(
                    "secure",
                    sta.get("encryption")
                        .is_some_and(|e| e.as_str() != Some("none")),
                );
                u.set("connections", 0i64);
            }
            if kind == "phone" {
                u.set("name", self.opt("satmux.main.phone_name", "Phone"));
                u.set("plugged", dev.as_deref().is_some_and(|d| !d.is_empty()));
                u.set(
                    "today",
                    self.daily()
                        .get("phone_bytes")
                        .cloned()
                        .unwrap_or(Value::Int(0)),
                );
            }
            let dev = dev.filter(|d| !d.is_empty());
            if let (Some(d), true) = (&dev, up) {
                let state = self.captive(d);
                u.set("state", state);
                let carriers = status
                    .get("uplinks")
                    .and_then(Value::as_obj)
                    .and_then(|x| x.get(d))
                    .filter(|x| x.truthy())
                    .and_then(Value::as_obj)
                    .and_then(|x| x.get("carriers").cloned())
                    .unwrap_or(Value::Int(0));
                u.set("connections", carriers);
                if state == "online" {
                    if let Some(rtt) = status.get("rtt_ms").filter(|v| v.truthy()) {
                        u.set("latency_ms", rtt.clone());
                    }
                }
            }
            if let Some(l) = &login {
                if dev.as_deref() == Some(l.dev.as_str()) {
                    u.set("state", "login");
                }
            }
            out.push(u);
        }
        // the phone waits while Wi-Fi or Ethernet is online
        if out
            .iter()
            .any(|x| x.str("kind") != "phone" && x.str("state") == "online")
        {
            for x in out.iter_mut() {
                if x.str("kind") == "phone" && x.str("state") == "online" {
                    x.set("state", "standby");
                }
            }
        }
        let out = Value::List(out.into_iter().map(Value::Obj).collect());
        self.s.write(
            UPLINK_CACHE,
            &json::dumps(&Value::Obj(
                obj! {"t" => self.s.now(), "uplinks" => out.clone()},
            )),
            0o644,
        )?;
        Ok(out)
    }

    pub fn login_status(&self) -> R<Option<Login>> {
        let (rc, out) = self
            .s
            .run(&["/usr/libexec/satmux/login.sh", "--status"], None, 20.0);
        let parts: Vec<&str> = out.split_whitespace().collect();
        if rc == 0 && parts.len() == 2 {
            return Ok(Some(Login {
                dev: parts[0].to_string(),
                seconds: py_int(&Value::from(parts[1]))?,
            }));
        }
        Ok(None)
    }

    // ---- Satmux Can't Connect: the uplink reaches the internet, no relay does
    pub fn reach(&self) -> Obj {
        jload_obj(self.s, REACH)
    }

    fn reach_state(&self) -> Value {
        self.reach().get("state").cloned().unwrap_or("ok".into())
    }

    pub fn blocked(&self) -> bool {
        self.reach().get("state").and_then(Value::as_str) == Some("blocked")
    }

    /// VPNs on this router, for Can't Connect: satmux sections of type vpn naming an OpenWrt interface
    /// that carries everything (option network, e.g. proto wireguard; option label), as [(id, name)].
    /// None by default.
    pub fn router_vpns(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, sec) in self.s.uci_show("satmux").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            let id = sec_name(name);
            let ok_id = (1..=32).contains(&id.len())
                && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
            if sec.str(".type") != "vpn" || sec.str("network").is_empty() || !ok_id {
                continue;
            }
            let label = sec
                .get("label")
                .map(Value::py_str)
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            out.push((
                id.to_string(),
                if label.is_empty() {
                    id.to_string()
                } else {
                    label
                },
            ));
        }
        out
    }

    pub fn router_vpns_value(&self) -> Value {
        Value::List(
            self.router_vpns()
                .into_iter()
                .map(|(id, name)| Value::Obj(obj! {"id" => id, "name" => name}))
                .collect(),
        )
    }

    /// The VPN on this router that Can't Connect's choice runs through, by name.
    fn reach_vpn(&self) -> Value {
        let reach = self.reach();
        let Some(id) = reach.get("vpn").and_then(Value::as_str) else {
            return Value::Null;
        };
        self.router_vpns()
            .into_iter()
            .find(|v| v.0 == id)
            .map_or(Value::Null, |v| v.1.into())
    }

    /// The uplink carrying traffic, or None.
    pub fn active_uplink(&self) -> Option<Uplink> {
        for (uid, iface) in BY_METRIC {
            let (dev, up) = self.iface_device(iface);
            let Some(dev) = dev.filter(|d| !d.is_empty() && up) else {
                continue;
            };
            let mut key = uid.to_string();
            let sta = match uid {
                "wifi" => Some("satmux_sta"),
                "wifi2" => Some("satmux_sta2"),
                _ => None,
            };
            if let Some(sta) = sta {
                key.push(':');
                key.push_str(
                    &self
                        .s
                        .uci(&["get", &format!("wireless.{sta}.ssid")])
                        .unwrap_or_default(),
                );
            }
            return Some(Uplink {
                iface: iface.to_string(),
                dev,
                key,
            });
        }
        None
    }

    /// Any of the relay's ports answers a TCP connection over this device.
    fn relay_reachable(&self, dev: &str) -> bool {
        let profile = self.s.read(PROFILE).unwrap_or_default();
        let Some((host, port)) = profile_relay(&profile) else {
            return true;
        };
        let mut ports = vec![port];
        for (k, v) in query_pairs(&profile) {
            if k == "alt" {
                ports.extend(v.split(',').filter_map(port_num));
            }
        }
        ports.extend(RELAY_PORTS);
        let mut seen = Vec::new();
        for p in ports {
            if seen.contains(&p) {
                continue;
            }
            seen.push(p);
            let url = format!("https://{host}:{p}/");
            let (_, out) = self.s.run(
                &[
                    "curl",
                    "-s",
                    "-k",
                    "-o",
                    "/dev/null",
                    "--interface",
                    dev,
                    "--connect-timeout",
                    "4",
                    "-m",
                    "6",
                    "-w",
                    "%{time_connect}",
                    &url,
                ],
                None,
                8.0,
            );
            let t = out.trim();
            if t.parse::<f64>().unwrap_or(0.0) > 0.0 {
                return true;
            }
        }
        false
    }

    fn set_reach(&self, doc: Obj) -> R<()> {
        self.s.write(REACH, &json::dumps(&Value::Obj(doc)), 0o644)?;
        Ok(())
    }

    /// Every minute (cron). No carrier for a minute while the uplink reaches the internet (not a
    /// login page) and no relay port answers: Can't Connect. Web pages go to the router page and
    /// nothing else leaves, until Try Again, carriers come back, or Use Without Satmux (which lasts
    /// until the uplink network changes).
    pub fn watch(&self) -> R<&'static str> {
        let now = self.s.now();
        let reach = self.reach();
        let state = reach.get("state").and_then(Value::as_str).unwrap_or("ok");
        if state == "direct" {
            if self
                .active_uplink()
                .is_some_and(|u| reach.get("uplink").and_then(Value::as_str) == Some(&u.key))
            {
                return Ok("direct");
            }
            self.s.spawn(&[GUARD, "off"]);
            self.set_reach(obj! {"state" => "ok", "zero_since" => now})?;
            return Ok("ok");
        }
        let status = jload_obj(self.s, STATUS);
        let fresh = num(&status, "time", 0.0) > now - 10.0;
        let working = self.opt("satmux.main.mode", "satmux") == "satmux"
            && self.s.read(PROFILE).is_some_and(|p| !p.is_empty())
            && self.setup_step() >= 4;
        if !working || (fresh && status.get("carriers").is_some_and(Value::truthy)) {
            if state == "blocked" {
                self.s.spawn(&[GUARD, "off"]);
            }
            if state != "ok" || reach.contains("zero_since") {
                self.set_reach(obj! {"state" => "ok"})?;
            }
            return Ok("ok");
        }
        if state == "blocked" {
            return Ok("blocked");
        }
        if !fresh {
            return Ok("ok");
        }
        let Some(zero) = reach.get("zero_since").and_then(Value::num) else {
            self.set_reach(obj! {"state" => "ok", "zero_since" => now})?;
            return Ok("ok");
        };
        if now - zero < 50.0 {
            return Ok("ok");
        }
        let Some(up) = self.active_uplink() else {
            return Ok("ok");
        };
        if self.captive(&up.dev) != "online" || self.relay_reachable(&up.dev) {
            return Ok("ok");
        }
        self.set_reach(obj! {"state" => "blocked", "since" => now, "uplink" => up.key})?;
        self.s.spawn(&[GUARD, "block"]);
        Ok("blocked")
    }

    /// The side switch (airplane.sh): Airplane Mode turns our networks off; the Wi-Fi uplink and
    /// Ethernet stay up.
    pub fn airplane(&self, on: bool) {
        self.set(&format!(
            "satmux.main.airplane={}",
            if on { "1" } else { "0" }
        ));
        self.place_aps(self.sta_radio().as_deref());
        self.commit(&["satmux", "wireless"]);
        self.s.spawn(&[WIFI_RELOAD]);
    }

    // ---- devices: DHCP leases, neighbours, names, reservations, per-device counters
    pub fn leases(&self) -> OMap<(String, String)> {
        let mut out = OMap::new();
        for line in self.s.read(LEASES).unwrap_or_default().lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() >= 4 && mac_ok(p[1]) {
                out.set(
                    p[1].to_lowercase(),
                    (
                        p[2].to_string(),
                        if p[3] == "*" {
                            String::new()
                        } else {
                            p[3].to_string()
                        },
                    ),
                );
            }
        }
        out
    }

    pub fn neighbours(&self) -> OMap<String> {
        let (rc, out) = self.s.run(&["ip", "-j", "neigh", "show"], None, 20.0);
        let rows = if rc == 0 {
            json::loads(&out).ok()
        } else {
            None
        };
        let mut res = OMap::new();
        for r in rows.as_ref().and_then(Value::as_list).into_iter().flatten() {
            let Some(r) = r.as_obj() else { continue };
            let Some(ll) = r
                .get("lladdr")
                .filter(|v| v.truthy())
                .and_then(Value::as_str)
            else {
                continue;
            };
            let dst = r.get("dst").and_then(Value::as_str).unwrap_or(":");
            let live = r.get("state").and_then(Value::as_list).is_some_and(|l| {
                l.iter()
                    .any(|s| matches!(s.as_str(), Some("REACHABLE" | "DELAY" | "PROBE" | "STALE")))
            });
            if !dst.contains(':') && live {
                res.set(ll.to_lowercase(), dst.to_string());
            }
        }
        res
    }

    pub fn reservations(&self) -> OMap<Res> {
        let mut out = OMap::new();
        for (name, sec) in self.s.uci_show("dhcp").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            let (Some(mac), Some(ipv)) = (
                sec.get("mac").filter(|v| v.truthy()),
                sec.get("ip").filter(|v| v.truthy()),
            ) else {
                continue;
            };
            if sec.str(".type") != "host" {
                continue;
            }
            let Some(ipv) = ipv.as_str() else { continue };
            let macs: Vec<String> = match mac {
                Value::List(l) => l.iter().map(Value::py_str).collect(),
                v => v.py_str().split_whitespace().map(str::to_string).collect(),
            };
            for m in macs {
                out.set(
                    m.to_lowercase(),
                    Res {
                        section: sec_name(name).to_string(),
                        ip: ipv.to_string(),
                        name: sec.get("name").cloned().unwrap_or("".into()),
                    },
                );
            }
        }
        out
    }

    pub fn known_devices(&self) -> R<OMap<Known>> {
        let mut out = OMap::new();
        for (name, sec) in self.s.uci_show("satmux").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            let mac = sec.get("mac").map(Value::py_str).unwrap_or_default();
            if sec.str(".type") == "device" && mac_ok(&mac) {
                let ls = sec.get("last_seen").cloned().unwrap_or("0".into());
                out.set(
                    mac.to_lowercase(),
                    Known {
                        section: sec_name(name).to_string(),
                        name: sec.get("name").cloned().unwrap_or("".into()),
                        kind: sec.get("kind").cloned().unwrap_or("".into()),
                        last_seen: if ls.truthy() { py_int(&ls)? } else { 0 },
                    },
                );
            }
        }
        Ok(out)
    }

    pub fn paused(&self) -> Vec<String> {
        let (rc, out) = self.s.run(
            &["nft", "-j", "list", "set", "inet", NFT_ACCT, "paused"],
            None,
            20.0,
        );
        if rc != 0 {
            return Vec::new();
        }
        nft_elements(&out)
            .iter()
            .map(|e| e.py_str().to_lowercase())
            .collect()
    }

    /// Per-IP bytes from the accounting sets, as {ip: [up, down]}.
    pub fn counters(&self) -> OMap<[i64; 2]> {
        let mut res: OMap<[i64; 2]> = OMap::new();
        for (i, name) in ["up", "down"].into_iter().enumerate() {
            let (rc, out) = self.s.run(
                &["nft", "-j", "list", "set", "inet", NFT_ACCT, name],
                None,
                20.0,
            );
            if rc != 0 {
                continue;
            }
            for (ipk, b) in nft_counters(&out) {
                if !res.contains(&ipk) {
                    res.set(ipk.clone(), [0, 0]);
                }
                res.get_mut(&ipk).unwrap()[i] = b;
            }
        }
        res
    }

    /// Rates since the last sample and today's totals per MAC (kept in /tmp).
    pub fn sample_traffic(
        &self,
        by_ip: &OMap<[i64; 2]>,
        ip_mac: &OMap<String>,
    ) -> R<(Pairs, Pairs)> {
        let pair = |v: &Value| -> [i64; 2] {
            let l = v.as_list().map(Vec::as_slice).unwrap_or(&[]);
            [
                l.first().and_then(Value::num).unwrap_or(0.0) as i64,
                l.get(1).and_then(Value::num).unwrap_or(0.0) as i64,
            ]
        };
        let to_map = |v: Option<&Value>| -> OMap<[i64; 2]> {
            OMap(
                v.and_then(Value::as_obj)
                    .map(|o| o.iter().map(|(k, v)| (k.clone(), pair(v))).collect())
                    .unwrap_or_default(),
            )
        };
        let now = self.s.now();
        let today = local_date(now);
        let st = jload_obj(self.s, ACCT);
        let prev = to_map(st.get("bytes"));
        let dt = now - num(&st, "t", 0.0);
        let mut totals = if st.get("date").and_then(Value::as_str) == Some(today.as_str()) {
            to_map(st.get("today"))
        } else {
            OMap::new()
        };
        let mut rates = if dt < 1.0 {
            to_map(st.get("rates"))
        } else {
            OMap::new()
        };
        for (ipk, [up, down]) in &by_ip.0 {
            let Some(mac) = ip_mac.get(ipk).filter(|m| !m.is_empty()) else {
                continue;
            };
            let [p_up, p_down] = prev.get(ipk).copied().unwrap_or([0, 0]); // counters start at zero when the table is created
            let (d_up, d_down) = if *up >= p_up && *down >= p_down {
                (up - p_up, down - p_down)
            } else {
                (*up, *down)
            }; // counters reset
            if !totals.contains(mac) {
                totals.set(mac.clone(), [0, 0]);
            }
            let t = totals.get_mut(mac).unwrap();
            t[0] += d_up;
            t[1] += d_down;
            if (1.0..=60.0).contains(&dt) {
                rates.set(
                    mac.clone(),
                    [
                        (d_up as f64 * 8.0 / dt) as i64,
                        (d_down as f64 * 8.0 / dt) as i64,
                    ],
                );
            }
        }
        if dt >= 1.0 {
            let doc = obj! {"t" => now, "date" => today, "bytes" => pairs_value(by_ip), "today" => pairs_value(&totals), "rates" => pairs_value(&rates)};
            self.s.write(ACCT, &json::dumps(&Value::Obj(doc)), 0o644)?;
        }
        Ok((rates, totals))
    }

    pub fn devices(&self) -> R<Vec<Value>> {
        let (lan, leases, neigh) = (self.lan_info()?, self.leases(), self.neighbours());
        let (known, res, paused) = (self.known_devices()?, self.reservations(), self.paused());
        let mut ip_mac: OMap<String> = OMap::new();
        for (m, (lip, _)) in &leases.0 {
            ip_mac.set(lip.clone(), m.clone());
        }
        for (m, nip) in &neigh.0 {
            ip_mac.set(nip.clone(), m.clone());
        }
        let (rates, totals) = self.sample_traffic(&self.counters(), &ip_mac)?;
        let (home, shared) = (net24(&lan.router_ip)?, net24(SHARED_NET)?);
        let now = self.s.now() as i64;
        let mut macs: Vec<&String> = leases
            .0
            .iter()
            .map(|x| &x.0)
            .chain(known.0.iter().map(|x| &x.0))
            .chain(res.0.iter().map(|x| &x.0))
            .collect();
        macs.sort();
        macs.dedup();
        let mut out = Vec::new();
        for mac in macs {
            let dip = neigh
                .get(mac)
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| leases.get(mac).map(|l| l.0.clone()))
                .unwrap_or_default();
            let addr = if dip.is_empty() { None } else { ip(&dip) };
            let network = if addr.is_some_and(|a| in_net(shared, a)) {
                "shared"
            } else {
                "home"
            };
            let online = neigh.contains(mac);
            let k = known.get(mac);
            let lease_name = leases.get(mac).map(|l| Value::from(l.1.as_str()));
            let name = [
                k.map(|k| k.name.clone()),
                res.get(mac).map(|r| r.name.clone()),
                lease_name,
            ]
            .into_iter()
            .flatten()
            .find(Value::truthy)
            .unwrap_or_else(|| Value::from(mac.to_uppercase()));
            let kind = k
                .map(|k| k.kind.clone())
                .filter(Value::truthy)
                .unwrap_or_else(|| guess_kind(&name.py_str()).into());
            let [up, down] = totals.get(mac).copied().unwrap_or([0, 0]);
            let [r_up, r_down] = rates.get(mac).copied().unwrap_or([0, 0]);
            let last_seen = if online {
                now
            } else {
                k.map_or(0, |k| k.last_seen)
            };
            let mut d = obj! {
                "mac" => mac.as_str(), "name" => name, "kind" => kind, "network" => network,
                "ip" => if online { dip.clone() } else { String::new() }, "online" => online, "rx_rate" => r_down, "tx_rate" => r_up,
                "today_rx" => down, "today_tx" => up, "reserved" => res.contains(mac), "paused" => paused.contains(mac),
                "last_seen" => last_seen, "since" => now,
            };
            if let Some(r) = res.get(mac) {
                d.set("reserved_ip", r.ip.as_str());
            }
            if addr.is_some_and(|a| !in_net(home, a) && !in_net(shared, a)) {
                continue;
            }
            out.push(Value::Obj(d));
        }
        Ok(out)
    }

    // ---- latency, carriers and today's saved round trips
    pub fn daily(&self) -> Obj {
        jload_obj(self.s, DAILY)
    }

    /// Every minute (cron) and on each state read: latency history and today's saved round trips.
    pub fn sample(&self) -> R<(Obj, Obj)> {
        let now = self.s.now();
        let status = jload_obj(self.s, STATUS);
        let fresh = num(&status, "time", 0.0) > now - 10.0;
        let mut lat = match jload(self.s, LATENCY) {
            Some(Value::Obj(o)) => o,
            Some(_) => return Err(internal()),
            None => obj! {"series" => Value::List(vec![])},
        };
        let minute = (now / 60.0).floor() as i64;
        let rtt = status.get("rtt_ms").filter(|v| v.truthy());
        if let (true, Some(rtt), false) = (
            fresh,
            rtt,
            lat.get("minute").and_then(Value::num) == Some(minute as f64),
        ) {
            let r = rtt.num().ok_or_else(internal)?;
            let mut series = lat
                .get("series")
                .and_then(Value::as_list)
                .cloned()
                .unwrap_or_default();
            series.push(Value::Int(py_round(r)));
            let skip = series.len().saturating_sub(60);
            lat.set("series", Value::List(series.split_off(skip)));
            lat.set("minute", minute);
            self.s
                .write(LATENCY, &json::dumps(&Value::Obj(lat.clone())), 0o644)?;
        }
        let mut d = self.daily();
        let today = local_date(now);
        if d.get("date").and_then(Value::as_str) != Some(today.as_str()) {
            let keep = |k: &str| d.get(k).cloned().unwrap_or(Value::Int(0));
            d = obj! {"date" => today, "rtt_saved" => 0i64, "opens" => 0i64, "last_rtt_saved" => keep("last_rtt_saved"), "last_opens" => keep("last_opens")};
        }
        if fresh {
            for key in ["rtt_saved", "opens"] {
                let cur = py_int(status.get(key).unwrap_or(&Value::Int(0)))?;
                let lk = format!("last_{key}");
                let last = py_int(d.get(&lk).unwrap_or(&Value::Int(0)))?;
                let add = if cur >= last { cur - last } else { cur }; // the client restarted
                let total = match d.get(key) {
                    None => Value::Int(add),
                    Some(Value::Int(n)) => Value::Int(n + add),
                    Some(v) => Value::Float(v.num().ok_or_else(internal)? + add as f64),
                };
                d.set(key, total);
                d.set(lk, cur);
            }
        }
        self.s
            .write(DAILY, &json::dumps(&Value::Obj(d.clone())), 0o644)?;
        Ok((lat, d))
    }

    pub fn latency(&self) -> R<Value> {
        let (lat, _) = self.sample()?;
        let series = lat.get("series").cloned().unwrap_or(Value::List(vec![]));
        let status = jload_obj(self.s, STATUS);
        let now_ms = if num(&status, "time", 0.0) > self.s.now() - 10.0 {
            status.get("rtt_ms").cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let items = series.as_list().cloned().unwrap_or_default();
        if items.is_empty() {
            return Ok(Value::Obj(
                obj! {"now_ms" => now_ms, "typical_ms" => Value::Null, "series" => Value::List(vec![])},
            ));
        }
        let mut q: Vec<f64> = items
            .iter()
            .map(|v| v.num().ok_or_else(internal))
            .collect::<R<_>>()?;
        q.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = q.len();
        let typical = vec![
            Value::Int(py_round(q[(n as f64 * 0.25) as usize])),
            Value::Int(py_round(q[(n - 1).min((n as f64 * 0.75) as usize)])),
        ];
        Ok(Value::Obj(
            obj! {"now_ms" => now_ms, "typical_ms" => Value::List(typical), "series" => series},
        ))
    }

    // ---- state
    pub fn state(&self) -> R<Obj> {
        let step = self.setup_step();
        let w = self.ssids();
        let suf = self.suffix();
        let status = jload_obj(self.s, STATUS);
        let fresh = num(&status, "time", 0.0) > self.s.now() - 10.0;
        let login = self.login_status()?;
        let uplinks = self.uplinks(false)?;
        let (_, daily) = self.sample()?;
        let speed = jload_obj(self.s, SPEED_RUN);
        let running = speed.get("running").is_some_and(Value::truthy)
            && num(&speed, "t", 0.0) > self.s.now() - 120.0;
        let setup = obj! {
            "step" => step, "default_home" => format!("satmux-{suf}"),
            "default_home_pass" => if step == 1 { self.label_password() } else { String::new() },
        };
        let mode = self.opt("satmux.main.mode", "satmux");
        let has_profile = self.s.read(PROFILE).is_some_and(|p| !p.is_empty());
        let exit = if has_profile {
            Value::from(self.opt("satmux.main.exit_name", "Home"))
        } else {
            Value::Null
        };
        let has_profile = self.s.read(PROFILE).is_some_and(|p| !p.is_empty());
        let login = login.map_or(Value::Null, |l| {
            Value::Obj(obj! {"uplink" => "wifi", "seconds" => l.seconds})
        });
        let networks = obj! {
            "home" => obj! {"ssid" => if w.home.truthy() { w.home.clone() } else { format!("satmux-{suf}").into() }, "enabled" => true},
            // the second network: only with a home connection; named after the main one and its exit
            // until given a name of its own
            "shared" => obj! {"ssid" => self.shared_ssid(), "available" => self.has_home(), "enabled" => w.shared_enabled && self.has_home(),
                              "exit" => self.shared_exit(), "custom_name" => self.custom_name()},
        };
        let devices = self.devices()?;
        let lan = self.lan_info()?.to_value();
        let version = self
            .s
            .read("/usr/share/satmux/VERSION")
            .unwrap_or_default()
            .trim()
            .to_string();
        let settings = obj! {
            "use_phone" => self.flag("satmux.main.use_phone", true), "join_known" => self.flag("satmux.main.join_known", true),
            "auto_update" => self.flag("satmux.main.auto_update", true), "vpn" => self.flag("satmux.main.vpn", true),
            "version" => if version.is_empty() { "0.0.0".to_string() } else { version },
            "update_checked" => Value::Null, "update_available" => Value::Null,
        };
        let known = self.known_networks();
        let latency = self.latency()?;
        let stats = self.stats(&daily);
        let speedtest = obj! {
            "running" => running, "phase" => speed.get("phase").cloned().unwrap_or("".into()),
            "progress" => speed.get("progress").cloned().unwrap_or(Value::Int(0)),
            "results" => jload(self.s, SPEEDTESTS).unwrap_or(Value::List(vec![])),
        };
        let model = self
            .s
            .read("/tmp/sysinfo/model")
            .unwrap_or_default()
            .trim()
            .to_string();
        let pick = |k: &str, d: Value| {
            if fresh {
                status.get(k).cloned().unwrap_or(d)
            } else {
                d
            }
        };
        let diag = obj! {
            "relay" => pick("relay", Value::Null), "carriers" => pick("carriers", Value::Int(0)),
            "wanted" => status.get("wanted").cloned().unwrap_or(Value::Int(12)), "streams" => pick("streams", Value::Int(0)),
            "rtt_ms" => Value::Null, "model" => if model.is_empty() { "Router".to_string() } else { model },
            "serial" => self.serial(), "firmware" => self.firmware(), "uptime" => self.uptime(), "mem_free" => self.mem_free(),
        };
        Ok(obj! {
            "setup" => setup, "mode" => mode, "exit" => exit, "has_profile" => has_profile,
            "wifi" => self.flag("satmux.main.wifi", true), "airplane" => self.flag("satmux.main.airplane", false),
            "reach" => self.reach_state(), "reach_vpn" => self.reach_vpn(), "vpns" => self.router_vpns_value(),
            "login" => login, "uplinks" => uplinks,
            "networks" => networks, "exits" => self.exits_value(), "devices" => Value::List(devices), "lan" => lan, "settings" => settings,
            "known_networks" => Value::List(known), "latency" => latency, "stats" => stats, "speedtest" => speedtest, "diag" => diag,
        })
    }

    fn stats(&self, daily: &Obj) -> Obj {
        let mut o = obj! {
            "rtt_saved" => daily.get("rtt_saved").cloned().unwrap_or(Value::Int(0)),
            "opens" => daily.get("opens").cloned().unwrap_or(Value::Int(0)),
        };
        for (k, v) in self.traffic_today().0 {
            o.set(k, v);
        }
        o
    }

    fn traffic_today(&self) -> Obj {
        let st = jload_obj(self.s, ACCT);
        let today = local_date(self.s.now());
        let (mut up, mut down) = (0i64, 0i64);
        if st.get("date").and_then(Value::as_str) == Some(today.as_str()) {
            for (_, v) in st
                .get("today")
                .and_then(Value::as_obj)
                .map(|o| o.0.clone())
                .unwrap_or_default()
            {
                let l = v.as_list().cloned().unwrap_or_default();
                up += l.first().and_then(Value::num).unwrap_or(0.0) as i64;
                down += l.get(1).and_then(Value::num).unwrap_or(0.0) as i64;
            }
        }
        obj! {"today_rx" => down, "today_tx" => up, "by_uplink" => Value::List(vec![])}
    }

    pub fn known_networks(&self) -> Vec<Value> {
        self.s
            .uci_show("satmux")
            .iter()
            .filter_map(|(_, sec)| {
                let sec = sec.as_obj()?;
                (sec.str(".type") == "network")
                    .then(|| sec.get("ssid").cloned())
                    .flatten()
                    .filter(Value::truthy)
            })
            .collect()
    }

    fn firmware(&self) -> String {
        let rel = self.s.read("/etc/openwrt_release").unwrap_or_default();
        let ver = rel
            .split("DISTRIB_RELEASE='")
            .nth(1)
            .and_then(|r| r.split_once('\''))
            .map(|(v, _)| v)
            .filter(|v| !v.is_empty());
        let gl = self
            .s
            .read("/etc/glversion")
            .unwrap_or_default()
            .trim()
            .to_string();
        let parts: Vec<String> = [
            gl,
            ver.map(|v| format!("(OpenWrt {v})")).unwrap_or_default(),
        ]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect();
        if parts.is_empty() {
            "OpenWrt".into()
        } else {
            parts.join(" ")
        }
    }

    fn uptime(&self) -> String {
        let raw = self.s.read("/proc/uptime").unwrap_or_else(|| "0".into());
        let Some(secs) = raw
            .split_whitespace()
            .next()
            .and_then(|t| t.parse::<f64>().ok())
        else {
            return String::new();
        };
        let secs = secs as i64;
        let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
        let unit = |n: i64, w: &str| format!("{n} {w}{}", if n != 1 { "s" } else { "" });
        let mut parts = Vec::new();
        if d != 0 {
            parts.push(unit(d, "day"));
        }
        if h != 0 {
            parts.push(unit(h, "hour"));
        }
        parts.push(unit(m, "minute"));
        parts.truncate(2);
        parts.join(", ")
    }

    fn mem_free(&self) -> String {
        let m = self.s.read("/proc/meminfo").unwrap_or_default();
        for line in m.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Ok(kb) = rest
                    .trim_start()
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("")
                    .parse::<i64>()
                {
                    if rest.starts_with(char::is_whitespace) {
                        return format!("{} MB", kb / 1024);
                    }
                }
            }
        }
        String::new()
    }

    // ---- Wi-Fi scan
    /// Networks seen by the radios of one Wi-Fi uplink (built-in, or the USB adapter for wifi2).
    /// What to scan a radio through, and the temporary interface to remove afterwards.
    /// A station scans every channel; an access point only its own channel list (the 5 GHz radio
    /// would miss a plane on 149), so a radio without a station gets a temporary one. A radio with
    /// no interface at all scans by its own name (iwinfo adds a station for it).
    fn scan_device(&self, name: &str, radio: &Value) -> (String, Option<String>) {
        let ifaces: Vec<Obj> = radio
            .as_obj()
            .and_then(|r| r.get("interfaces"))
            .and_then(Value::as_list)
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|i| i.as_obj().cloned())
            .filter(|i| i.get("ifname").is_some_and(Value::truthy))
            .collect();
        for i in &ifaces {
            let mode = i
                .get("config")
                .and_then(Value::as_obj)
                .and_then(|c| c.get("mode"))
                .map(Value::py_str);
            if mode.as_deref() == Some("sta") {
                return (i.str("ifname").to_string(), None);
            }
        }
        let Some(first) = ifaces.first() else {
            return (name.to_string(), None);
        };
        let ifname = first.str("ifname").to_string();
        let phy = self
            .s
            .read(&format!("/sys/class/net/{ifname}/phy80211/name"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let tmp: String = format!("scan-{name}").chars().take(15).collect();
        self.s.run(&["iw", "dev", &tmp, "del"], None, 10.0); // left over from a scan cut short
        if !phy.is_empty()
            && self
                .s
                .run(
                    &[
                        "iw",
                        "phy",
                        &phy,
                        "interface",
                        "add",
                        &tmp,
                        "type",
                        "managed",
                    ],
                    None,
                    10.0,
                )
                .0
                == 0
        {
            if self.s.run(&["ip", "link", "set", &tmp, "up"], None, 10.0).0 == 0 {
                return (tmp.clone(), Some(tmp));
            }
            self.s.run(&["iw", "dev", &tmp, "del"], None, 10.0);
        }
        (ifname, None)
    }

    /// Scan the radio's channels a few at a time: with an access point on the same radio
    /// (MT7615), one long scan returns only cached results or hangs, while 4 channels answer in
    /// under a second. Radar (DFS) channels are skipped: they need passive scanning and planes don't
    /// use them. Only networks seen in this scan count (iw also prints its cache). Rows in iwinfo's
    /// format.
    fn iw_scan(&self, dev: &str) -> Vec<Value> {
        let (_, info) = self.s.run(&["iw", "dev", dev, "info"], None, 10.0);
        let wiphy = info
            .split_whitespace()
            .skip_while(|w| *w != "wiphy")
            .nth(1)
            .map(String::from);
        let mut freqs: Vec<String> = vec![];
        if let Some(n) = wiphy {
            let (_, ch) = self
                .s
                .run(&["iw", "phy", &format!("phy{n}"), "channels"], None, 10.0);
            // one block per channel: its "* 5180 MHz [36]" line and the indented lines after it
            let mut blocks: Vec<String> = vec![];
            for line in ch.lines() {
                if line.trim_start().starts_with('*') {
                    blocks.push(line.to_string());
                } else if let Some(b) = blocks.last_mut() {
                    b.push('\n');
                    b.push_str(line);
                }
            }
            for b in blocks {
                if b.contains("disabled") || b.contains("Radar detection") || b.contains("No IR") {
                    continue;
                }
                let first = b.lines().next().unwrap_or("");
                if !first.contains(" MHz [") {
                    continue;
                }
                if let Some(f) = first
                    .trim()
                    .trim_start_matches('*')
                    .split_whitespace()
                    .next()
                {
                    freqs.push(f.split('.').next().unwrap_or(f).to_string());
                }
            }
        }
        let chunks: Vec<Vec<String>> = if freqs.is_empty() {
            vec![vec![]]
        } else {
            freqs.chunks(4).map(<[String]>::to_vec).collect()
        };
        // bss -> (fresh, row); a later chunk prints earlier finds again from the cache
        let mut found: Vec<(String, bool, Obj)> = vec![];
        for chunk in chunks {
            let mut cmd: Vec<&str> = vec!["timeout", "8", "iw", "dev", dev, "scan"];
            if !chunk.is_empty() {
                cmd.push("freq");
                cmd.extend(chunk.iter().map(String::as_str));
            }
            let (mut rc, mut out) = (1, String::new());
            for _ in 0..3 {
                (rc, out) = self.s.run(&cmd, None, 10.0);
                if rc != 240 {
                    break; // 240: busy with another scan
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            if rc != 0 {
                continue;
            }
            let mut rows: Vec<(String, bool, Obj)> = vec![];
            for line in out.lines() {
                let t = line.trim();
                if let Some(rest) = line.strip_prefix("BSS ") {
                    let bss = rest.split('(').next().unwrap_or("").trim().to_string();
                    rows.push((
                        bss,
                        true,
                        obj! {"ssid" => "", "quality" => 0i64, "quality_max" => 70i64,
                        "channel" => 0i64, "encryption" => Value::Obj(obj! {"enabled" => false})},
                    ));
                    continue;
                }
                let Some((_, fresh, cur)) = rows.last_mut() else {
                    continue;
                };
                if let Some(v) = t.strip_prefix("freq:") {
                    if let Ok(f) = v.trim().parse::<f64>() {
                        let ch = if f < 3000.0 {
                            (f - 2407.0) / 5.0
                        } else {
                            (f - 5000.0) / 5.0
                        };
                        cur.set("channel", Value::Int(ch as i64));
                    }
                } else if let Some(v) = t.strip_prefix("signal:") {
                    if let Some(d) = v
                        .split_whitespace()
                        .next()
                        .and_then(|d| d.parse::<f64>().ok())
                    {
                        cur.set("quality", Value::Int(((d + 110.0) as i64).clamp(0, 70)));
                    }
                } else if let Some(v) = t
                    .strip_prefix("last seen:")
                    .and_then(|v| v.strip_suffix("ms ago"))
                {
                    // not the "[boottime]" line
                    if let Ok(ms) = v.trim().parse::<i64>() {
                        *fresh = ms <= 1500;
                    }
                } else if let Some(v) = t.strip_prefix("SSID:") {
                    cur.set("ssid", Value::from(v.trim()));
                } else if t.starts_with("RSN:")
                    || t.starts_with("WPA:")
                    || (t.starts_with("capability:") && t.contains("Privacy"))
                {
                    cur.set("encryption", Value::Obj(obj! {"enabled" => true}));
                }
            }
            for (bss, fresh, row) in rows {
                match found.iter_mut().find(|(b, _, _)| *b == bss) {
                    Some(slot) if fresh => *slot = (bss, fresh, row),
                    Some(_) => {}
                    None => found.push((bss, fresh, row)),
                }
            }
        }
        found
            .into_iter()
            .filter(|(_, fresh, _)| *fresh)
            .map(|(_, _, row)| Value::Obj(row))
            .collect()
    }

    pub fn scan(&self, uplink: &str) -> Value {
        let mine: Vec<String> = if uplink == "wifi2" {
            self.usb_radio().into_iter().collect()
        } else {
            self.radios()
        };
        let (rc, out) = self
            .s
            .run(&["ubus", "call", "network.wireless", "status"], None, 20.0);
        let radios = if rc == 0 {
            json::loads(&out)
                .ok()
                .and_then(|v| v.as_obj().cloned())
                .unwrap_or_default()
        } else {
            Obj::new()
        };
        let mut seen: OMap<(f64, Obj)> = OMap::new();
        let mut bands: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
        for (name, radio) in radios.iter() {
            if !mine.contains(name) {
                continue;
            }
            let (dev, tmp) = self.scan_device(name, radio);
            {
                let (rc, res) = if let Some(t) = &tmp {
                    let rows = self.iw_scan(t);
                    self.s.run(&["iw", "dev", t, "del"], None, 10.0);
                    (
                        0,
                        json::dumps(&Value::Obj(obj! {"results" => Value::List(rows)})),
                    )
                } else {
                    let arg = json::dumps(&Value::Obj(obj! {"device" => dev.as_str()}));
                    let (rc, res) =
                        self.s
                            .run(&["ubus", "call", "iwinfo", "scan", &arg], None, 30.0);
                    if rc != 0 && dev != *name {
                        // a listed interface that never started: scan by the radio's name
                        let arg = json::dumps(&Value::Obj(obj! {"device" => name.as_str()}));
                        self.s
                            .run(&["ubus", "call", "iwinfo", "scan", &arg], None, 30.0)
                    } else {
                        (rc, res)
                    }
                };
                let rows = if rc == 0 {
                    json::loads(&res).ok().and_then(|v| {
                        v.as_obj()
                            .and_then(|o| o.get("results"))
                            .and_then(Value::as_list)
                            .cloned()
                    })
                } else {
                    None
                };
                for r in rows.unwrap_or_default() {
                    let Some(r) = r.as_obj() else { continue };
                    let Some(ssid) = r.get("ssid").filter(|v| v.truthy()).map(Value::py_str) else {
                        continue;
                    };
                    let quality = r
                        .get("quality")
                        .filter(|v| v.truthy())
                        .and_then(Value::num)
                        .unwrap_or(0.0);
                    let qmax = r
                        .get("quality_max")
                        .filter(|v| v.truthy())
                        .and_then(Value::num)
                        .unwrap_or(70.0);
                    let q = quality / qmax.max(1.0);
                    let enc = r
                        .get("encryption")
                        .filter(|v| v.truthy())
                        .and_then(Value::as_obj)
                        .cloned()
                        .unwrap_or_default();
                    let ch = r
                        .get("channel")
                        .filter(|v| v.truthy())
                        .and_then(Value::num)
                        .unwrap_or(0.0);
                    let five = r.get("band").and_then(Value::num) == Some(5.0) || ch > 14.0;
                    *bands.entry(ssid.clone()).or_default() |= if five { 2 } else { 1 };
                    let better = seen.get(&ssid).is_none_or(|(cur, _)| q > *cur);
                    if better {
                        let channel = r
                            .get("channel")
                            .filter(|v| v.truthy())
                            .and_then(Value::num)
                            .unwrap_or(0.0);
                        let band =
                            if r.get("band").and_then(Value::num) == Some(5.0) || channel > 14.0 {
                                5
                            } else {
                                2
                            };
                        let signal = py_round_to(q.min(1.0), 2);
                        let n = obj! {"ssid" => ssid.as_str(), "secure" => enc.get("enabled").is_some_and(Value::truthy), "signal" => signal, "band" => band as i64};
                        seen.set(ssid, (signal, n));
                    }
                }
            }
        }
        let mut nets: Vec<(f64, Obj)> = seen.0.into_iter().map(|(_, v)| v).collect();
        for (_, n) in nets.iter_mut() {
            let b = bands.get(n.str("ssid")).copied().unwrap_or(0);
            n.set("band", Value::Int(if b & 1 != 0 { 2 } else { 5 }));
        }
        nets.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        Value::Obj(
            obj! {"networks" => Value::List(nets.into_iter().map(|(_, n)| Value::Obj(n)).collect())},
        )
    }

    // ---- actions
    pub fn act(&self, action: &str, b: &Value) -> R<Value> {
        let empty = Obj::new();
        let b = b.as_obj().unwrap_or(&empty);
        if action == "shared" {
            return self.a_shared(b);
        }
        match action {
            "mode" => self.a_mode(b),
            "login" => self.a_login(b),
            "login_stop" => self.a_login_stop(),
            "settings" => self.a_settings(b),
            "wifi" => self.a_wifi(b),
            "network" => self.a_network(b),
            "device" => self.a_device(b),
            "forget" => self.a_forget(b),
            "forget_network" => self.a_forget_network(b),
            "lan" => self.a_lan(b),
            "password" => self.set_password(b.get("password")),
            "restart" => {
                self.s.spawn(&["sh", "-c", "sleep 2; reboot"]);
                Ok(())
            }
            "erase" => {
                self.s
                    .spawn(&["sh", "-c", "sleep 2; firstboot -y && reboot"]);
                Ok(())
            }
            "update" => err("No update available."),
            "join" => self.a_join(b),
            "setup_wifi" => self.a_setup_wifi(b),
            "profile" => self.a_profile(b),
            "setup_done" => {
                self.set("satmux.main.setup_step=4");
                self.commit(&["satmux"]);
                Ok(())
            }
            "speedtest" => self.a_speedtest(),
            "shared_exit" => self.a_shared_exit(b),
            "try_again" => self.a_try_again(),
            "use_direct" => self.a_use_direct(),
            "use_vpn" => self.a_use_vpn(b),
            _ => err_at("Unknown action.", 404),
        }?;
        Ok(Value::Obj(obj! {"ok" => true}))
    }

    fn commit(&self, configs: &[&str]) {
        for c in configs {
            self.s.uci(&["commit", c]);
        }
    }

    fn a_mode(&self, b: &Obj) -> R<()> {
        let Some(mode) = b
            .get("mode")
            .and_then(Value::as_str)
            .filter(|m| ["satmux", "off"].contains(m))
        else {
            return err("Unknown mode.");
        };
        self.set(&format!("satmux.main.mode={mode}"));
        self.commit(&["satmux"]);
        self.s.spawn(&["/etc/init.d/satmux", "restart"]);
        Ok(())
    }

    fn a_login(&self, b: &Obj) -> R<()> {
        let up = b.get("uplink").and_then(Value::as_str);
        let Some((_, _, iface)) = UPLINKS.iter().find(|(u, _, _)| Some(*u) == up) else {
            return err("Unknown connection.");
        };
        let (rc, out) = self
            .s
            .run(&["/usr/libexec/satmux/login.sh", iface, "5"], None, 20.0);
        if rc != 0 {
            let m = out.trim();
            return err(if m.is_empty() {
                "Can't start login."
            } else {
                m
            });
        }
        self.s.write(UPLINK_CACHE, "{}", 0o644)?;
        Ok(())
    }

    fn a_login_stop(&self) -> R<()> {
        self.s
            .run(&["/usr/libexec/satmux/login.sh", "--stop"], None, 20.0);
        self.s.write(UPLINK_CACHE, "{}", 0o644)?;
        Ok(())
    }

    fn a_settings(&self, b: &Obj) -> R<()> {
        for k in ["use_phone", "join_known", "auto_update", "vpn"] {
            if let Some(v) = b.get(k) {
                self.set(&format!(
                    "satmux.main.{k}={}",
                    if v.truthy() { "1" } else { "0" }
                ));
            }
        }
        self.commit(&["satmux"]);
        if b.get("vpn").is_some() {
            // the router's UDP and VPN rules (uci only now)
            self.s.spawn(&["/etc/init.d/satmux", "restart"]);
        }
        if let Some(v) = b.get("use_phone") {
            self.set(&format!(
                "network.tethering.auto={}",
                if v.truthy() { "1" } else { "0" }
            ));
            self.commit(&["network"]);
            self.s
                .spawn(&[if v.truthy() { "ifup" } else { "ifdown" }, "tethering"]);
        }
        Ok(())
    }

    /// The -home network on or off. The first time it comes on it gets a new password, shown once.
    fn a_shared(&self, b: &Obj) -> R<Value> {
        let on = b.get("enabled").is_some_and(Value::truthy);
        if on && !self.has_home() {
            return err("No home connection.");
        }
        let mut out = obj! {"ok" => true};
        if on && self.opt("satmux.shared.keyed", "") != "1" {
            let pw = self.home_password();
            let w = self.s.uci_show("wireless");
            for r in self.radios() {
                if w.get(&format!("wireless.satmux_shared_{r}")).is_some() {
                    self.set(&format!("wireless.satmux_shared_{r}.key={pw}"));
                }
            }
            self.set("satmux.shared.keyed=1");
            out.set("password", pw);
        }
        if self.opt_opt("satmux.shared.exit").is_none() {
            self.set("satmux.shared.exit=home");
        }
        self.set(&format!(
            "satmux.main.shared_wifi={}",
            if on { "1" } else { "0" }
        ));
        self.place_aps(self.sta_radio().as_deref());
        self.commit(&["satmux", "wireless"]);
        self.s
            .spawn(&["sh", "-c", "wifi reload; /etc/init.d/satmux restart"]);
        Ok(Value::Obj(out))
    }

    /// The router's own Wi-Fi networks; off = Ethernet only. The -home network comes back as it was.
    fn a_wifi(&self, b: &Obj) -> R<()> {
        let on = b.get("enabled").is_some_and(Value::truthy);
        let bit = |x: bool| if x { "1" } else { "0" };
        if self.opt_opt("satmux.main.shared_wifi").is_none() {
            // routers set up before this kept it in wireless only
            self.set(&format!(
                "satmux.main.shared_wifi={}",
                bit(self.ssids().shared_enabled)
            ));
        }
        self.set(&format!("satmux.main.wifi={}", bit(on)));
        self.place_aps(self.sta_radio().as_deref());
        self.commit(&["satmux", "wireless"]);
        self.s.spawn(&[WIFI_RELOAD]);
        Ok(())
    }

    fn a_network(&self, b: &Obj) -> R<()> {
        let Some(net) = b
            .get("net")
            .and_then(Value::as_str)
            .filter(|n| *n == "home" || *n == "shared")
        else {
            return err("Unknown network.");
        };
        // the main network's name and password, or the second network's name and password. The second
        // network's name follows the main one and its exit until it is given a name of its own; typing
        // the followed name again makes it follow.
        let named = net == "home" || b.get("ssid").is_some_and(|v| *v != Value::Null);
        if named {
            check_ssid(b.get("ssid"))?;
        }
        if net == "home" && b.str("ssid").trim().len() > 27 {
            return err("Name too long."); // room for "-home"
        }
        check_pass(b.get("pass"), !named)?;
        let w = self.s.uci_show("wireless");
        let ssid = named.then(|| b.str("ssid").trim().to_string());
        let shared_ssid = if net == "home" && !self.custom_name() {
            Some(self.follow_ssid(ssid.as_deref(), None))
        } else if net == "shared" {
            ssid.clone()
        } else {
            None
        };
        let pass = b.get("pass").filter(|v| v.truthy()).map(Value::py_str);
        for r in self.radios() {
            if let (true, Some(ssid)) = (net == "home", &ssid) {
                self.set(&format!("wireless.satmux_home_{r}.ssid={ssid}"));
            }
            if let Some(sh) = shared_ssid.as_deref().filter(|s| !s.is_empty()) {
                if w.get(&format!("wireless.satmux_shared_{r}")).is_some() {
                    self.set(&format!("wireless.satmux_shared_{r}.ssid={sh}"));
                }
            }
            if let Some(p) = &pass {
                self.set(&format!("wireless.satmux_{net}_{r}.key={p}"));
            }
        }
        if net == "shared" {
            if let Some(ssid) = &ssid {
                let same = *ssid == self.follow_ssid(None, None);
                self.set(&format!(
                    "satmux.shared.custom_name={}",
                    if same { "0" } else { "1" }
                ));
            }
            if pass.is_some() {
                self.set("satmux.shared.keyed=1");
            }
            self.commit(&["satmux"]);
        }
        self.commit(&["wireless"]);
        self.s.spawn(&[WIFI_RELOAD]);
        Ok(())
    }

    /// Where the second network exits. Its name follows unless it has one of its own; the password
    /// stays. Its client restarts on the new exit.
    fn a_shared_exit(&self, b: &Obj) -> R<()> {
        let exits = self.exits();
        let Some(ex) = b
            .get("exit")
            .and_then(Value::as_str)
            .filter(|ex| exits.iter().any(|e| e.0 == *ex))
        else {
            return err("Unknown exit.");
        };
        let renamed =
            !self.custom_name() && self.follow_ssid(None, Some(ex)) != self.follow_ssid(None, None);
        self.set(&format!("satmux.shared.exit={ex}"));
        if renamed {
            self.set_shared_ssid(&self.follow_ssid(None, Some(ex)));
        }
        self.commit(&["satmux", "wireless"]);
        if renamed {
            self.s.spawn(&[WIFI_RELOAD]);
        }
        self.s.spawn(&["/etc/init.d/satmux", "restart"]);
        Ok(())
    }

    /// Can't Connect: try the relay again (Use Without Satmux ends too).
    fn a_try_again(&self) -> R<()> {
        if self.reach_state() != Value::from("ok") {
            self.s.spawn(&[GUARD, "off"]);
        }
        self.set_reach(obj! {"state" => "ok", "zero_since" => self.s.now()})?;
        self.s.spawn(&["/etc/init.d/satmux", "restart"]);
        Ok(())
    }

    /// Can't Connect: Use Without Satmux, until the uplink network changes.
    fn a_use_direct(&self) -> R<()> {
        if !self.blocked() {
            return err("Satmux is connected.");
        }
        let Some(up) = self.active_uplink() else {
            return err("No internet connection.");
        };
        self.s.spawn(&[GUARD, "direct", &up.iface]);
        self.set_reach(obj! {"state" => "direct", "since" => self.s.now(), "uplink" => up.key})?;
        Ok(())
    }

    /// Can't Connect: Use <VPN>, a VPN on this router: everything leaves through its interface, until
    /// the uplink network changes.
    fn a_use_vpn(&self, b: &Obj) -> R<()> {
        if !self.blocked() {
            return err("Satmux is connected.");
        }
        let Some(id) = b
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| self.router_vpns().iter().any(|v| v.0 == *id))
        else {
            return err("Unknown VPN.");
        };
        let Some(up) = self.active_uplink() else {
            return err("No internet connection.");
        };
        let net = self.opt(&format!("satmux.{id}.network"), "");
        self.s.spawn(&[GUARD, "direct", &net]);
        self.set_reach(
            obj! {"state" => "direct", "since" => self.s.now(), "uplink" => up.key, "vpn" => id},
        )?;
        Ok(())
    }

    fn a_device(&self, b: &Obj) -> R<()> {
        let mac = b
            .get("mac")
            .cloned()
            .unwrap_or("".into())
            .py_str()
            .to_lowercase();
        if !mac_ok(&mac) {
            return err("Unknown device.");
        }
        let known_all = self.known_devices()?;
        let known = known_all.get(&mac);
        let sec = known.map_or_else(
            || format!("dev_{}", mac.replace(':', "")),
            |k| k.section.clone(),
        );
        if known.is_none() {
            self.set(&format!("satmux.{sec}=device"));
            self.set(&format!("satmux.{sec}.mac={mac}"));
        }
        if let Some(n) = b.get("name").filter(|v| v.truthy()) {
            let name = chars_upto(n.py_str().trim(), 64);
            self.set(&format!("satmux.{sec}.name={name}"));
        }
        if let Some(p) = b.get("paused") {
            self.set(&format!(
                "satmux.{sec}.paused={}",
                if p.truthy() { "1" } else { "0" }
            ));
            let verb = if p.truthy() { "add" } else { "delete" };
            self.s.run(
                &[
                    "nft",
                    verb,
                    "element",
                    "inet",
                    NFT_ACCT,
                    "paused",
                    &format!("{{ {mac} }}"),
                ],
                None,
                20.0,
            );
        }
        self.commit(&["satmux"]);
        let res = self.reservations();
        if b.contains("reserved") || b.contains("reserved_ip") {
            let want = b.get("reserved").map_or(res.contains(&mac), Value::truthy);
            if !want {
                if let Some(r) = res.get(&mac) {
                    self.s.uci(&["delete", &format!("dhcp.{}", r.section)]);
                }
            } else {
                let rip = valid_ip(
                    b.get("reserved_ip")
                        .filter(|v| v.truthy())
                        .unwrap_or(&Value::from("")),
                );
                let lan = self.lan_info()?;
                let Some(rip) = rip else {
                    return err("Invalid IP address.");
                };
                let net = net24(&lan.router_ip)?;
                let a = u32::from(ip(&rip).ok_or_else(bad)?);
                if a & 0xffff_ff00 != net || a == net || a == net | 0xff {
                    return err(format!(
                        "Must be between {} and {}.",
                        net_str(net + 1),
                        net_str(net + 254)
                    ));
                }
                if rip == lan.router_ip {
                    return err("Address used by the router.");
                }
                if res.0.iter().any(|(m, v)| v.ip == rip && *m != mac) {
                    return err("Address already reserved.");
                }
                let hsec = res.get(&mac).map_or_else(
                    || format!("satmux_{}", mac.replace(':', "")),
                    |r| r.section.clone(),
                );
                if !res.contains(&mac) {
                    self.set(&format!("dhcp.{hsec}=host"));
                    self.set(&format!("dhcp.{hsec}.mac={mac}"));
                }
                self.set(&format!("dhcp.{hsec}.ip={rip}"));
                let src = [b.get("name").cloned(), known.map(|k| k.name.clone())]
                    .into_iter()
                    .flatten()
                    .find(Value::truthy)
                    .map_or_else(|| "device".to_string(), |v| v.py_str());
                let nm: String = src
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .take(40)
                    .collect();
                let nm = nm.trim_matches('-');
                self.set(&format!(
                    "dhcp.{hsec}.name={}",
                    if nm.is_empty() { "device" } else { nm }
                ));
            }
            self.commit(&["dhcp"]);
            self.s.spawn(&["/etc/init.d/dnsmasq", "reload"]);
        }
        Ok(())
    }

    /// Forget a Wi-Fi network the router joined: no longer known, and left now if it's the uplink.
    fn a_forget_network(&self, b: &Obj) -> R<()> {
        check_ssid(b.get("ssid"))?;
        let ssid = b.str("ssid").to_string();
        let gone: Vec<String> = self
            .s
            .uci_show("satmux")
            .iter()
            .filter_map(|(name, sec)| {
                let sec = sec.as_obj()?;
                (sec.str(".type") == "network" && sec.str("ssid") == ssid).then(|| name.clone())
            })
            .collect();
        for name in gone {
            self.s.uci(&["delete", &name]);
        }
        self.commit(&["satmux"]);
        let mut left = false;
        for sta in ["satmux_sta", "satmux_sta2"] {
            if self
                .s
                .uci(&["get", &format!("wireless.{sta}.ssid")])
                .as_deref()
                == Some(ssid.as_str())
            {
                self.s.uci(&["set", &format!("wireless.{sta}.disabled=1")]);
                self.s.uci(&["delete", &format!("wireless.{sta}.ssid")]);
                self.s.uci(&["delete", &format!("wireless.{sta}.key")]);
                left = true;
            }
        }
        if left {
            self.place_aps(self.sta_radio().as_deref());
            self.commit(&["wireless"]);
            self.s.spawn(&[WIFI_RELOAD]);
            self.s.write(UPLINK_CACHE, "{}", 0o644)?;
        }
        Ok(())
    }

    fn a_forget(&self, b: &Obj) -> R<()> {
        let mac = b
            .get("mac")
            .cloned()
            .unwrap_or("".into())
            .py_str()
            .to_lowercase();
        if let Some(k) = self.known_devices()?.get(&mac) {
            self.s.uci(&["delete", &format!("satmux.{}", k.section)]);
            self.commit(&["satmux"]);
        }
        if let Some(r) = self.reservations().get(&mac) {
            self.s.uci(&["delete", &format!("dhcp.{}", r.section)]);
            self.commit(&["dhcp"]);
        }
        if mac_ok(&mac) {
            // only a MAC address goes into the nft command line
            self.s.run(
                &[
                    "nft",
                    "delete",
                    "element",
                    "inet",
                    NFT_ACCT,
                    "paused",
                    &format!("{{ {mac} }}"),
                ],
                None,
                20.0,
            );
        }
        Ok(())
    }

    fn a_lan(&self, b: &Obj) -> R<()> {
        let get = |k: &str| valid_ip(b.get(k).filter(|v| v.truthy()).unwrap_or(&Value::from("")));
        let (rip, s, e) = (get("router_ip"), get("dhcp_start"), get("dhcp_end"));
        let Some(rip) = rip.filter(|r| {
            ip(r).is_some_and(is_private) && !r.ends_with(".0") && !r.ends_with(".255")
        }) else {
            return err("Use a private address.");
        };
        let net = net24(&rip)?;
        if net == net24(SHARED_NET)? {
            return err("Address in use.");
        }
        for v in [&s, &e] {
            if !v.as_deref().and_then(ip).is_some_and(|a| in_net(net, a)) {
                return err(format!("Must be in {}.x.", prefix(net)));
            }
        }
        let (s, e) = (s.unwrap(), e.unwrap());
        let (si, ei) = (last_octet(&s)?, last_octet(&e)?);
        if si > ei {
            return err("End must be after start.");
        }
        let ri = last_octet(&rip)?;
        if si <= ri && ri <= ei {
            return err("Must be outside the DHCP range.");
        }
        let old_ip = self.lan_info()?.router_ip;
        let old = net24(&old_ip)?;
        self.set(&format!("{LAN_IP}={rip}"));
        self.set(&format!("{LAN_MASK}=255.255.255.0"));
        self.set(&format!("{DHCP_START}={si}"));
        self.set(&format!("{DHCP_LIMIT}={}", ei - si + 1));
        if old != net {
            // reservations move with the router
            let pre = prefix(net);
            for (_, r) in self.reservations().0 {
                let host =
                    r.ip.rsplit_once('.')
                        .map(|(_, h)| h.to_string())
                        .ok_or_else(internal)?;
                if in_net(old, ip(&r.ip).ok_or_else(bad)?) {
                    self.set(&format!("dhcp.{}.ip={pre}.{host}", r.section));
                }
            }
        }
        self.s.uci(&[
            "del_list",
            &format!("dhcp.@dnsmasq[0].address=/satmux.router/{old_ip}"),
        ]);
        self.s.uci(&[
            "add_list",
            &format!("dhcp.@dnsmasq[0].address=/satmux.router/{rip}"),
        ]);
        self.commit(&["network", "dhcp"]);
        self.s.spawn(&[
            "sh",
            "-c",
            "sleep 2; /etc/init.d/network reload; /etc/init.d/dnsmasq restart",
        ]);
        Ok(())
    }

    fn a_join(&self, b: &Obj) -> R<()> {
        check_ssid(b.get("ssid"))?;
        let ssid = b.str("ssid").to_string();
        let pw = b.get("pass").filter(|v| v.truthy());
        if pw.is_some() {
            check_pass(pw, true)?;
        }
        let pw = pw.map(Value::py_str).unwrap_or_default();
        let uplink = b
            .get("uplink")
            .filter(|v| v.truthy())
            .cloned()
            .unwrap_or("wifi".into());
        let (sec, network) = match uplink.as_str() {
            Some("wifi") => ("satmux_sta", "wwan"),
            Some("wifi2") => ("satmux_sta2", "wwan2"),
            _ => return err("Unknown connection."),
        };
        let radio = if uplink.as_str() == Some("wifi2") {
            match self.usb_radio() {
                Some(r) => r,
                None => return err("Connect a USB Wi-Fi adapter."),
            }
        } else {
            // 2.4 GHz when the network offers it (planes do): 5 GHz stays ours. A network nobody
            // sees is not joined blind; a busy radio can miss it once, so look twice.
            let mut band = None;
            for _ in 0..2 {
                band = self
                    .scan("wifi")
                    .as_obj()
                    .and_then(|o| o.get("networks"))
                    .and_then(Value::as_list)
                    .and_then(|l| {
                        l.iter()
                            .filter_map(Value::as_obj)
                            .find(|n| n.str("ssid") == ssid)
                            .and_then(|n| n.get("band"))
                            .and_then(Value::num)
                    });
                if band.is_some() {
                    break;
                }
            }
            let Some(band) = band else {
                return err(format!("Can't find {ssid}."));
            };
            let radios = self.radios();
            radios
                .iter()
                .find(|r| f64::from(self.radio_band(r)) == band)
                .or(radios.first())
                .cloned()
                .unwrap_or_else(|| "radio0".into())
        };
        let enc = if pw.is_empty() { "none" } else { "psk2" };
        for (k, v) in [
            ("", "wifi-iface"),
            ("device", &radio),
            ("mode", "sta"),
            ("network", network),
            ("ssid", &ssid),
            ("encryption", enc),
            ("disabled", "0"),
        ] {
            self.set(&format!(
                "wireless.{sec}{}={v}",
                if k.is_empty() {
                    String::new()
                } else {
                    format!(".{k}")
                }
            ));
        }
        if !pw.is_empty() {
            self.set(&format!("wireless.{sec}.key={pw}"));
        } else {
            self.s.uci(&["delete", &format!("wireless.{sec}.key")]);
        }
        if uplink.as_str() == Some("wifi2") {
            // the adapter's radio stays off until a network is joined on it
            self.set(&format!("wireless.{radio}.disabled=0"));
        } else {
            self.place_aps(Some(&radio));
        }
        if !self
            .known_networks()
            .iter()
            .any(|n| n.as_str() == Some(ssid.as_str()))
        {
            let nsec = format!("net_{}", &crypto::hex(&crypto::sha1(ssid.as_bytes()))[..10]);
            self.set(&format!("satmux.{nsec}=network"));
            self.set(&format!("satmux.{nsec}.ssid={ssid}"));
            if !pw.is_empty() {
                self.set(&format!("satmux.{nsec}.key={pw}"));
            }
        }
        self.commit(&["wireless", "satmux"]);
        self.s.write(UPLINK_CACHE, "{}", 0o644)?;
        self.s.spawn(&[WIFI_RELOAD]);
        Ok(())
    }

    fn a_setup_wifi(&self, b: &Obj) -> R<()> {
        if self.setup_step() >= 4 && self.admin().truthy() {
            return err_at("Already set up.", 409);
        }
        check_ssid(b.get("home_ssid"))?;
        if b.str("home_ssid").trim().len() > 27 {
            return err("Name too long."); // room for "-home"
        }
        check_pass(b.get("home_pass"), true)?;
        self.set(&format!("satmux.main.label_key={}", self.label_password()));
        self.set_password(b.get("router_pass"))?;
        // turn off the stock access points; ours replace them
        for (name, sec) in self.s.uci_show("wireless").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            if sec.str(".type") == "wifi-iface"
                && sec.str("mode") == "ap"
                && !sec_name(name).starts_with("satmux_")
            {
                self.set(&format!("{name}.disabled=1"));
            }
        }
        let home_ssid = b.str("home_ssid").trim().to_string();
        let home_pass = b.str("home_pass").to_string();
        for r in self.radios() {
            // the -home network starts off; it gets its own password when it is turned on
            let nets = [
                ("home", home_ssid.clone(), home_pass.clone(), "0", "0"),
                (
                    "shared",
                    format!("{home_ssid}-home"),
                    self.home_password(),
                    "1",
                    "0",
                ),
            ];
            for (net, ssid, key, dis, iso) in nets {
                let sec = format!("wireless.satmux_{net}_{r}");
                let netw = if net == "home" { "lan" } else { "shared" };
                for (k, v) in [
                    ("", "wifi-iface"),
                    ("device", &r),
                    ("mode", "ap"),
                    ("network", netw),
                    ("ssid", &ssid),
                    ("encryption", "psk2"),
                    ("key", &key),
                    ("disabled", dis),
                    ("isolate", iso),
                ] {
                    self.set(&format!(
                        "{sec}{}={v}",
                        if k.is_empty() {
                            String::new()
                        } else {
                            format!(".{k}")
                        }
                    ));
                }
            }
            self.set(&format!("wireless.{r}.disabled=0"));
        }
        self.set("satmux.main.shared_wifi=0");
        self.ensure_shared_network();
        self.place_aps(self.sta_radio().as_deref());
        self.set("satmux.main.setup_step=2");
        self.commit(&["wireless", "network", "dhcp", "firewall", "satmux"]);
        self.s.spawn(&["sh", "-c", "sleep 3; /etc/init.d/network reload; wifi reload; /etc/init.d/firewall reload; /etc/init.d/dnsmasq restart"]);
        Ok(())
    }

    /// The -home network: its own bridge (both radios), subnet and firewall zone, internet only.
    fn ensure_shared_network(&self) {
        for (k, v) in [
            ("network.satmux_br_shared", "device"),
            ("network.satmux_br_shared.name", "br-shared"),
            ("network.satmux_br_shared.type", "bridge"),
            ("network.shared", "interface"),
            ("network.shared.device", "br-shared"),
            ("network.shared.proto", "static"),
            ("network.shared.ipaddr", SHARED_NET),
            ("network.shared.netmask", "255.255.255.0"),
            ("dhcp.shared", "dhcp"),
            ("dhcp.shared.interface", "shared"),
            ("dhcp.shared.start", "100"),
            ("dhcp.shared.limit", "150"),
            ("dhcp.shared.leasetime", "12h"),
            ("firewall.satmux_shared", "zone"),
            ("firewall.satmux_shared.name", "shared"),
            ("firewall.satmux_shared.network", "shared"),
            ("firewall.satmux_shared.input", "REJECT"),
            ("firewall.satmux_shared.output", "ACCEPT"),
            ("firewall.satmux_shared.forward", "REJECT"),
            ("firewall.satmux_shared_wan", "forwarding"),
            ("firewall.satmux_shared_wan.src", "shared"),
            ("firewall.satmux_shared_wan.dest", "wan"),
            ("firewall.satmux_shared_dns", "rule"),
            (
                "firewall.satmux_shared_dns.name",
                "satmux shared DHCP and DNS",
            ),
            ("firewall.satmux_shared_dns.src", "shared"),
            ("firewall.satmux_shared_dns.dest_port", "53 67"),
            ("firewall.satmux_shared_dns.target", "ACCEPT"),
            // its TCP goes to satmux on the router (an input): 18083 is its own client, 18082 the main one
            ("firewall.satmux_shared_tcp", "rule"),
            ("firewall.satmux_shared_tcp.name", "satmux shared TCP"),
            ("firewall.satmux_shared_tcp.src", "shared"),
            ("firewall.satmux_shared_tcp.proto", "tcp"),
            ("firewall.satmux_shared_tcp.dest_port", "18082 18083"),
            ("firewall.satmux_shared_tcp.target", "ACCEPT"),
            ("satmux.shared", "lan"),
            ("satmux.shared.network", "shared"),
            ("satmux.shared.home", "0"),
            ("satmux.shared.exit", "home"),
        ] {
            self.set(&format!("{k}={v}"));
        }
    }

    fn a_profile(&self, b: &Obj) -> R<()> {
        let link = b
            .get("link")
            .cloned()
            .unwrap_or("".into())
            .py_str()
            .trim()
            .to_string();
        let ok = link.strip_prefix("satmux://").is_some_and(|rest| {
            (8..=8192).contains(&clen(rest)) && !rest.chars().any(char::is_whitespace)
        });
        if !ok {
            return err("Not a satmux link.");
        }
        self.s.write(PROFILE, &format!("{link}\n"), 0o600)?;
        if self.setup_step() < 3 {
            self.set("satmux.main.setup_step=3");
            self.commit(&["satmux"]);
        }
        self.s.spawn(&["/etc/init.d/satmux", "restart"]);
        Ok(())
    }

    fn a_speedtest(&self) -> R<()> {
        let cur = jload_obj(self.s, SPEED_RUN);
        if cur.get("running").is_some_and(Value::truthy)
            && num(&cur, "t", 0.0) > self.s.now() - 120.0
        {
            return Ok(());
        }
        let doc =
            obj! {"running" => true, "phase" => "web", "progress" => 0i64, "t" => self.s.now()};
        self.s
            .write(SPEED_RUN, &json::dumps(&Value::Obj(doc)), 0o644)?;
        self.s.spawn(&["python3", SPEEDTEST_PY, "speedtest"]);
        Ok(())
    }

    pub fn diagnostics_txt(&self) -> R<String> {
        let mut st = self.state()?;
        st.remove("setup");
        if let Some(Value::List(devs)) = st.get_mut("devices") {
            for d in devs.iter_mut() {
                if let Value::Obj(d) = d {
                    let m = format!("{}:xx:xx:xx", chars_upto(d.str("mac"), 8));
                    d.set("mac", m);
                }
            }
        }
        let (_, log) = self.s.run(&["logread", "-e", "satmux"], None, 20.0);
        let lines: Vec<&str> = log.lines().collect();
        let tail = &lines[lines.len().saturating_sub(300)..];
        Ok(format!(
            "Satmux Router diagnostics\n\n{}\n\nLog:\n{}",
            json::dumps_indent(&Value::Obj(st), 1),
            tail.join("\n")
        ))
    }
}

pub fn pairs_value(m: &OMap<[i64; 2]>) -> Value {
    Value::Obj(Obj(m
        .0
        .iter()
        .map(|(k, [a, b])| (k.clone(), Value::List(vec![Value::Int(*a), Value::Int(*b)])))
        .collect()))
}

pub fn nft_elements(out: &str) -> Vec<Value> {
    let Ok(Value::Obj(doc)) = json::loads(out) else {
        return Vec::new();
    };
    for item in doc
        .get("nftables")
        .and_then(Value::as_list)
        .into_iter()
        .flatten()
    {
        if let Some(set) = item.as_obj().and_then(|i| i.get("set")) {
            let elems = set
                .as_obj()
                .and_then(|s| s.get("elem"))
                .and_then(Value::as_list)
                .cloned()
                .unwrap_or_default();
            return elems
                .into_iter()
                .map(|e| match e {
                    Value::Obj(o) => o
                        .get("elem")
                        .and_then(Value::as_obj)
                        .and_then(|x| x.get("val"))
                        .cloned()
                        .unwrap_or(Value::Null),
                    e => e,
                })
                .collect();
        }
    }
    Vec::new()
}

/// `nft -j list set` with counters -> {ip: bytes}.
pub fn nft_counters(out: &str) -> Vec<(String, i64)> {
    let Ok(Value::Obj(doc)) = json::loads(out) else {
        return Vec::new();
    };
    let mut res: OMap<i64> = OMap::new();
    for item in doc
        .get("nftables")
        .and_then(Value::as_list)
        .into_iter()
        .flatten()
    {
        let Some(set) = item
            .as_obj()
            .and_then(|i| i.get("set"))
            .and_then(Value::as_obj)
        else {
            continue;
        };
        for e in set
            .get("elem")
            .and_then(Value::as_list)
            .into_iter()
            .flatten()
        {
            let Some(el) = e
                .as_obj()
                .and_then(|o| o.get("elem"))
                .and_then(Value::as_obj)
                .filter(|o| !o.is_empty())
            else {
                continue;
            };
            if let Some(val) = el.get("val").and_then(Value::as_str) {
                let bytes = el
                    .get("counter")
                    .and_then(Value::as_obj)
                    .and_then(|c| c.get("bytes"))
                    .and_then(Value::num)
                    .unwrap_or(0.0);
                res.set(val.to_string(), bytes as i64);
            }
        }
    }
    res.0
}
