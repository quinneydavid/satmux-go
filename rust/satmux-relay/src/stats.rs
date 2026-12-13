//! Counters for /metrics, and the stats page history: per-minute buckets for 24 hours, per key,
//! saved to disk in the same JSON as `satmux.py` (a relay can switch between the two).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{json, Map, Value};

use crate::policy::now_s;

/// Lock-free /metrics counters (fixed set, no Mutex or String allocations on the hot path).
#[derive(Default)]
pub struct Metrics {
    pub bans: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub carriers_idle_closed: AtomicU64,
    pub carriers_refused_limit: AtomicU64,
    pub decoy_responses: AtomicU64,
    pub fetches: AtomicU64,
    pub handshakes_aborted: AtomicU64,
    pub handshakes_clock_skew: AtomicU64,
    pub handshakes_failed: AtomicU64,
    pub handshakes_ok: AtomicU64,
    pub handshakes_refused: AtomicU64,
    pub handshakes_replayed: AtomicU64,
    pub handshakes_v4: AtomicU64,
    pub handshakes_v5: AtomicU64,
    pub keyring_pushes: AtomicU64,
    pub keyring_pushes_refused: AtomicU64,
    pub pairing_requests: AtomicU64,
    pub pairing_requests_dropped: AtomicU64,
    pub protocol_errors: AtomicU64,
    pub stream_bytes_down: AtomicU64,
    pub stream_bytes_up: AtomicU64,
    pub streams_denied_policy: AtomicU64,
    pub streams_opened: AtomicU64,
    pub streams_refused_limit: AtomicU64,
    pub tun_bytes_down: AtomicU64,
    pub tun_bytes_up: AtomicU64,
    pub tun_drops_gateway: AtomicU64,
    pub tun_drops_malformed: AtomicU64,
    pub tun_drops_no_session: AtomicU64,
    pub tun_drops_policy: AtomicU64,
    pub tun_drops_queue: AtomicU64,
    pub tun_drops_spoofed: AtomicU64,
    pub tun_packets_down: AtomicU64,
    pub tun_packets_up: AtomicU64,
    pub tun_sessions_created: AtomicU64,
    pub tun_sessions_expired: AtomicU64,
}

impl Metrics {
    fn slot(&self, name: &str) -> Option<&AtomicU64> {
        Some(match name {
            "bans" => &self.bans,
            "bytes_rx" => &self.bytes_rx,
            "carriers_idle_closed" => &self.carriers_idle_closed,
            "carriers_refused_limit" => &self.carriers_refused_limit,
            "decoy_responses" => &self.decoy_responses,
            "fetches" => &self.fetches,
            "handshakes_aborted" => &self.handshakes_aborted,
            "handshakes_clock_skew" => &self.handshakes_clock_skew,
            "handshakes_failed" => &self.handshakes_failed,
            "handshakes_ok" => &self.handshakes_ok,
            "handshakes_refused" => &self.handshakes_refused,
            "handshakes_replayed" => &self.handshakes_replayed,
            "handshakes_v4" => &self.handshakes_v4,
            "handshakes_v5" => &self.handshakes_v5,
            "keyring_pushes" => &self.keyring_pushes,
            "keyring_pushes_refused" => &self.keyring_pushes_refused,
            "pairing_requests" => &self.pairing_requests,
            "pairing_requests_dropped" => &self.pairing_requests_dropped,
            "protocol_errors" => &self.protocol_errors,
            "stream_bytes_down" => &self.stream_bytes_down,
            "stream_bytes_up" => &self.stream_bytes_up,
            "streams_denied_policy" => &self.streams_denied_policy,
            "streams_opened" => &self.streams_opened,
            "streams_refused_limit" => &self.streams_refused_limit,
            "tun_bytes_down" => &self.tun_bytes_down,
            "tun_bytes_up" => &self.tun_bytes_up,
            "tun_drops_gateway" => &self.tun_drops_gateway,
            "tun_drops_malformed" => &self.tun_drops_malformed,
            "tun_drops_no_session" => &self.tun_drops_no_session,
            "tun_drops_policy" => &self.tun_drops_policy,
            "tun_drops_queue" => &self.tun_drops_queue,
            "tun_drops_spoofed" => &self.tun_drops_spoofed,
            "tun_packets_down" => &self.tun_packets_down,
            "tun_packets_up" => &self.tun_packets_up,
            "tun_sessions_created" => &self.tun_sessions_created,
            "tun_sessions_expired" => &self.tun_sessions_expired,
            _ => return None,
        })
    }

    #[inline]
    pub fn inc(&self, name: &str, n: u64) {
        if let Some(s) = self.slot(name) {
            s.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn get(&self, name: &str) -> u64 {
        self.slot(name).map_or(0, |s| s.load(Ordering::Relaxed))
    }

    pub fn render(&self, gauges: &[(&'static str, u64)], started: Instant) -> String {
        let all_counters: [(&str, &AtomicU64); 36] = [
            ("bans", &self.bans),
            ("bytes_rx", &self.bytes_rx),
            ("carriers_idle_closed", &self.carriers_idle_closed),
            ("carriers_refused_limit", &self.carriers_refused_limit),
            ("decoy_responses", &self.decoy_responses),
            ("fetches", &self.fetches),
            ("handshakes_aborted", &self.handshakes_aborted),
            ("handshakes_clock_skew", &self.handshakes_clock_skew),
            ("handshakes_failed", &self.handshakes_failed),
            ("handshakes_ok", &self.handshakes_ok),
            ("handshakes_refused", &self.handshakes_refused),
            ("handshakes_replayed", &self.handshakes_replayed),
            ("handshakes_v4", &self.handshakes_v4),
            ("handshakes_v5", &self.handshakes_v5),
            ("keyring_pushes", &self.keyring_pushes),
            ("keyring_pushes_refused", &self.keyring_pushes_refused),
            ("pairing_requests", &self.pairing_requests),
            ("pairing_requests_dropped", &self.pairing_requests_dropped),
            ("protocol_errors", &self.protocol_errors),
            ("stream_bytes_down", &self.stream_bytes_down),
            ("stream_bytes_up", &self.stream_bytes_up),
            ("streams_denied_policy", &self.streams_denied_policy),
            ("streams_opened", &self.streams_opened),
            ("streams_refused_limit", &self.streams_refused_limit),
            ("tun_bytes_down", &self.tun_bytes_down),
            ("tun_bytes_up", &self.tun_bytes_up),
            ("tun_drops_gateway", &self.tun_drops_gateway),
            ("tun_drops_malformed", &self.tun_drops_malformed),
            ("tun_drops_no_session", &self.tun_drops_no_session),
            ("tun_drops_policy", &self.tun_drops_policy),
            ("tun_drops_queue", &self.tun_drops_queue),
            ("tun_drops_spoofed", &self.tun_drops_spoofed),
            ("tun_packets_down", &self.tun_packets_down),
            ("tun_packets_up", &self.tun_packets_up),
            ("tun_sessions_created", &self.tun_sessions_created),
            ("tun_sessions_expired", &self.tun_sessions_expired),
        ];
        let mut all: BTreeMap<&str, u64> = BTreeMap::new();
        for (k, a) in all_counters {
            let v = a.load(Ordering::Relaxed);
            if v > 0 {
                all.insert(k, v);
            }
        }
        for (k, v) in gauges {
            all.insert(*k, *v);
        }
        let mut out = String::new();
        for (k, v) in all {
            out.push_str(&format!("satmux_{k} {v}\n"));
        }
        out.push_str(&format!(
            "satmux_uptime_seconds {}\n",
            started.elapsed().as_secs()
        ));
        out
    }
}

pub const COUNTERS: &[&str] = &[
    "wire_up",
    "wire_down",
    "payload_up",
    "payload_down",
    "dwire_up",
    "dwire_down",
    "opens",
    "fetches",
    "redirects",
    "rtt_saved",
    "tun_bytes_up",
    "tun_bytes_down",
    "tun_packets_up",
    "tun_packets_down",
    "drops",
    "denied",
    "handshakes",
    "auth_failures",
];
const NUM_COUNTERS: usize = 18;

const KEY_COUNTERS: &[&str] = &[
    "wire_up",
    "wire_down",
    "payload_up",
    "payload_down",
    "dwire_up",
    "dwire_down",
    "opens",
    "fetches",
    "tun_bytes_up",
    "tun_bytes_down",
    "rtt_saved",
];
const NUM_KEY_COUNTERS: usize = 11;

const KEEP_MINUTES: usize = 1440;
const SAMPLE_CAP: usize = 40;

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Counter {
    WireUp = 0,
    WireDown = 1,
    PayloadUp = 2,
    PayloadDown = 3,
    DwireUp = 4,
    DwireDown = 5,
    Opens = 6,
    Fetches = 7,
    Redirects = 8,
    RttSaved = 9,
    TunBytesUp = 10,
    TunBytesDown = 11,
    TunPacketsUp = 12,
    TunPacketsDown = 13,
    Drops = 14,
    Denied = 15,
    Handshakes = 16,
    AuthFailures = 17,
}

impl Counter {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "wire_up" => Self::WireUp,
            "wire_down" => Self::WireDown,
            "payload_up" => Self::PayloadUp,
            "payload_down" => Self::PayloadDown,
            "dwire_up" => Self::DwireUp,
            "dwire_down" => Self::DwireDown,
            "opens" => Self::Opens,
            "fetches" => Self::Fetches,
            "redirects" => Self::Redirects,
            "rtt_saved" => Self::RttSaved,
            "tun_bytes_up" => Self::TunBytesUp,
            "tun_bytes_down" => Self::TunBytesDown,
            "tun_packets_up" => Self::TunPacketsUp,
            "tun_packets_down" => Self::TunPacketsDown,
            "drops" => Self::Drops,
            "denied" => Self::Denied,
            "handshakes" => Self::Handshakes,
            "auth_failures" => Self::AuthFailures,
            _ => return None,
        })
    }

    fn key_index(self) -> Option<usize> {
        Some(match self {
            Self::WireUp => 0,
            Self::WireDown => 1,
            Self::PayloadUp => 2,
            Self::PayloadDown => 3,
            Self::DwireUp => 4,
            Self::DwireDown => 5,
            Self::Opens => 6,
            Self::Fetches => 7,
            Self::TunBytesUp => 8,
            Self::TunBytesDown => 9,
            Self::RttSaved => 10,
            _ => return None,
        })
    }
}

/// Per-carrier lock-free delta counters, flushed into `StatsRecorder` on demand and on close.
#[derive(Default)]
pub struct CarrierStats {
    pub wire_up: AtomicU64,
    pub wire_down: AtomicU64,
    pub payload_up: AtomicU64,
    pub payload_down: AtomicU64,
    pub dwire_up: AtomicU64,
    pub dwire_down: AtomicU64,
    pub tun_packets_up: AtomicU64,
    pub tun_bytes_up: AtomicU64,
    pub tun_packets_down: AtomicU64,
    pub tun_bytes_down: AtomicU64,
}

impl CarrierStats {
    pub fn drain_into(&self, st: &mut StatsRecorder, key: &str) {
        let vals = [
            (Counter::WireUp, self.wire_up.swap(0, Ordering::Relaxed)),
            (Counter::WireDown, self.wire_down.swap(0, Ordering::Relaxed)),
            (
                Counter::PayloadUp,
                self.payload_up.swap(0, Ordering::Relaxed),
            ),
            (
                Counter::PayloadDown,
                self.payload_down.swap(0, Ordering::Relaxed),
            ),
            (Counter::DwireUp, self.dwire_up.swap(0, Ordering::Relaxed)),
            (
                Counter::DwireDown,
                self.dwire_down.swap(0, Ordering::Relaxed),
            ),
            (
                Counter::TunPacketsUp,
                self.tun_packets_up.swap(0, Ordering::Relaxed),
            ),
            (
                Counter::TunBytesUp,
                self.tun_bytes_up.swap(0, Ordering::Relaxed),
            ),
            (
                Counter::TunPacketsDown,
                self.tun_packets_down.swap(0, Ordering::Relaxed),
            ),
            (
                Counter::TunBytesDown,
                self.tun_bytes_down.swap(0, Ordering::Relaxed),
            ),
        ];
        if vals.iter().all(|(_, v)| *v == 0) {
            return;
        }
        let has_key_delta =
            !key.is_empty() && vals.iter().any(|(c, v)| *v > 0 && c.key_index().is_some());
        let b = st.bucket_mut();
        for (c, v) in vals {
            if v > 0 {
                b.counters[c as usize] += v;
            }
        }
        if has_key_delta {
            let kb = b
                .keys
                .entry(key.to_string())
                .or_insert([0u64; NUM_KEY_COUNTERS]);
            for (c, v) in vals {
                if v > 0 {
                    if let Some(ki) = c.key_index() {
                        kb[ki] += v;
                    }
                }
            }
        }
        for (c, v) in vals {
            if v > 0 {
                st.totals[c as usize] += v;
            }
        }
    }
}

struct EgressBucket {
    n: u64,
    rtt: Vec<f64>,
}

struct Bucket {
    t: i64,
    counters: [u64; NUM_COUNTERS],
    keys: HashMap<String, [u64; NUM_KEY_COUNTERS]>,
    rtt: Vec<f64>,
    connect: Vec<f64>,
    egress: HashMap<String, EgressBucket>,
    gauges: HashMap<String, Value>,
}

impl Bucket {
    fn new(minute: i64) -> Self {
        Self {
            t: minute,
            counters: [0u64; NUM_COUNTERS],
            keys: HashMap::new(),
            rtt: Vec::new(),
            connect: Vec::new(),
            egress: HashMap::new(),
            gauges: HashMap::new(),
        }
    }

    fn from_json(o: &Map<String, Value>) -> Option<Self> {
        let t = o.get("t")?.as_i64()?;
        let mut b = Self::new(t);
        for (k, v) in o {
            match k.as_str() {
                "t" => {}
                "rtt" => b.rtt = floats(Some(v)),
                "connect" => b.connect = floats(Some(v)),
                "keys" => {
                    if let Some(km) = v.as_object() {
                        for (name, kb) in km {
                            if let Some(kbo) = kb.as_object() {
                                let mut arr = [0u64; NUM_KEY_COUNTERS];
                                for (cf, cv) in kbo {
                                    if let Some(ki) =
                                        Counter::from_name(cf).and_then(Counter::key_index)
                                    {
                                        arr[ki] = cv.as_u64().unwrap_or(0);
                                    }
                                }
                                b.keys.insert(name.clone(), arr);
                            }
                        }
                    }
                }
                "egress" => {
                    if let Some(eg) = v.as_object() {
                        for (ip, ev) in eg {
                            if let Some(eo) = ev.as_object() {
                                b.egress.insert(
                                    ip.clone(),
                                    EgressBucket {
                                        n: eo.get("n").and_then(Value::as_u64).unwrap_or(0),
                                        rtt: floats(eo.get("rtt")),
                                    },
                                );
                            }
                        }
                    }
                }
                other => {
                    if let Some(c) = Counter::from_name(other) {
                        b.counters[c as usize] = v.as_u64().unwrap_or(0);
                    } else {
                        b.gauges.insert(other.to_string(), v.clone());
                    }
                }
            }
        }
        Some(b)
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("t".into(), json!(self.t));
        for (i, name) in COUNTERS.iter().enumerate() {
            if self.counters[i] > 0 {
                m.insert((*name).to_string(), json!(self.counters[i]));
            }
        }
        let mut km = Map::new();
        for (kname, arr) in &self.keys {
            let mut kobj = Map::new();
            for (i, cname) in KEY_COUNTERS.iter().enumerate() {
                if arr[i] > 0 {
                    kobj.insert((*cname).to_string(), json!(arr[i]));
                }
            }
            km.insert(kname.clone(), Value::Object(kobj));
        }
        m.insert("keys".into(), Value::Object(km));
        m.insert(
            "rtt".into(),
            Value::Array(self.rtt.iter().map(|x| json!(*x)).collect()),
        );
        m.insert(
            "connect".into(),
            Value::Array(self.connect.iter().map(|x| json!(*x)).collect()),
        );
        let mut egm = Map::new();
        for (ip, e) in &self.egress {
            egm.insert(ip.clone(), json!({"n": e.n, "rtt": e.rtt}));
        }
        m.insert("egress".into(), Value::Object(egm));
        for (gk, gv) in &self.gauges {
            m.insert(gk.clone(), gv.clone());
        }
        Value::Object(m)
    }
}

pub struct StatsRecorder {
    path: String,
    buckets: Vec<Bucket>,
    totals: [u64; NUM_COUNTERS],
    pub first_start: f64,
    /// Saved with the counters; Places keeps its lookups here.
    pub extra: Map<String, Value>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn push_sample(lst: &mut Vec<f64>, value: f64) {
    let r = round1(value);
    if lst.len() < SAMPLE_CAP {
        lst.push(r);
    } else {
        let i = ((value * 7919.0) as i64).rem_euclid(SAMPLE_CAP as i64) as usize;
        lst[i] = r;
    }
}

pub fn pct(values: &[f64], q: f64) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let i = ((q * (v.len() - 1) as f64).round() as usize).min(v.len() - 1);
    json!(v[i])
}

fn floats(v: Option<&Value>) -> Vec<f64> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_f64).collect())
        .unwrap_or_default()
}

impl StatsRecorder {
    pub fn new(path: &str, log: impl Fn(&str)) -> Self {
        let mut s = Self {
            path: path.into(),
            buckets: vec![],
            totals: [0u64; NUM_COUNTERS],
            first_start: now_s(),
            extra: Map::new(),
        };
        if !path.is_empty() && std::path::Path::new(path).exists() {
            match std::fs::read_to_string(path)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string()))
            {
                Ok(saved) => {
                    if let Some(b) = saved.get("buckets").and_then(Value::as_array) {
                        s.buckets = b
                            .iter()
                            .filter_map(|x| x.as_object().and_then(Bucket::from_json))
                            .collect();
                    }
                    if let Some(t) = saved.get("totals").and_then(Value::as_object) {
                        for (k, v) in t {
                            if let Some(c) = Counter::from_name(k) {
                                s.totals[c as usize] = v.as_u64().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(f) = saved.get("first_start").and_then(Value::as_f64) {
                        s.first_start = f;
                    }
                    if let Some(e) = saved.get("extra").and_then(Value::as_object) {
                        s.extra = e.clone();
                    }
                }
                Err(e) => log(&format!("ignoring unreadable stats file {path}: {e}")),
            }
        }
        s
    }

    fn bucket_mut(&mut self) -> &mut Bucket {
        let minute = (now_s() / 60.0).floor() as i64 * 60;
        let fresh = self.buckets.last().map(|b| b.t) != Some(minute);
        if fresh {
            self.buckets.push(Bucket::new(minute));
            if self.buckets.len() > KEEP_MINUTES {
                let n = self.buckets.len() - KEEP_MINUTES;
                self.buckets.drain(..n);
            }
        }
        self.buckets.last_mut().unwrap()
    }

    pub fn add_counter(&mut self, c: Counter, n: u64, key: &str) {
        if n == 0 {
            return;
        }
        let b = self.bucket_mut();
        b.counters[c as usize] += n;
        if !key.is_empty() {
            if let Some(ki) = c.key_index() {
                if let Some(kb) = b.keys.get_mut(key) {
                    kb[ki] += n;
                } else {
                    let mut arr = [0u64; NUM_KEY_COUNTERS];
                    arr[ki] = n;
                    b.keys.insert(key.to_string(), arr);
                }
            }
        }
        self.totals[c as usize] += n;
    }

    pub fn add(&mut self, field: &str, n: u64, key: &str) {
        if let Some(c) = Counter::from_name(field) {
            self.add_counter(c, n, key);
        }
    }

    /// Combines connect latency sample, opens += 1 and rtt_saved += saved in one bucket lookup.
    pub fn record_open(&mut self, connect_ms: f64, rtt_saved: u64, key: &str) {
        let b = self.bucket_mut();
        push_sample(&mut b.connect, connect_ms);
        b.counters[Counter::Opens as usize] += 1;
        b.counters[Counter::RttSaved as usize] += rtt_saved;
        if !key.is_empty() {
            let kb = if let Some(kb) = b.keys.get_mut(key) {
                kb
            } else {
                b.keys
                    .entry(key.to_string())
                    .or_insert([0u64; NUM_KEY_COUNTERS])
            };
            kb[Counter::Opens.key_index().unwrap()] += 1;
            kb[Counter::RttSaved.key_index().unwrap()] += rtt_saved;
        }
        self.totals[Counter::Opens as usize] += 1;
        self.totals[Counter::RttSaved as usize] += rtt_saved;
    }

    pub fn sample(&mut self, field: &str, value: f64) {
        let b = self.bucket_mut();
        match field {
            "rtt" => push_sample(&mut b.rtt, value),
            "connect" => push_sample(&mut b.connect, value),
            _ => {}
        }
    }

    /// Per client exit address: carriers and RTT samples.
    pub fn add_egress(&mut self, ip: &str, carrier: bool, rtt: Option<f64>) {
        let b = self.bucket_mut();
        let e = if let Some(e) = b.egress.get_mut(ip) {
            e
        } else {
            b.egress
                .entry(ip.to_string())
                .or_insert_with(|| EgressBucket {
                    n: 0,
                    rtt: Vec::new(),
                })
        };
        if carrier {
            e.n += 1;
        }
        if let Some(r) = rtt {
            if e.rtt.len() < 20 {
                e.rtt.push(round1(r));
            }
        }
    }

    pub fn gauge(&mut self, field: &str, value: Value) {
        self.bucket_mut().gauges.insert(field.to_string(), value);
    }

    fn totals_json(&self) -> Map<String, Value> {
        COUNTERS
            .iter()
            .enumerate()
            .map(|(i, k)| ((*k).to_string(), json!(self.totals[i])))
            .collect()
    }

    pub fn snapshot(&self, minutes: i64) -> Map<String, Value> {
        let now = now_s();
        let minutes = minutes.clamp(5, KEEP_MINUTES as i64);
        let end = (now / 60.0).floor() as i64 * 60;
        let start = end - (minutes - 1) * 60;
        let by_t: BTreeMap<i64, &Bucket> = self
            .buckets
            .iter()
            .filter(|b| b.t >= start)
            .map(|b| (b.t, b))
            .collect();
        let names = [
            "t",
            "payload",
            "wire",
            "rtt_p50",
            "rtt_p90",
            "opens",
            "fetches",
            "tun_bytes",
        ];
        let mut series: BTreeMap<&str, Vec<Value>> = names.iter().map(|n| (*n, vec![])).collect();
        let mut win_counts = [0u64; NUM_COUNTERS];
        let (mut rtts, mut connects) = (vec![], vec![]);
        let mut keys_agg: BTreeMap<String, (i64, [u64; NUM_KEY_COUNTERS])> = BTreeMap::new();
        let mut egress_agg: BTreeMap<String, (u64, Vec<f64>, i64, i64)> = BTreeMap::new();
        let mut t = start;
        while t < end + 60 {
            if let Some(b) = by_t.get(&t) {
                series.get_mut("t").unwrap().push(json!(t));
                series.get_mut("payload").unwrap().push(json!(
                    b.counters[Counter::PayloadUp as usize]
                        + b.counters[Counter::PayloadDown as usize]
                ));
                series.get_mut("wire").unwrap().push(json!(
                    b.counters[Counter::DwireUp as usize] + b.counters[Counter::DwireDown as usize]
                ));
                series.get_mut("rtt_p50").unwrap().push(pct(&b.rtt, 0.5));
                series.get_mut("rtt_p90").unwrap().push(pct(&b.rtt, 0.9));
                series
                    .get_mut("opens")
                    .unwrap()
                    .push(json!(b.counters[Counter::Opens as usize]));
                series
                    .get_mut("fetches")
                    .unwrap()
                    .push(json!(b.counters[Counter::Fetches as usize]));
                series.get_mut("tun_bytes").unwrap().push(json!(
                    b.counters[Counter::TunBytesUp as usize]
                        + b.counters[Counter::TunBytesDown as usize]
                ));
                for (w, c) in win_counts.iter_mut().zip(b.counters.iter()) {
                    *w += *c;
                }
                rtts.extend_from_slice(&b.rtt);
                connects.extend_from_slice(&b.connect);
                for (ip, e) in &b.egress {
                    let entry = egress_agg
                        .entry(ip.clone())
                        .or_insert_with(|| (0, Vec::new(), t, t));
                    entry.0 += e.n;
                    entry.1.extend_from_slice(&e.rtt);
                    entry.3 = t;
                }
                for (name, kb) in &b.keys {
                    let entry = keys_agg
                        .entry(name.clone())
                        .or_insert((0, [0u64; NUM_KEY_COUNTERS]));
                    entry.0 = entry.0.max(t);
                    for (dst, src) in entry.1.iter_mut().zip(kb.iter()) {
                        *dst += *src;
                    }
                }
            } else {
                series.get_mut("t").unwrap().push(json!(t));
                series.get_mut("payload").unwrap().push(json!(0));
                series.get_mut("wire").unwrap().push(json!(0));
                series.get_mut("rtt_p50").unwrap().push(Value::Null);
                series.get_mut("rtt_p90").unwrap().push(Value::Null);
                series.get_mut("opens").unwrap().push(json!(0));
                series.get_mut("fetches").unwrap().push(json!(0));
                series.get_mut("tun_bytes").unwrap().push(json!(0));
            }
            t += 60;
        }
        let mut window: Map<String, Value> = COUNTERS
            .iter()
            .enumerate()
            .map(|(i, k)| ((*k).to_string(), json!(win_counts[i])))
            .collect();
        window.insert("rtt_p50".into(), pct(&rtts, 0.5));
        window.insert("rtt_p90".into(), pct(&rtts, 0.9));
        window.insert("connect_p50".into(), pct(&connects, 0.5));
        window.insert("connect_p90".into(), pct(&connects, 0.9));

        let mut egress: Map<String, Value> = Map::new();
        for (ip, (carriers, r, first_seen, last_seen)) in egress_agg {
            egress.insert(
                ip,
                json!({
                    "carriers": carriers,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "rtt_p50": pct(&r, 0.5),
                }),
            );
        }

        let mut keys: Map<String, Value> = Map::new();
        for (name, (last_seen, arr)) in keys_agg {
            let mut kmap: Map<String, Value> = KEY_COUNTERS
                .iter()
                .enumerate()
                .map(|(i, k)| ((*k).to_string(), json!(arr[i])))
                .collect();
            kmap.insert("last_seen".into(), json!(last_seen));
            keys.insert(name, Value::Object(kmap));
        }

        let mut out = Map::new();
        out.insert("minutes".into(), json!(minutes));
        out.insert("window".into(), Value::Object(window));
        out.insert(
            "series".into(),
            Value::Object(
                series
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), Value::Array(v)))
                    .collect(),
            ),
        );
        out.insert("keys".into(), Value::Object(keys));
        out.insert("egress".into(), Value::Object(egress));
        out.insert("totals".into(), Value::Object(self.totals_json()));
        out.insert("first_start".into(), json!(self.first_start));
        out
    }

    pub fn save(&self) -> Result<(), String> {
        if self.path.is_empty() {
            return Ok(());
        }
        let buckets: Vec<Value> = self.buckets.iter().map(Bucket::to_json).collect();
        let doc = json!({
            "totals": self.totals_json(),
            "buckets": buckets,
            "first_start": self.first_start,
            "extra": self.extra,
        });
        let tmp = format!("{}.tmp", self.path);
        std::fs::write(&tmp, doc.to_string())
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            .map_err(|e| format!("could not save stats: {e}"))
    }
}

pub fn great_circle_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1) = (a.0.to_radians(), a.1.to_radians());
    let (la2, lo2) = (b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2)
        + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().min(1.0).asin()
}

pub const FIBER_MS_PER_KM: f64 = 0.014;

fn loc_of(v: Option<&Value>) -> Option<(f64, f64)> {
    let a = v?.get("loc")?.as_array()?;
    Some((a.first()?.as_f64()?, a.get(1)?.as_f64()?))
}

/// Exit points seen in the window, joined with their location, distance and placement verdict.
pub fn describe_places(
    extra: &Map<String, Value>,
    egress: &Map<String, Value>,
    lookups: bool,
) -> Value {
    let relay = extra.get("relay").cloned().unwrap_or(Value::Null);
    let places = extra.get("places").and_then(Value::as_object);
    let mut rows: Vec<Map<String, Value>> = vec![];
    for (ip, agg) in egress {
        let entry = places.and_then(|p| p.get(ip)).and_then(Value::as_object);
        let mut row = Map::new();
        row.insert("ip".into(), json!(ip));
        if let Some(a) = agg.as_object() {
            for (k, v) in a {
                row.insert(k.clone(), v.clone());
            }
        }
        let geo = entry
            .and_then(|e| e.get("geo"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut ground = entry
            .and_then(|e| e.get("ground_ms"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut method = if ground.is_null() {
            Value::Null
        } else {
            entry
                .and_then(|e| e.get("method"))
                .cloned()
                .unwrap_or(Value::Null)
        };
        if let (Some(r), Some(g)) = (loc_of(Some(&relay)), loc_of(Some(&geo))) {
            let km = great_circle_km(r, g).round();
            row.insert("distance_km".into(), json!(km as i64));
            if ground.is_null() {
                ground = json!(round1(km * FIBER_MS_PER_KM));
                method = json!("distance estimate");
            }
        }
        let verdict = match ground.as_f64() {
            None => Value::Null,
            Some(g) if g < 25.0 => json!("good"),
            Some(g) if g < 70.0 => json!("fair"),
            Some(_) => json!("far"),
        };
        row.insert("geo".into(), geo);
        row.insert("ground_ms".into(), ground);
        row.insert("method".into(), method);
        row.insert("verdict".into(), verdict);
        rows.push(row);
    }
    rows.sort_by(|a, b| {
        let k = |r: &Map<String, Value>| {
            (
                r.get("last_seen").and_then(Value::as_i64).unwrap_or(0),
                r.get("carriers").and_then(Value::as_i64).unwrap_or(0),
            )
        };
        k(b).cmp(&k(a))
    });
    json!({"relay": relay, "exits": rows, "lookups": lookups})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_keys() {
        let mut s = StatsRecorder::new("", |_| {});
        s.add("opens", 2, "alice");
        s.add("payload_down", 100, "alice");
        s.sample("rtt", 600.04);
        s.add_egress("203.0.113.1", true, Some(12.0));
        let snap = s.snapshot(60);
        assert_eq!(snap["window"]["opens"], json!(2));
        assert_eq!(snap["keys"]["alice"]["payload_down"], json!(100));
        assert_eq!(snap["window"]["rtt_p50"], json!(600.0));
        assert_eq!(snap["egress"]["203.0.113.1"]["carriers"], json!(1));
        assert_eq!(snap["series"]["t"].as_array().unwrap().len(), 60);
    }

    #[test]
    fn distance() {
        let km = great_circle_km((1.2897, 103.8501), (52.374, 4.8897));
        assert!(10000.0 < km && km < 11000.0);
    }
}
