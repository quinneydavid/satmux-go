//! Pairing (same as satmux.py): a new relay posts {code, name, addr, port, pin} to the home relay.
//! The home relay keeps it (in memory, bounded) only when satmuxctl has that code open (its pushes
//! carry the open codes) and hands it back in the next push report. Nothing secret is in it.

use std::collections::HashSet;

use serde_json::{json, Value};

use crate::policy::{now_s, TokenBucket};

pub const PAIR_PATH: &str = "/.well-known/satmux/pair";
pub const PAIR_MAX_BODY: usize = 1024;
const PAIR_ALPHABET: &str = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const PAIR_TTL: f64 = 900.0;
const PAIR_MAX: usize = 32;
const PAIR_PER_CODE: usize = 4;
const PAIR_PORT: i64 = 8444;
const MAX_AGE: f64 = 600.0; // codes from a push older than this are not open any more

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub code: String,
    pub name: String,
    pub addr: String,
    pub port: i64,
    pub pin: String,
    pub seen: String,
    pub t: i64,
}

impl Request {
    fn json(&self) -> Value {
        json!({"code": self.code, "name": self.name, "addr": self.addr, "port": self.port,
               "pin": self.pin, "seen": self.seen, "t": self.t})
    }
}

pub struct Pairing {
    codes: HashSet<String>,
    codes_at: f64,
    pending: Vec<Request>,
    bucket: TokenBucket,
}

impl Default for Pairing {
    fn default() -> Self {
        Self {
            codes: HashSet::new(),
            codes_at: 0.0,
            pending: vec![],
            bucket: TokenBucket::new(1.0, 10.0),
        }
    }
}

pub fn is_code(c: &str) -> bool {
    c.len() == 4 && c.chars().all(|ch| PAIR_ALPHABET.contains(ch))
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
}

fn is_addr(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 262
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:[]-".contains(&b))
}

/// Checks a request body (satmux.py parse_pair_request). `seen` is filled in by the caller.
pub fn parse(body: &[u8]) -> Result<Request, String> {
    let doc: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let doc = doc.as_object().ok_or("not an object")?;
    let s = |k: &str| -> Result<String, String> {
        match doc.get(k) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(v)) => Ok(v.clone()),
            _ => Err(format!("bad {k}")),
        }
    };
    let code = s("code")?.to_uppercase();
    let pin = match doc.get("pin") {
        Some(Value::String(p)) => p.clone(),
        _ => return Err("bad pin".into()),
    };
    let (name, addr) = (s("name")?, s("addr")?);
    let port = match doc.get("port") {
        None | Some(Value::Null) => PAIR_PORT,
        Some(Value::Number(n)) if n.is_i64() => n.as_i64().unwrap(),
        _ => return Err("bad port".into()),
    };
    if !is_code(&code) {
        return Err("bad code".into());
    }
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("bad pin".into());
    }
    if !name.is_empty() && !is_name(&name) {
        return Err("bad name".into());
    }
    if !addr.is_empty() && !is_addr(&addr) {
        return Err("bad addr".into());
    }
    if !(1..65536).contains(&port) {
        return Err("bad port".into());
    }
    Ok(Request {
        code,
        name,
        addr,
        port,
        pin,
        seen: String::new(),
        t: 0,
    })
}

impl Pairing {
    /// The open codes from a push ("pair_codes"); a push without them leaves them as they were.
    pub fn set_codes(&mut self, codes: &Value) {
        if let Some(a) = codes.as_array() {
            self.codes = a
                .iter()
                .take(64)
                .filter_map(Value::as_str)
                .filter(|c| is_code(c))
                .map(str::to_string)
                .collect();
            self.codes_at = now_s();
        }
    }

    fn is_open(&self, code: &str) -> bool {
        now_s() - self.codes_at <= MAX_AGE && self.codes.contains(code)
    }

    fn prune(&mut self) {
        let now = now_s();
        let open: Vec<bool> = self.pending.iter().map(|r| self.is_open(&r.code)).collect();
        let mut i = 0;
        self.pending.retain(|r| {
            let keep = open[i] && now - (r.t as f64) <= PAIR_TTL;
            i += 1;
            keep
        });
    }

    pub fn take_token(&mut self) -> bool {
        self.bucket.take()
    }

    /// Keeps a checked request when its code is open. False: dropped.
    pub fn add(&mut self, mut req: Request, seen: String) -> bool {
        if !self.is_open(&req.code) {
            return false;
        }
        self.prune();
        req.seen = seen;
        req.t = now_s() as i64;
        self.pending
            .retain(|r| !(r.code == req.code && r.seen == req.seen));
        let mut same: Vec<usize> = (0..self.pending.len())
            .filter(|&i| self.pending[i].code == req.code)
            .collect();
        while same.len() >= PAIR_PER_CODE {
            let oldest = *same.iter().min_by_key(|&&i| self.pending[i].t).unwrap();
            self.pending.remove(oldest);
            same = (0..self.pending.len())
                .filter(|&i| self.pending[i].code == req.code)
                .collect();
        }
        self.pending.push(req);
        while self.pending.len() > PAIR_MAX {
            let oldest = (0..self.pending.len())
                .min_by_key(|&i| self.pending[i].t)
                .unwrap();
            self.pending.remove(oldest);
        }
        true
    }

    /// For the push report: the requests whose code is still open, oldest first.
    pub fn report(&mut self) -> Value {
        self.prune();
        let mut v = self.pending.clone();
        v.sort_by_key(|r| r.t);
        Value::Array(v.iter().map(Request::json).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(code: &str) -> Vec<u8> {
        format!(
            r#"{{"code":"{code}","pin":"{}","name":"cabin.example.com","addr":"","port":993}}"#,
            "ab".repeat(32)
        )
        .into_bytes()
    }

    #[test]
    fn parse_checks_fields() {
        let r = parse(&body("k7xq")).unwrap();
        assert_eq!((r.code.as_str(), r.port), ("K7XQ", 993));
        assert!(parse(&body("K0XQ")).is_err(), "0 is not in the alphabet");
        assert!(parse(br#"{"code":"K7XQ","pin":"x"}"#).is_err());
        assert!(parse(br#"{"code":"K7XQ","pin":"abababababababababababababababababababababababababababababababab","port":0}"#).is_err());
        assert!(parse(br#"{"code":"K7XQ","pin":"abababababababababababababababababababababababababababababababab","name":"Bad Name"}"#).is_err());
        assert!(parse(b"[]").is_err());
    }

    #[test]
    fn only_open_codes_are_kept_and_bounded() {
        let mut p = Pairing::default();
        assert!(!p.add(parse(&body("K7XQ")).unwrap(), "192.0.2.1".into()));
        p.set_codes(&json!(["K7XQ", "bad!", 3]));
        for i in 0..6 {
            assert!(p.add(parse(&body("K7XQ")).unwrap(), format!("192.0.2.{i}")));
        }
        assert!(p.add(parse(&body("K7XQ")).unwrap(), "192.0.2.5".into()));
        let r = p.report();
        assert_eq!(r.as_array().unwrap().len(), PAIR_PER_CODE);
        p.set_codes(&json!([]));
        assert_eq!(p.report(), json!([]));
    }
}
