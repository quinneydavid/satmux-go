//! Everything that touches the router (uci, ubus, nft, files, commands, the clock) goes through
//! `Sys`, so the logic runs and is tested off the router with `FakeSys`.

use crate::json::{self, Obj, Value};
use crate::uci::parse_uci_show;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub trait Sys {
    /// (exit code, stdout); 127 when it can't start or takes longer than `timeout` seconds.
    fn run(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, String);
    /// Started in its own session, not waited for.
    fn spawn(&self, args: &[&str]);
    fn read(&self, path: &str) -> Option<String>;
    fn write(&self, path: &str, text: &str, mode: u32) -> std::io::Result<()>;
    fn now(&self) -> f64;
    fn sleep(&self, secs: f64);
    /// `uci -q <args>`: trimmed output, None when it fails.
    fn uci(&self, args: &[&str]) -> Option<String>;
    fn uci_show(&self, config: &str) -> Obj;
}

/// The real router. uci reads are kept until the next change (each fork costs ~16 ms on the router).
#[derive(Default)]
pub struct RealSys {
    memo: RefCell<HashMap<Vec<String>, Option<String>>>,
    shows: RefCell<HashMap<String, Obj>>,
}

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

impl Sys for RealSys {
    fn run(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, String) {
        let Some((prog, rest)) = args.split_first() else {
            return (127, String::new());
        };
        let mut cmd = Command::new(prog);
        cmd.args(rest).stdout(Stdio::piped()).stderr(Stdio::null());
        cmd.stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let Ok(mut child) = cmd.spawn() else {
            return (127, String::new());
        };
        if let (Some(mut stdin), Some(text)) = (child.stdin.take(), input) {
            let text = text.to_string();
            std::thread::spawn(move || {
                let _ = stdin.write_all(text.as_bytes());
            });
        }
        let mut stdout = child.stdout.take().expect("piped");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        let deadline = Instant::now() + Duration::from_secs_f64(timeout);
        let kill = |mut child: std::process::Child| {
            let _ = child.kill();
            let _ = child.wait();
            (127, String::new())
        };
        let Ok(out) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            return kill(child);
        };
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    let code = st.code().unwrap_or_else(|| -st.signal().unwrap_or(1));
                    return (code, String::from_utf8_lossy(&out).into_owned());
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                _ => return kill(child),
            }
        }
    }

    fn spawn(&self, args: &[&str]) {
        let Some((prog, rest)) = args.split_first() else {
            return;
        };
        let mut cmd = Command::new(prog);
        cmd.args(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: setsid is async-signal-safe
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        if let Ok(mut child) = cmd.spawn() {
            std::thread::spawn(move || child.wait()); // reaped, so the server leaves no zombies
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        let b = std::fs::read(path).ok()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }

    fn write(&self, path: &str, text: &str, mode: u32) -> std::io::Result<()> {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = format!("{path}.tmp{}-{n}", std::process::id());
        let r = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
            std::fs::rename(&tmp, path)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    fn now(&self) -> f64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn sleep(&self, secs: f64) {
        std::thread::sleep(Duration::from_secs_f64(secs));
    }

    fn uci(&self, args: &[&str]) -> Option<String> {
        let key: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let get = args.first() == Some(&"get");
        if get {
            if let Some(v) = self.memo.borrow().get(&key) {
                return v.clone();
            }
        }
        let mut full = vec!["uci", "-q"];
        full.extend_from_slice(args);
        let (rc, out) = self.run(&full, None, 20.0);
        let v = (rc == 0).then(|| out.trim().to_string());
        if get {
            self.memo.borrow_mut().insert(key, v.clone());
        } else {
            self.memo.borrow_mut().clear();
            self.shows.borrow_mut().clear();
        }
        v
    }

    fn uci_show(&self, config: &str) -> Obj {
        if let Some(o) = self.shows.borrow().get(config) {
            return o.clone();
        }
        let (rc, out) = self.run(&["uci", "-q", "show", config], None, 20.0);
        let o = if rc == 0 {
            parse_uci_show(&out)
        } else {
            Obj::new()
        };
        self.shows
            .borrow_mut()
            .insert(config.to_string(), o.clone());
        o
    }
}

/// The router as data, for tests (tests/test_routerapi.py's FakeSys): uci as "config.section(.option)"
/// -> value, files in memory, canned command output matched by prefix, the commands and uci
/// commits recorded.
#[derive(Default)]
pub struct FakeSys {
    pub st: RefCell<FakeState>,
}

#[derive(Default)]
pub struct FakeState {
    pub u: Obj,
    pub files: Obj,
    pub cmds: Vec<(String, i32, String)>,
    pub now: f64,
    pub ran: Vec<Value>,
    pub spawned: Vec<Value>,
    pub lists: Vec<Value>,
}

fn strs(args: &[&str]) -> Value {
    Value::List(args.iter().map(|s| Value::from(*s)).collect())
}

impl FakeSys {
    pub fn from_json(v: &Value) -> FakeSys {
        let o = v.as_obj().cloned().unwrap_or_default();
        let obj = |k: &str| {
            o.get(k)
                .and_then(Value::as_obj)
                .cloned()
                .unwrap_or_default()
        };
        let list = |k: &str| {
            o.get(k)
                .and_then(Value::as_list)
                .cloned()
                .unwrap_or_default()
        };
        let cmds = list("cmds")
            .iter()
            .filter_map(|c| {
                let c = c.as_list()?;
                Some((
                    c.first()?.as_str()?.to_string(),
                    c.get(1)?.num()? as i32,
                    c.get(2)?.as_str()?.to_string(),
                ))
            })
            .collect();
        FakeSys {
            st: RefCell::new(FakeState {
                u: obj("u"),
                files: obj("files"),
                cmds,
                now: o.get("now").and_then(Value::num).unwrap_or(0.0),
                ran: list("ran"),
                spawned: list("spawned"),
                lists: list("lists"),
            }),
        }
    }

    pub fn to_json(&self) -> Value {
        let s = self.st.borrow();
        let cmds = s.cmds.iter().map(|(k, rc, out)| {
            Value::List(vec![
                k.as_str().into(),
                (*rc as i64).into(),
                out.as_str().into(),
            ])
        });
        Value::Obj(crate::obj! {
            "u" => s.u.clone(), "files" => s.files.clone(), "cmds" => Value::List(cmds.collect()), "now" => s.now,
            "ran" => s.ran.clone(), "spawned" => s.spawned.clone(), "lists" => s.lists.clone(),
        })
    }
}

impl Sys for FakeSys {
    fn run(&self, args: &[&str], _input: Option<&str>, _timeout: f64) -> (i32, String) {
        let mut s = self.st.borrow_mut();
        s.ran.push(strs(args));
        let key = args.join(" ");
        for (k, rc, out) in &s.cmds {
            if key.starts_with(k.as_str()) {
                return (*rc, out.clone());
            }
        }
        (1, String::new())
    }
    fn spawn(&self, args: &[&str]) {
        self.st.borrow_mut().spawned.push(strs(args));
    }
    fn read(&self, path: &str) -> Option<String> {
        self.st
            .borrow()
            .files
            .get(path)
            .and_then(Value::as_str)
            .map(str::to_string)
    }
    fn write(&self, path: &str, text: &str, _mode: u32) -> std::io::Result<()> {
        self.st.borrow_mut().files.set(path, text);
        Ok(())
    }
    fn now(&self) -> f64 {
        self.st.borrow().now
    }
    fn sleep(&self, _secs: f64) {}
    fn uci(&self, args: &[&str]) -> Option<String> {
        let mut s = self.st.borrow_mut();
        match args.first().copied() {
            Some("get") => s.u.get(args.get(1)?).map(|v| v.py_str()),
            Some("set") => {
                let (k, v) = args.get(1)?.split_once('=').unwrap_or((args[1], ""));
                s.u.set(k, v);
                Some(String::new())
            }
            Some("delete") => {
                let p = args.get(1)?;
                s.u.0
                    .retain(|(k, _)| k != p && !k.starts_with(&format!("{p}.")));
                Some(String::new())
            }
            Some("commit" | "add_list" | "del_list") => {
                s.lists.push(strs(args));
                Some(String::new())
            }
            _ => None,
        }
    }
    fn uci_show(&self, config: &str) -> Obj {
        let s = self.st.borrow();
        let mut out = Obj::new();
        for (k, v) in s.u.iter() {
            let parts: Vec<&str> = k.split('.').collect();
            if parts[0] != config || parts.len() < 2 {
                continue;
            }
            let key = parts[..2].join(".");
            if !out.contains(&key) {
                out.set(key.clone(), Obj::new());
            }
            if let Some(Value::Obj(sec)) = out.get_mut(&key) {
                if parts.len() == 2 {
                    sec.set(".type", v.clone());
                } else {
                    sec.set(parts[2], v.clone());
                }
            }
        }
        out
    }
}

/// A JSON file as a value; `None` when missing or not JSON (jload).
pub fn jload(s: &dyn Sys, path: &str) -> Option<Value> {
    json::loads(&s.read(path).unwrap_or_default()).ok()
}

pub fn jload_obj(s: &dyn Sys, path: &str) -> Obj {
    match jload(s, path) {
        Some(Value::Obj(o)) => o,
        _ => Obj::new(),
    }
}
