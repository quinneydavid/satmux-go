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
    /// Same as `run`, returning raw stdout bytes without UTF-8 lossy conversion.
    fn run_bytes(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, Vec<u8>) {
        let (rc, s) = self.run(args, input, timeout);
        (rc, s.into_bytes())
    }
    /// Started in its own session, not waited for.
    fn spawn(&self, args: &[&str]);
    fn read(&self, path: &str) -> Option<String>;
    fn write(&self, path: &str, text: &str, mode: u32) -> std::io::Result<()>;
    fn list_dir(&self, path: &str) -> Vec<String>;
    fn remove(&self, path: &str);
    fn now(&self) -> f64;
    fn sleep(&self, secs: f64);
    fn try_lock(&self, path: &str) -> bool;
    fn unlock(&self, path: &str);
    /// `uci -q <args>`: trimmed output, None when it fails.
    fn uci(&self, args: &[&str]) -> Option<String>;
    fn uci_show(&self, config: &str) -> Obj;
}

/// The real router. uci reads are kept until the next change (each fork costs ~16 ms on the router).
#[derive(Default)]
pub struct RealSys {
    memo: RefCell<HashMap<Vec<String>, Option<String>>>,
    shows: RefCell<HashMap<String, Obj>>,
    locks: RefCell<HashMap<String, std::fs::File>>,
}

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

impl RealSys {
    fn run_raw(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, Vec<u8>) {
        let Some((prog, rest)) = args.split_first() else {
            return (127, Vec::new());
        };
        let mut cmd = Command::new(prog);
        cmd.args(rest).stdout(Stdio::piped()).stderr(Stdio::null());
        cmd.stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let Ok(mut child) = cmd.spawn() else {
            return (127, Vec::new());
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
            (127, Vec::new())
        };
        let Ok(out) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            return kill(child);
        };
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    let code = st.code().unwrap_or_else(|| -st.signal().unwrap_or(1));
                    return (code, out);
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                _ => return kill(child),
            }
        }
    }
}

impl Sys for RealSys {
    fn run(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, String) {
        let (code, out) = self.run_raw(args, input, timeout);
        (code, String::from_utf8_lossy(&out).into_owned())
    }

    fn run_bytes(&self, args: &[&str], input: Option<&str>, timeout: f64) -> (i32, Vec<u8>) {
        self.run_raw(args, input, timeout)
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
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)?;
                let dmode = if mode == 0o600 { 0o700 } else { 0o755 };
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dmode));
            }
        }
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = format!("{path}.tmp{}-{n}", std::process::id());
        let r = (|| {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&tmp)?;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
            f.write_all(text.as_bytes())?;
            std::fs::rename(&tmp, path)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    fn list_dir(&self, path: &str) -> Vec<String> {
        let Ok(rd) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        let mut out: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        out.sort();
        out
    }

    fn remove(&self, path: &str) {
        let _ = std::fs::remove_file(path);
    }

    fn now(&self) -> f64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn sleep(&self, secs: f64) {
        self.memo.borrow_mut().clear();
        self.shows.borrow_mut().clear();
        std::thread::sleep(Duration::from_secs_f64(secs));
    }

    fn try_lock(&self, path: &str) -> bool {
        let mut locks = self.locks.borrow_mut();
        if locks.contains_key(path) {
            return false;
        }
        let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o644)
            .open(path)
        else {
            return false;
        };
        use std::os::unix::io::AsRawFd;
        // SAFETY: valid open file descriptor
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return false;
        }
        locks.insert(path.to_string(), f);
        true
    }

    fn unlock(&self, path: &str) {
        if let Some(f) = self.locks.borrow_mut().remove(path) {
            use std::os::unix::io::AsRawFd;
            // Release explicitly: a child forked meanwhile may still hold a copy of the descriptor
            // until it execs, and closing ours alone would leave the lock held.
            // SAFETY: valid open file descriptor
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
        }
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
    pub modes: Obj,
    pub cmds: Vec<(String, i32, String)>,
    pub seq: Vec<(String, Vec<(i32, String)>)>,
    pub now: f64,
    pub ran: Vec<Value>,
    pub ran_inputs: Vec<Value>,
    pub spawned: Vec<Value>,
    pub lists: Vec<Value>,
    pub slept: Vec<Value>,
    pub locks: Vec<String>,
    pub at: Vec<(f64, Obj)>,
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
        let locks = list("locks")
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let at = list("at")
            .iter()
            .filter_map(|e| {
                let l = e.as_list()?;
                Some((l.first()?.num()?, l.get(1)?.as_obj()?.clone()))
            })
            .collect();
        let seq = list("seq")
            .iter()
            .filter_map(|e| {
                let l = e.as_list()?;
                let k = l.first()?.as_str()?.to_string();
                let items = l
                    .get(1)?
                    .as_list()?
                    .iter()
                    .filter_map(|it| {
                        let it = it.as_list()?;
                        Some((it.first()?.num()? as i32, it.get(1)?.as_str()?.to_string()))
                    })
                    .collect();
                Some((k, items))
            })
            .collect();
        FakeSys {
            st: RefCell::new(FakeState {
                u: obj("u"),
                files: obj("files"),
                modes: obj("modes"),
                cmds,
                seq,
                now: o.get("now").and_then(Value::num).unwrap_or(0.0),
                ran: list("ran"),
                ran_inputs: list("ran_inputs"),
                spawned: list("spawned"),
                lists: list("lists"),
                slept: list("slept"),
                locks,
                at,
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
        let seq = s.seq.iter().map(|(k, items)| {
            let list: Vec<Value> = items
                .iter()
                .map(|(rc, out)| Value::List(vec![(*rc as i64).into(), out.as_str().into()]))
                .collect();
            Value::List(vec![k.as_str().into(), Value::List(list)])
        });
        let locks: Vec<Value> = s.locks.iter().map(|p| p.as_str().into()).collect();
        let at: Vec<Value> =
            s.at.iter()
                .map(|(t, files)| Value::List(vec![Value::Float(*t), Value::Obj(files.clone())]))
                .collect();
        Value::Obj(crate::obj! {
            "u" => s.u.clone(), "files" => s.files.clone(), "modes" => s.modes.clone(),
            "cmds" => Value::List(cmds.collect()), "seq" => Value::List(seq.collect()), "now" => s.now,
            "ran" => s.ran.clone(), "ran_inputs" => s.ran_inputs.clone(), "spawned" => s.spawned.clone(),
            "lists" => s.lists.clone(), "slept" => s.slept.clone(), "locks" => locks, "at" => at,
        })
    }
}

impl Sys for FakeSys {
    fn run(&self, args: &[&str], input: Option<&str>, _timeout: f64) -> (i32, String) {
        let mut s = self.st.borrow_mut();
        s.ran.push(strs(args));
        s.ran_inputs
            .push(input.map_or(Value::Null, |v| Value::Str(v.to_string())));
        let key = args.join(" ");
        for (k, q) in &mut s.seq {
            if !q.is_empty() && key.starts_with(k.as_str()) {
                return q.remove(0);
            }
        }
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
    fn write(&self, path: &str, text: &str, mode: u32) -> std::io::Result<()> {
        let mut s = self.st.borrow_mut();
        s.files.set(path, text);
        s.modes.set(path, mode as i64);
        Ok(())
    }
    fn list_dir(&self, path: &str) -> Vec<String> {
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let s = self.st.borrow();
        let mut out: Vec<String> = Vec::new();
        for (k, _) in s.files.iter() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') && !out.iter().any(|x| x == rest) {
                    out.push(rest.to_string());
                }
            }
        }
        out.sort();
        out
    }
    fn remove(&self, path: &str) {
        let mut s = self.st.borrow_mut();
        s.files.remove(path);
        s.modes.remove(path);
    }
    fn now(&self) -> f64 {
        self.st.borrow().now
    }
    fn sleep(&self, secs: f64) {
        let mut s = self.st.borrow_mut();
        s.slept.push(Value::Float(secs));
        s.now += secs;
        let now = s.now;
        let at = std::mem::take(&mut s.at);
        let mut rest = Vec::new();
        for (t, files) in at {
            if now >= t {
                for (k, v) in files.0 {
                    s.files.set(k, v);
                }
            } else {
                rest.push((t, files));
            }
        }
        s.at = rest;
    }
    fn try_lock(&self, path: &str) -> bool {
        let mut s = self.st.borrow_mut();
        if s.locks.iter().any(|p| p == path) {
            return false;
        }
        s.locks.push(path.to_string());
        true
    }
    fn unlock(&self, path: &str) {
        self.st.borrow_mut().locks.retain(|p| p != path);
    }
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
