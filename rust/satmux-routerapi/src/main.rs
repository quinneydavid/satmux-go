//! satmux-routerapi: the travel router page's API, a drop-in for routerapi.py.
//!   satmux-routerapi            the CGI (/cgi-bin/satmux-api/<path>)
//!   satmux-routerapi serve      the socket GL.iNet's nginx proxies to (/var/run/satmux-api.sock)
//!   satmux-routerapi sample     every minute from cron: latency history, today's saved round trips,
//!                               Satmux Can't Connect
//!   satmux-routerapi airplane on|off  the side switch (airplane.sh)
//!   satmux-routerapi speedtest  the speed test (still routerapi.py)
//! `fake`, `fake-read-request` and `fake-serve-one` run the same code against a router given as
//! JSON (tests/test_routerapi.py with SATMUX_ROUTERAPI set); they never touch the real one.

mod crypto;
mod http;
mod json;
mod plane;
mod router;
mod signin;
mod sys;
mod uci;

use json::{Obj, Value};
use router::{ApiError, Kind, OMap, Router, R};
use std::io::{Read, Write};
use sys::{FakeSys, RealSys};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str).unwrap_or("") {
        "sample" => {
            let s = RealSys::default();
            let _ = Router { s: &s }.sample_run();
        }
        "portal" => {
            let s = RealSys::default();
            let _ = Router { s: &s }.sync_portal(true);
        }
        "airplane" => {
            let s = RealSys::default();
            Router { s: &s }.airplane(args.get(2).map(String::as_str) == Some("on"));
        }
        "wifi-range" => {
            let s = RealSys::default();
            let _ = Router { s: &s }.apply_wifi_range();
        }
        "serve" => {
            if let Err(e) = http::serve(args.get(2).map_or(http::API_SOCK, String::as_str)) {
                eprintln!("satmux-routerapi: {e}");
                std::process::exit(1);
            }
        }
        "speedtest" => {
            use std::os::unix::process::CommandExt;
            let e = std::process::Command::new("python3")
                .args([router::SPEEDTEST_PY, "speedtest"])
                .exec();
            eprintln!("satmux-routerapi: {e}");
            std::process::exit(1);
        }
        "fake" => fake(),
        "fake-read-request" => fake_read_request(),
        "fake-serve-one" => {
            let st = json::loads(args.get(2).map_or("{}", String::as_str)).unwrap_or(Value::Null);
            let fs = FakeSys::from_json(&st);
            http::serve_one(std::io::stdin().lock(), std::io::stdout().lock(), &fs);
        }
        _ => http::cgi_main(),
    }
}

fn stdin_all() -> Vec<u8> {
    let mut b = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut b);
    b
}

fn print(v: &Value) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(json::dumps(v).as_bytes());
}

fn fake_read_request() {
    let raw = stdin_all();
    let out = match http::read_request(&mut &raw[..]) {
        Ok(None) => Value::Null,
        Ok(Some((env, body))) => Value::List(vec![Value::Obj(env), body.into()]),
        Err(()) => Value::Obj(obj! {"error" => "value"}),
    };
    print(&out);
}

fn pairs(v: Option<&Value>) -> OMap<[i64; 2]> {
    let o = v.and_then(Value::as_obj).cloned().unwrap_or_default();
    OMap(
        o.0.into_iter()
            .map(|(k, v)| {
                let l = v.as_list().cloned().unwrap_or_default();
                (
                    k,
                    [
                        l.first().and_then(Value::num).unwrap_or(0.0) as i64,
                        l.get(1).and_then(Value::num).unwrap_or(0.0) as i64,
                    ],
                )
            })
            .collect(),
    )
}

fn call(r: &Router, name: &str, args: &[Value], kwargs: &Obj) -> R<Value> {
    let arg = |i: usize, k: &str| args.get(i).or_else(|| kwargs.get(k)).cloned();
    let s = |i: usize, k: &str| arg(i, k).and_then(|v| v.as_str().map(str::to_string));
    Ok(match name {
        "state" => Value::Obj(r.state()?),
        "suffix" => r.suffix().into(),
        "act" => r.act(
            &s(0, "action").unwrap_or_default(),
            &arg(1, "b").unwrap_or(Value::Null),
        )?,
        "set_password" => {
            r.set_password(arg(0, "pw").as_ref())?;
            Value::Null
        }
        "password_ok" => r
            .password_ok(&arg(0, "pw").unwrap_or(Value::Null).py_str())?
            .into(),
        "new_session" => r.new_session()?.into(),
        "csrf" => r.csrf(s(0, "session").as_deref())?.into(),
        "devices" => Value::List(r.devices()?),
        "sample_traffic" => {
            let ip_mac = arg(1, "ip_mac")
                .and_then(|v| v.as_obj().cloned())
                .unwrap_or_default();
            let ip_mac = OMap(ip_mac.0.into_iter().map(|(k, v)| (k, v.py_str())).collect());
            let (rates, totals) = r.sample_traffic(&pairs(arg(0, "by_ip").as_ref()), &ip_mac)?;
            Value::List(vec![
                router::pairs_value(&rates),
                router::pairs_value(&totals),
            ])
        }
        "sample" => {
            let (lat, d) = r.sample()?;
            Value::List(vec![Value::Obj(lat), Value::Obj(d)])
        }
        "watch" => r.watch()?.into(),
        "sync_portal" => r
            .sync_portal(arg(0, "fresh").is_some_and(|v| v.truthy()))?
            .into(),
        "portal_state" => r.portal_state().into(),
        "sample_run" => r.sample_run()?.into(),
        "airplane" => {
            r.airplane(arg(0, "on").is_some_and(|v| v.truthy()));
            Value::Null
        }
        "latency" => r.latency()?,
        "daily" => Value::Obj(r.daily()),
        "known_networks" => Value::List(r.known_networks()),
        "sta_radio" => r.sta_radio().into(),
        "radios" => Value::List(r.radios().into_iter().map(Value::from).collect()),
        "usb_radio" => r.usb_radio().into(),
        "captive" => r.captive(&s(0, "dev").unwrap_or_default()).into(),
        "place_aps" => {
            r.place_aps(s(0, "sta").as_deref());
            Value::Null
        }
        "name_presets" => Value::List(
            r.name_presets(s(0, "first_name").as_deref())
                .into_iter()
                .map(Value::from)
                .collect(),
        ),
        "wifi_range" => r.wifi_range().into(),
        "short_txpower" => Value::Int(r.short_txpower(&s(0, "radio").unwrap_or_default())),
        "apply_wifi_range" => r.apply_wifi_range().into(),
        "uplinks" => r.uplinks(arg(0, "fresh").is_some_and(|v| v.truthy()))?,
        "scan" => r.scan(&s(0, "uplink").unwrap_or_else(|| "wifi".into())),
        "diagnostics_txt" => r.diagnostics_txt()?.into(),
        "signin_trace_json" => r.signin_trace_json().into(),
        "saved_signins" => r.saved_signins(),
        "sta_mac" => r
            .sta_mac(&s(0, "uplink").unwrap_or_else(|| "wifi".into()))
            .into(),
        "auto_signin" => {
            r.auto_signin()?;
            Value::Null
        }
        "plane_wifi" => r
            .plane_wifi(&s(0, "ssid").unwrap_or_default())
            .map(Value::Obj)
            .unwrap_or(Value::Null),
        "auto_join_plane" => r.auto_join_plane()?,
        "plane_maintain" => {
            let mut o = Obj::new();
            for (k, v) in r.plane_maintain()? {
                o.set(k, v);
            }
            Value::Obj(o)
        }
        "parse_uci_show" => Value::Obj(uci::parse_uci_show(&s(0, "text").unwrap_or_default())),
        "handle" => {
            let env = arg(0, "env")
                .and_then(|v| v.as_obj().cloned())
                .unwrap_or_default();
            let (status, hs, body) = http::handle(&env, &s(1, "body").unwrap_or_default(), r);
            let hs = Obj(hs.into_iter().map(|(k, v)| (k, Value::Str(v))).collect());
            Value::List(vec![Value::Int(status as i64), Value::Obj(hs), body.into()])
        }
        _ => {
            return Err(ApiError {
                status: 500,
                msg: format!("no call {name}"),
                kind: Kind::Internal,
            })
        }
    })
}

/// {"state": <router>, "call": name, "args": [...], "kwargs": {...}} on stdin ->
/// {"state": <router after>, "result": ..., "error": null | {"msg", "status", "kind"}}
fn fake() {
    let input = json::loads(&String::from_utf8_lossy(&stdin_all())).unwrap_or(Value::Null);
    let input = input.as_obj().cloned().unwrap_or_default();
    let fs = FakeSys::from_json(input.get("state").unwrap_or(&Value::Null));
    let r = Router { s: &fs };
    let args = input
        .get("args")
        .and_then(Value::as_list)
        .cloned()
        .unwrap_or_default();
    let kwargs = input
        .get("kwargs")
        .and_then(Value::as_obj)
        .cloned()
        .unwrap_or_default();
    let (result, error) = match call(&r, input.str("call"), &args, &kwargs) {
        Ok(v) => (v, Value::Null),
        Err(e) => {
            let kind = match e.kind {
                Kind::Api => "api",
                Kind::Value => "value",
                Kind::Internal => "internal",
            };
            (
                Value::Null,
                Value::Obj(obj! {"msg" => e.msg, "status" => e.status as i64, "kind" => kind}),
            )
        }
    };
    print(&Value::Obj(
        obj! {"state" => fs.to_json(), "result" => result, "error" => error},
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// uci reads are kept until a change (test_uci_reads_are_kept_until_a_change)
    #[test]
    fn uci_reads_are_kept_until_a_change() {
        // RealSys runs `uci`; point PATH at a fake one that counts its calls
        let dir = std::env::temp_dir().join(format!("routerapi-uci-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls");
        let script = dir.join("uci");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho x >> {}\nif [ \"$2\" = show ]; then printf \"network.wan=interface\\nnetwork.wan.ipaddr='192.0.2.1'\\n\"; else echo 192.0.2.1; fi\n",
                log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let calls = || {
            std::fs::read_to_string(&log)
                .map(|s| s.lines().count())
                .unwrap_or(0)
        };
        let path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{path}", dir.display()));
        let s = RealSys::default();
        use sys::Sys;
        assert_eq!(s.uci_show("network"), s.uci_show("network"));
        assert_eq!(
            s.uci(&["get", "network.wan.ipaddr"]).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            s.uci(&["get", "network.wan.ipaddr"]).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(calls(), 2);
        s.uci(&["set", "network.wan.ipaddr=198.51.100.1"]);
        s.uci_show("network");
        s.uci(&["get", "network.wan.ipaddr"]);
        assert_eq!(calls(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_times_out_and_reports_missing_commands() {
        let s = RealSys::default();
        use sys::Sys;
        assert_eq!(
            s.run(&["/nonexistent/cmd"], None, 1.0),
            (127, String::new())
        );
        assert_eq!(s.run(&["sleep", "5"], None, 0.2).0, 127);
        assert_eq!(
            s.run(&["cat"], Some("a\nb\n"), 5.0),
            (0, "a\nb\n".to_string())
        );
        assert_eq!(
            s.run(&["sh", "-c", "echo hi; exit 3"], None, 5.0),
            (3, "hi\n".to_string())
        );
    }

    #[test]
    fn try_lock_stops_overlapping_runs() {
        let dir = std::env::temp_dir().join(format!("routerapi-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("sample.lock");
        let path = lock.to_str().unwrap();
        let (s1, s2) = (RealSys::default(), RealSys::default());
        use sys::Sys;
        assert!(s1.try_lock(path));
        assert!(!s1.try_lock(path));
        assert!(!s2.try_lock(path));
        s1.unlock(path);
        assert!(s2.try_lock(path));
        s2.unlock(path);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
