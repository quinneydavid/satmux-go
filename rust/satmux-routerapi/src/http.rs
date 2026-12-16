//! Requests: the CGI (/cgi-bin/satmux-api/<path>) and the socket GL.iNet's nginx proxies to.

use crate::json::{self, Obj, Value};
use crate::obj;
use crate::router::{
    ApiError, Kind, Router, PORTAL_HOST, PORTAL_PROXY_BODY_MAX, PORTAL_PROXY_PREFIX, SESSION_S,
};
use crate::sys::{RealSys, Sys};
use std::io::{BufRead, BufReader, Read, Write};

pub type Env = Obj;
pub type Reply = (u16, Vec<(String, String)>, String);
pub type ByteReply = (u16, Vec<(String, String)>, Vec<u8>);

pub const API_SOCK: &str = "/var/run/satmux-api.sock";
const API_PREFIX: &str = "/cgi-bin/satmux-api";

fn env_get<'a>(env: &'a Env, k: &str) -> Option<&'a str> {
    env.get(k).and_then(Value::as_str)
}

pub fn cookie(env: &Env, name: &str) -> Option<String> {
    for part in env_get(env, "HTTP_COOKIE").unwrap_or("").split(';') {
        let (k, v) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

pub fn unquote_plus(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("x"), 16) {
                    Ok(x) => {
                        out.push(x);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// dict(urllib.parse.parse_qsl(q)).get(key)
fn query_get(q: &str, key: &str) -> Option<String> {
    let mut found = None;
    for nv in q.split('&') {
        let Some((n, v)) = nv.split_once('=') else {
            continue;
        };
        if v.is_empty() {
            continue;
        }
        if unquote_plus(n) == key {
            found = Some(unquote_plus(v));
        }
    }
    found
}

fn headers() -> Vec<(String, String)> {
    [
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn session_cookie(tok: &str) -> (String, String) {
    (
        "Set-Cookie".into(),
        format!("satmux_session={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}"),
    )
}

fn body_json(body: &str) -> Result<Value, ApiError> {
    json::loads(if body.is_empty() { "{}" } else { body }).map_err(|_| crate::router::bad())
}

/// One request -> (status, headers, body_bytes). Supports binary portal proxy responses.
pub fn handle_bytes(env: &Env, body: &str, r: &Router) -> ByteReply {
    let mut h = headers();
    match handle_inner_bytes(env, body, r, &mut h) {
        Ok((status, custom_h, out)) => (status, custom_h.unwrap_or(h), out),
        Err(e) => {
            let out = match e.kind {
                Kind::Internal => "{}".to_string(),
                _ => json::dumps(&Value::Obj(obj! {"error" => e.msg})),
            };
            (e.status, h, out.into_bytes())
        }
    }
}

/// One request -> (status, headers, body). Kept apart from stdin/stdout for tests.
pub fn handle(env: &Env, body: &str, r: &Router) -> Reply {
    let (status, hs, out) = handle_bytes(env, body, r);
    (status, hs, String::from_utf8_lossy(&out).into_owned())
}

/// Normalize HTTP_HOST to a lowercased hostname without port or trailing dot.
fn request_host(env: &Env) -> String {
    let raw = env_get(env, "HTTP_HOST")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b <= 32 || b == 127 || matches!(b, b'/' | b'\\' | b'@' | b','))
    {
        return String::new();
    }
    if raw.starts_with('[') {
        let Some(end) = raw.find(']') else {
            return String::new();
        };
        let after = &raw[end + 1..];
        if !after.is_empty() {
            let Some(p) = after.strip_prefix(':') else {
                return String::new();
            };
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return String::new();
            }
        }
        return raw[1..end].trim_end_matches('.').to_string();
    }
    let host = if let Some((h, p)) = raw.rsplit_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return String::new();
        }
        h
    } else {
        raw.as_str()
    };
    host.trim_end_matches('.').to_string()
}

#[allow(clippy::type_complexity)]
fn handle_inner_bytes(
    env: &Env,
    body: &str,
    r: &Router,
    h: &mut Vec<(String, String)>,
) -> Result<(u16, Option<Vec<(String, String)>>, Vec<u8>), ApiError> {
    let path = env_get(env, "PATH_INFO").unwrap_or("").trim_matches('/');
    let method = env_get(env, "REQUEST_METHOD").unwrap_or("GET");
    let remote = env_get(env, "REMOTE_ADDR").unwrap_or("");
    let req_host = request_host(env);
    // Recording reverse proxy for airline captive portals: /satmux/portal/<uplink>/<cap>/...
    // Served ONLY on the separate portal origin (portal.satmux.router), authorized by capability.
    if path == "satmux/portal" || path.starts_with("satmux/portal/") {
        if req_host != PORTAL_HOST {
            return crate::router::err_at("Not found.", 404);
        }
        if r.client_network(remote)? != "home" {
            return crate::router::err_at("Not available on this network.", 403);
        }
        let tail = path.strip_prefix("satmux/portal/").unwrap_or("");
        let (uplink, after_u) = tail.split_once('/').unwrap_or((tail, ""));
        let (cap, rest) = after_u.split_once('/').unwrap_or((after_u, ""));
        let query = env_get(env, "QUERY_STRING").unwrap_or("");
        let (st, ph, pb) = r.portal_proxy_request(uplink, cap, rest, query, method, env, body)?;
        return Ok((st, Some(ph), pb));
    }
    // Never serve router API or router-page endpoints on the portal origin.
    if req_host == PORTAL_HOST || req_host.ends_with(&format!(".{PORTAL_HOST}")) {
        return crate::router::err_at("Not found.", 404);
    }
    let (st, out) = handle_inner(env, body, r, h)?;
    Ok((st, None, out.into_bytes()))
}

fn handle_inner(
    env: &Env,
    body: &str,
    r: &Router,
    h: &mut Vec<(String, String)>,
) -> Result<(u16, String), ApiError> {
    let path = env_get(env, "PATH_INFO").unwrap_or("").trim_matches('/');
    let method = env_get(env, "REQUEST_METHOD").unwrap_or("GET");
    let remote = env_get(env, "REMOTE_ADDR").unwrap_or("");
    let session = cookie(env, "satmux_session");
    let ok = || json::dumps(&Value::Obj(obj! {"ok" => true}));
    if method == "POST" && path == "signin" {
        if r.client_network(remote)? == "shared" {
            return crate::router::err_at("Not available on this network.", 403);
        }
        let data = body_json(body)?;
        let data = data.as_obj().ok_or_else(crate::router::internal)?;
        r.s.sleep(0.5);
        let pw = data.get("password").cloned().unwrap_or("".into()).py_str();
        if !r.password_ok(&pw)? {
            return crate::router::err_at("Wrong password.", 403);
        }
        let tok = r.new_session()?;
        h.push(session_cookie(&tok));
        return Ok((200, ok()));
    }
    let token = env_get(env, "HTTP_X_SATMUX_TOKEN");
    if let Err(e) = r.authorize(remote, session.as_deref(), token, method) {
        // Can't Connect: any device on the main network sees it and may choose, signed in or not
        let blocked = e.status == 401 && r.client_network(remote)? == "home" && r.blocked();
        if e.status == 401 && path == "state" {
            let mut doc = obj! {"signin" => true};
            if blocked {
                doc.set("blocked", true);
                doc.set("token", r.csrf(None)?);
                doc.set("vpns", r.router_vpns_value());
            }
            return Ok((200, json::dumps(&Value::Obj(doc))));
        }
        let open = blocked
            && method == "POST"
            && (path == "try_again" || path == "use_direct" || path == "use_vpn")
            && crate::crypto::same(token.unwrap_or("").as_bytes(), r.csrf(None)?.as_bytes());
        if !open {
            return Err(e);
        }
    }
    if method == "GET" && path == "state" {
        let mut doc = r.state()?;
        let signed_in = session.as_deref().filter(|s| r.sessions().contains(s));
        doc.set("token", r.csrf(signed_in)?);
        return Ok((200, json::dumps(&Value::Obj(doc))));
    }
    if method == "GET" && path == "scan" {
        let uplink = query_get(env_get(env, "QUERY_STRING").unwrap_or(""), "uplink")
            .unwrap_or_else(|| "wifi".into());
        return Ok((200, json::dumps(&r.scan(&uplink))));
    }
    if method == "GET" && path == "name_presets" {
        let first = query_get(env_get(env, "QUERY_STRING").unwrap_or(""), "first_name");
        let list = Value::List(
            r.name_presets(first.as_deref())
                .into_iter()
                .map(Value::from)
                .collect(),
        );
        return Ok((200, json::dumps(&Value::Obj(obj! {"presets" => list}))));
    }
    if method == "GET" && path == "diagnostics.txt" {
        let txt = r.diagnostics_txt()?;
        h[0].1 = "text/plain; charset=utf-8".into();
        h.push((
            "Content-Disposition".into(),
            "attachment; filename=satmux-diagnostics.txt".into(),
        ));
        return Ok((200, txt));
    }
    if method == "GET" && path == "signin-trace.json" {
        let txt = r.signin_trace_json();
        h[0].1 = "application/json; charset=utf-8".into();
        h.push((
            "Content-Disposition".into(),
            "attachment; filename=satmux-signin-trace.json".into(),
        ));
        return Ok((200, txt));
    }
    if method == "POST" {
        if body.chars().count() > 16384 {
            return crate::router::err_at("Too large.", 413);
        }
        let data = body_json(body)?;
        let res = r.act(path, &data)?;
        if path == "setup_wifi" {
            // the password was just set: sign this browser in
            h.push(session_cookie(&r.new_session()?));
        }
        return Ok((200, json::dumps(&res)));
    }
    crate::router::err_at("Not found.", 404)
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    }
}

pub fn cgi_main() {
    let mut env = Env::new();
    for (k, v) in std::env::vars_os() {
        if let (Ok(k), Ok(v)) = (k.into_string(), v.into_string()) {
            env.set(k, v);
        }
    }
    let n: usize = env_get(&env, "CONTENT_LENGTH")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let is_proxy = env_get(&env, "PATH_INFO")
        .unwrap_or("")
        .starts_with(&format!("{PORTAL_PROXY_PREFIX}/"));
    let lim = if is_proxy {
        PORTAL_PROXY_BODY_MAX
    } else {
        20000
    };
    let mut buf = Vec::new();
    if n > 0 {
        let _ = std::io::stdin()
            .take(n.min(lim) as u64)
            .read_to_end(&mut buf);
    }
    let body = String::from_utf8_lossy(&buf);
    let sys = RealSys::default();
    let (status, hs, out) = handle_bytes(&env, &body, &Router { s: &sys });
    let mut w = String::new();
    w.push_str(&format!("Status: {status} {}\r\n", reason(status)));
    for (k, v) in hs {
        w.push_str(&format!("{k}: {v}\r\n"));
    }
    w.push_str("\r\n");
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(w.as_bytes());
    let _ = o.write_all(&out);
    let _ = o.flush();
}

/// file.readline(limit): up to `limit` bytes, ending at the first newline.
fn readline(f: &mut impl BufRead, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while out.len() < limit {
        let buf = f.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let want = (limit - out.len()).min(buf.len());
        let (take, done) = match buf[..want].iter().position(|&c| c == b'\n') {
            Some(i) => (i + 1, true),
            None => (want, false),
        };
        out.extend_from_slice(&buf[..take]);
        f.consume(take);
        if done {
            break;
        }
    }
    Ok(out)
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// One HTTP/1.x request from nginx (proxy_pass) -> (env, body) in CGI terms; Ok(None) for a bad
/// request line, body None when it is too large, Err when it can't be read. REMOTE_ADDR comes from
/// X-Real-IP, which nginx sets; the socket is reachable only by root.
pub fn read_request(f: &mut impl BufRead) -> Result<Option<(Env, Option<String>)>, ()> {
    let line = latin1(&readline(f, 4096).map_err(|_| ())?);
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 {
        return Ok(None);
    }
    let (method, target) = (parts[0], parts[1]);
    let mut env = obj! {"REQUEST_METHOD" => method};
    let mut extra = Obj::new();
    loop {
        let h = readline(f, 8192).map_err(|_| ())?;
        if h.is_empty() || h == b"\r\n" || h == b"\n" {
            break;
        }
        let h = latin1(&h);
        let (k, v) = h.split_once(':').unwrap_or((&h, ""));
        let k = k.trim().to_uppercase().replace('-', "_");
        if k == "CONTENT_TYPE" {
            env.set("CONTENT_TYPE", v.trim());
        } else if [
            "HOST",
            "COOKIE",
            "X_SATMUX_TOKEN",
            "X_REAL_IP",
            "CONTENT_LENGTH",
            "ACCEPT",
            "X_CSRF_TOKEN",
            "X_XSRF_TOKEN",
            "X_REQUESTED_WITH",
            "REFERER",
            "ORIGIN",
        ]
        .contains(&k.as_str())
        {
            extra.set(format!("HTTP_{k}"), v.trim());
        }
    }
    for (k, v) in extra.iter() {
        if k != "HTTP_X_REAL_IP" && k != "HTTP_CONTENT_LENGTH" {
            env.set(k.clone(), v.clone());
        }
    }
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    let pi = path.strip_prefix(API_PREFIX).unwrap_or(path);
    env.set("PATH_INFO", pi);
    if let Some(q) = query {
        env.set("QUERY_STRING", q);
    }
    env.set("REMOTE_ADDR", extra.str("HTTP_X_REAL_IP"));
    let cl = extra.str("HTTP_CONTENT_LENGTH");
    let n: i64 = if cl.is_empty() {
        0
    } else {
        cl.trim().parse().map_err(|_| ())?
    };
    let lim = if pi.starts_with(&format!("{PORTAL_PROXY_PREFIX}/")) {
        PORTAL_PROXY_BODY_MAX as i64
    } else {
        20000
    };
    if n > lim {
        return Ok(Some((env, None)));
    }
    let mut buf = Vec::new();
    if n != 0 {
        let take_n = if n < 0 { lim as u64 } else { n as u64 };
        f.take(take_n).read_to_end(&mut buf).map_err(|_| ())?;
    }
    Ok(Some((
        env,
        Some(String::from_utf8_lossy(&buf).into_owned()),
    )))
}

/// One connection: read the request, answer like the CGI, close.
pub fn serve_one(reader: impl Read, mut writer: impl Write, sys: &dyn Sys) {
    let mut f = BufReader::new(reader);
    let Ok(Some((env, body))) = read_request(&mut f) else {
        return;
    };
    let (status, hs, out) = match body {
        None => (
            413,
            vec![("Content-Type".to_string(), "application/json".to_string())],
            json::dumps(&Value::Obj(obj! {"error" => "Too large."})).into_bytes(),
        ),
        Some(body) => handle_bytes(&env, &body, &Router { s: sys }),
    };
    let mut head = format!(
        "HTTP/1.0 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason(status),
        out.len()
    );
    for (k, v) in hs {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = writer.write_all(head.as_bytes());
    let _ = writer.write_all(&out);
    let _ = writer.flush();
}

/// The API as a long-running process: nginx proxies /cgi-bin/satmux-api/ here. The CGI stays as
/// the fallback.
pub fn serve(path: &str) -> std::io::Result<()> {
    use std::os::unix::net::UnixListener;
    let _ = std::fs::remove_file(path);
    // SAFETY: umask only changes this process's file mode mask
    let old = unsafe { libc::umask(0o077) };
    let srv = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let srv = srv?;
    for conn in srv.incoming() {
        let Ok(conn) = conn else { continue };
        let _ = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                let t = Some(std::time::Duration::from_secs(330));
                let _ = conn.set_read_timeout(t);
                let _ = conn.set_write_timeout(t);
                let Ok(w) = conn.try_clone() else { return };
                serve_one(&conn, w, &RealSys::default());
            });
    }
    Ok(())
}
