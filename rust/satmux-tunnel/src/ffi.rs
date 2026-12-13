//! The C interface (`include/satmux_tunnel.h`). Callbacks run on the engine's threads; the app
//! makes them thread-safe (NEPacketTunnelFlow.writePackets is).

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::engine::{Engine, Options, Relay, Sink};

pub type PacketsCb =
    extern "C" fn(ctx: *mut c_void, packets: *const *const u8, lens: *const usize, count: usize);
pub type EventCb = extern "C" fn(ctx: *mut c_void, json: *const c_char);

struct CSink {
    ctx: usize,
    packets: PacketsCb,
    event: EventCb,
}

impl Sink for CSink {
    fn packets(&self, packets: &[&[u8]]) {
        let ptrs: Vec<*const u8> = packets.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = packets.iter().map(|p| p.len()).collect();
        (self.packets)(
            self.ctx as *mut c_void,
            ptrs.as_ptr(),
            lens.as_ptr(),
            packets.len(),
        );
    }

    fn event(&self, json: &str) {
        if let Ok(c) = CString::new(json) {
            (self.event)(self.ctx as *mut c_void, c.as_ptr());
        }
    }
}

pub struct SatmuxTunnel {
    engine: Mutex<Engine>,
}

fn parse(relay_json: &str, options_json: &str) -> Result<(Relay, Options), String> {
    let r: Value = serde_json::from_str(relay_json).map_err(|e| format!("relay: {e}"))?;
    let pin_hex = r["pin"].as_str().ok_or("relay: pin")?;
    let pin: [u8; 32] = hex::decode(pin_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("relay: pin must be 32 bytes of hex")?;
    let psk = hex::decode(r["psk"].as_str().ok_or("relay: psk")?).map_err(|_| "relay: psk hex")?;
    let ports: Vec<u16> = r["ports"]
        .as_array()
        .ok_or("relay: ports")?
        .iter()
        .filter_map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()))
        .collect();
    let relay = Relay {
        host: r["host"].as_str().ok_or("relay: host")?.to_string(),
        ports,
        psk,
        pin,
        proto: r["proto"].as_u64().unwrap_or(5) as u8,
    };
    let o: Value = if options_json.trim().is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_str(options_json).map_err(|e| format!("options: {e}"))?
    };
    let d = Options::default();
    let opts = Options {
        carriers: o["carriers"].as_u64().map_or(d.carriers, |v| v as usize),
        packet_mode: o["packetMode"].as_bool().unwrap_or(d.packet_mode),
        queue_limit: o["queueLimit"]
            .as_u64()
            .map_or(d.queue_limit, |v| v as usize),
        handshake_timeout: o["handshakeTimeout"]
            .as_f64()
            .unwrap_or(d.handshake_timeout),
        max_backoff: o["maxBackoff"].as_f64().unwrap_or(d.max_backoff),
        max_ping_interval: o["maxPingInterval"].as_f64().unwrap_or(d.max_ping_interval),
        start_timeout: o["startTimeout"].as_f64().unwrap_or(d.start_timeout),
        client: o["client"].as_str().map_or(d.client, String::from),
    };
    Ok((relay, opts))
}

unsafe fn cstr<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        ""
    } else {
        CStr::from_ptr(p).to_str().unwrap_or("")
    }
}

/// A new tunnel engine (not started). `relay_json`: {"host", "ports": [..], "psk": hex, "pin": hex,
/// "proto": 5}. `options_json` (may be empty): {"carriers", "packetMode", "queueLimit",
/// "handshakeTimeout", "maxBackoff", "startTimeout", "client"}. Null on bad input; `error_out`
/// (if not null) then gets a message to free with satmux_string_free.
///
/// # Safety
/// The strings must be valid C strings; `ctx` is passed back to the callbacks as given.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_new(
    relay_json: *const c_char,
    options_json: *const c_char,
    ctx: *mut c_void,
    packets: PacketsCb,
    event: EventCb,
    error_out: *mut *mut c_char,
) -> *mut SatmuxTunnel {
    let fail = |e: String| {
        if !error_out.is_null() {
            *error_out = CString::new(e)
                .map(CString::into_raw)
                .unwrap_or(std::ptr::null_mut());
        }
        std::ptr::null_mut()
    };
    let (relay, opts) = match parse(cstr(relay_json), cstr(options_json)) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let sink = Arc::new(CSink {
        ctx: ctx as usize,
        packets,
        event,
    });
    match Engine::new(relay, opts, sink) {
        Ok(engine) => Box::into_raw(Box::new(SatmuxTunnel {
            engine: Mutex::new(engine),
        })),
        Err(e) => fail(e),
    }
}

/// Dials the carriers; the first configuration comes as an event {"type":"config","config":{..}}
/// or {"type":"error","error":".."}.
///
/// # Safety
/// `t` comes from satmux_tunnel_new and was not freed.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_start(t: *mut SatmuxTunnel) {
    if let Some(t) = t.as_ref() {
        t.engine.lock().unwrap().start();
    }
}

/// Packets from the system.
///
/// # Safety
/// `packets` and `lens` hold `count` entries; each packet is `lens[i]` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_send_packets(
    t: *mut SatmuxTunnel,
    packets: *const *const u8,
    lens: *const usize,
    count: usize,
) {
    let Some(t) = t.as_ref() else { return };
    if packets.is_null() || lens.is_null() || count == 0 {
        return;
    }
    let ptrs = std::slice::from_raw_parts(packets, count);
    let lens = std::slice::from_raw_parts(lens, count);
    let list: Vec<&[u8]> = ptrs
        .iter()
        .zip(lens)
        .filter(|(p, _)| !p.is_null())
        .map(|(p, l)| std::slice::from_raw_parts(*p, *l))
        .collect();
    let inner = t.engine.lock().unwrap().inner.clone();
    inner.send_packets(&list);
}

/// Starts the local HTTPS proxy on 127.0.0.1; its port, or 0 when it could not start.
///
/// # Safety
/// `t` comes from satmux_tunnel_new and was not freed.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_proxy_start(t: *mut SatmuxTunnel) -> u16 {
    t.as_ref()
        .and_then(|t| t.engine.lock().unwrap().proxy_start().ok())
        .unwrap_or(0)
}

/// Statistics as JSON (the apps' TunnelStats keys). Free with satmux_string_free.
///
/// # Safety
/// `t` comes from satmux_tunnel_new and was not freed.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_stats(t: *mut SatmuxTunnel) -> *mut c_char {
    let Some(t) = t.as_ref() else {
        return std::ptr::null_mut();
    };
    let s = t.engine.lock().unwrap().stats().to_string();
    CString::new(s)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// After a network change or wake: every carrier dials again at once.
///
/// # Safety
/// `t` comes from satmux_tunnel_new and was not freed.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_reconnect(t: *mut SatmuxTunnel) {
    if let Some(t) = t.as_ref() {
        t.engine.lock().unwrap().reconnect();
    }
}

/// Stops and frees the engine; no callback runs after it returns.
///
/// # Safety
/// `t` comes from satmux_tunnel_new; it must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn satmux_tunnel_free(t: *mut SatmuxTunnel) {
    if !t.is_null() {
        let t = Box::from_raw(t);
        t.engine.lock().unwrap().stop();
    }
}

/// # Safety
/// `s` comes from this library (stats, errors) and is freed once.
#[no_mangle]
pub unsafe extern "C" fn satmux_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

/// The library version, e.g. "0.8.2" (static; do not free).
#[no_mangle]
pub extern "C" fn satmux_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}
