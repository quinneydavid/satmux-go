//! Java entry points for `app.satmux.core.SatmuxCore` (a Kotlin object). A tunnel is a `long`
//! handle from `create`, valid until `free`. Bad input throws IllegalArgumentException.

use std::time::Duration;

use jni::objects::{GlobalRef, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use serde_json::Value;

use crate::{Events, Tunnel};

struct Listener {
    vm: JavaVM,
    listener: GlobalRef,
}

impl Events for Listener {
    fn event(&self, json: &str) {
        let Ok(mut env) = self.vm.attach_current_thread_as_daemon() else {
            return;
        };
        let ok = env.new_string(json).map(JObject::from).and_then(|s| {
            env.call_method(
                &self.listener,
                "onEvent",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&s)],
            )
        });
        if ok.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }
}

fn text(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn out(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalArgumentException", msg);
}

/// # Safety
/// `h` is 0 or a live handle from `create`.
unsafe fn tunnel<'a>(h: jlong) -> Option<&'a mut Tunnel> {
    (h as *mut Tunnel).as_mut()
}

#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_version(
    mut env: JNIEnv,
    _: JObject,
) -> jstring {
    out(&mut env, env!("CARGO_PKG_VERSION"))
}

/// {"name", "host", "relays": [..]} for a satmux:// link.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_profile(
    mut env: JNIEnv,
    _: JObject,
    link: JString,
) -> jstring {
    let link = text(&mut env, &link);
    match crate::profile(&link) {
        Ok(v) => out(&mut env, &v.to_string()),
        Err(e) => {
            throw(&mut env, &e);
            std::ptr::null_mut()
        }
    }
}

/// The relays (a JSON array) in the order to try them. Blocks up to `timeout_ms` per port.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_rank(
    mut env: JNIEnv,
    _: JObject,
    relays: JString,
    timeout_ms: jint,
) -> jstring {
    let relays = text(&mut env, &relays);
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&relays) else {
        throw(&mut env, "relays: not a JSON array");
        return std::ptr::null_mut();
    };
    let ranked = crate::rank(&list, Duration::from_millis(timeout_ms.max(1) as u64));
    out(&mut env, &Value::Array(ranked).to_string())
}

/// A new tunnel (not started); `listener.onEvent(json)` gets its events on the engine's threads.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_create(
    mut env: JNIEnv,
    _: JObject,
    relay: JString,
    options: JString,
    listener: JObject,
) -> jlong {
    let relay = text(&mut env, &relay);
    let options = text(&mut env, &options);
    let made = env.get_java_vm().and_then(|vm| {
        env.new_global_ref(&listener)
            .map(|listener| Listener { vm, listener })
    });
    let events = match made {
        Ok(l) => Box::new(l),
        Err(e) => {
            throw(&mut env, &e.to_string());
            return 0;
        }
    };
    match Tunnel::new(&relay, &options, events) {
        Ok(t) => Box::into_raw(Box::new(t)) as jlong,
        Err(e) => {
            throw(&mut env, &e);
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_start(_: JNIEnv, _: JObject, h: jlong) {
    if let Some(t) = unsafe { tunnel(h) } {
        t.start();
    }
}

/// Starts moving packets on the TUN descriptor `fd` (the tunnel keeps its own copy).
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_attach(
    _: JNIEnv,
    _: JObject,
    h: jlong,
    fd: jint,
) -> jboolean {
    match unsafe { tunnel(h) }.map(|t| t.attach(fd)) {
        Some(Ok(())) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_stats(
    mut env: JNIEnv,
    _: JObject,
    h: jlong,
) -> jstring {
    let s = unsafe { tunnel(h) }.map_or_else(|| "{}".to_string(), |t| t.stats());
    out(&mut env, &s)
}

/// One HTTP request to the relay's tunnel gateway: {"status": n, "body": ".."} or {"error": ".."}.
/// `body` empty: no body. Blocks up to `timeout_ms`.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_gateway(
    mut env: JNIEnv,
    _: JObject,
    h: jlong,
    method: JString,
    path: JString,
    body: JString,
    timeout_ms: jint,
) -> jstring {
    let method = text(&mut env, &method);
    let path = text(&mut env, &path);
    let body = text(&mut env, &body);
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    let result = match unsafe { tunnel(h) } {
        Some(t) => t.gateway_request(
            &method,
            &path,
            (!body.is_empty()).then_some(body.as_str()),
            timeout,
        ),
        None => Err("no tunnel".into()),
    };
    let v = match result {
        Ok((status, body)) => serde_json::json!({"status": status, "body": body}),
        Err(e) => serde_json::json!({"error": e}),
    };
    out(&mut env, &v.to_string())
}

#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_reconnect(_: JNIEnv, _: JObject, h: jlong) {
    if let Some(t) = unsafe { tunnel(h) } {
        t.reconnect();
    }
}

/// True when amneziawg-go (libsatmuxawg.so) loads: the VPNs on this device can run.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_awgAvailable(
    _: JNIEnv,
    _: JObject,
) -> jboolean {
    if crate::awg::available() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Runs the VPNs on this device next to the tunnel (see `vpns::VpnSet::start` for the plan).
/// {"failed": {"<id>": "<why>"}} or {"error": ".."}.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_vpns(
    mut env: JNIEnv,
    _: JObject,
    h: jlong,
    plan: JString,
) -> jstring {
    let plan = text(&mut env, &plan);
    let v = match unsafe { tunnel(h) }.map(|t| t.set_vpns(&plan)) {
        Some(Ok(failed)) => serde_json::json!({ "failed": failed }),
        Some(Err(e)) => serde_json::json!({ "error": e }),
        None => serde_json::json!({ "error": "no tunnel" }),
    };
    out(&mut env, &v.to_string())
}

/// {"<id>": "up" | "carried" | "connecting" | "error"}.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_vpnStates(
    mut env: JNIEnv,
    _: JObject,
    h: jlong,
) -> jstring {
    let s = unsafe { tunnel(h) }.map_or_else(|| "{}".to_string(), |t| t.vpn_states().to_string());
    out(&mut env, &s)
}

/// {"resolvers": [..], "rules": [{"domains": [..], "servers": [..]}]}: names under a rule's
/// domains go to its servers.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_dns(
    mut env: JNIEnv,
    _: JObject,
    h: jlong,
    rules: JString,
) -> jboolean {
    let rules = text(&mut env, &rules);
    match unsafe { tunnel(h) }.map(|t| t.set_dns(&rules)) {
        Some(Ok(())) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}

/// One VPN alone on the TUN descriptor `fd` (Can't Connect › Use <VPN>); a handle for
/// `directState` and `directFree`.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_direct(
    mut env: JNIEnv,
    _: JObject,
    fd: jint,
    id: JString,
    config: JString,
) -> jlong {
    let id = text(&mut env, &id);
    let config = text(&mut env, &config);
    match crate::vpns::Direct::start(fd, &id, &config) {
        Ok(d) => Box::into_raw(Box::new(d)) as jlong,
        Err(e) => {
            throw(&mut env, &e);
            0
        }
    }
}

/// "up", "connecting" or "error".
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_directState(
    mut env: JNIEnv,
    _: JObject,
    d: jlong,
) -> jstring {
    let s = unsafe { (d as *const crate::vpns::Direct).as_ref() }.map_or("error", |d| d.state());
    out(&mut env, s)
}

#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_directFree(_: JNIEnv, _: JObject, d: jlong) {
    if d != 0 {
        drop(unsafe { Box::from_raw(d as *mut crate::vpns::Direct) });
    }
}

/// Stops and frees the tunnel; no event comes after it returns.
#[no_mangle]
pub extern "system" fn Java_app_satmux_core_SatmuxCore_free(_: JNIEnv, _: JObject, h: jlong) {
    if h != 0 {
        drop(unsafe { Box::from_raw(h as *mut Tunnel) });
    }
}
