//! amneziawg-go (`apple/AmneziaWG/cbridge`, built as `libsatmuxawg.so`; it runs plain WireGuard
//! too), opened at run time. The app ships it next to this library; tests point `SATMUX_AWG_LIB` at
//! a build for the test machine (`scripts/build-awg-android.sh --host`).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type OutputFn = extern "C" fn(ctx: *mut c_void, packet: *const u8, len: usize);
pub type CarriedFn =
    extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, ip: *const c_char, port: u16);

#[allow(clippy::type_complexity)]
struct Lib {
    start: unsafe extern "C" fn(
        *const c_char,
        OutputFn,
        Option<CarriedFn>,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int,
    inject: unsafe extern "C" fn(c_int, *const u8, usize) -> c_int,
    deliver_carried: unsafe extern "C" fn(c_int, *const u8, usize, *const c_char, u16) -> c_int,
    set_carried: unsafe extern "C" fn(c_int, c_int),
    last_handshake: unsafe extern "C" fn(c_int) -> i64,
    listen_port: unsafe extern "C" fn(c_int) -> c_int,
    endpoint: unsafe extern "C" fn(c_int) -> *mut c_char,
    stop: unsafe extern "C" fn(c_int),
    free: unsafe extern "C" fn(*mut c_char),
}

fn lib() -> Result<&'static Lib, String> {
    static LIB: OnceLock<Result<Lib, String>> = OnceLock::new();
    LIB.get_or_init(load).as_ref().map_err(Clone::clone)
}

/// True when amneziawg-go can be loaded.
pub fn available() -> bool {
    lib().is_ok()
}

#[allow(clippy::missing_transmute_annotations)] // each symbol takes its field's type
fn load() -> Result<Lib, String> {
    let path = std::env::var("SATMUX_AWG_LIB").unwrap_or_else(|_| "libsatmuxawg.so".into());
    let cpath = CString::new(path.clone()).map_err(|e| e.to_string())?;
    let h = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW) };
    if h.is_null() {
        let why = unsafe { libc::dlerror() };
        let why = if why.is_null() {
            "not found".to_string()
        } else {
            unsafe { CStr::from_ptr(why) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(format!("{path}: {why}"));
    }
    macro_rules! sym {
        ($name:literal) => {{
            let p = unsafe { libc::dlsym(h, concat!($name, "\0").as_ptr().cast()) };
            if p.is_null() {
                return Err(format!("{path}: no {}", $name));
            }
            unsafe { std::mem::transmute::<*mut c_void, _>(p) }
        }};
    }
    Ok(Lib {
        start: sym!("awg_start"),
        inject: sym!("awg_inject"),
        deliver_carried: sym!("awg_deliver_carried"),
        set_carried: sym!("awg_set_carried"),
        last_handshake: sym!("awg_last_handshake"),
        listen_port: sym!("awg_listen_port"),
        endpoint: sym!("awg_endpoint"),
        stop: sym!("awg_stop"),
        free: sym!("awg_free"),
    })
}

/// One running WireGuard/AmneziaWG client. Packets go in with [`Awg::inject`]; packets out of the
/// tunnel go to the `output` callback given to [`Awg::start`], on Go's threads.
pub struct Awg {
    lib: &'static Lib,
    handle: c_int,
    /// The server, as the config names it (resolved at start).
    pub endpoint: Option<SocketAddrV4>,
}

impl Awg {
    /// # Safety
    /// `ctx` must stay valid for the callbacks until [`Awg::stop`] (or drop) returns.
    pub unsafe fn start(
        config: &str,
        output: OutputFn,
        carried: Option<CarriedFn>,
        ctx: *mut c_void,
    ) -> Result<Self, String> {
        let lib = lib()?;
        let cfg = CString::new(config).map_err(|_| "config has a NUL byte".to_string())?;
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = (lib.start)(cfg.as_ptr(), output, carried, ctx, &mut err);
        if handle == 0 {
            let why = if err.is_null() {
                "could not start".to_string()
            } else {
                let m = CStr::from_ptr(err).to_string_lossy().into_owned();
                (lib.free)(err);
                m
            };
            return Err(why);
        }
        let mut t = Self {
            lib,
            handle,
            endpoint: None,
        };
        t.endpoint = t.text(lib.endpoint).and_then(|s| s.parse().ok());
        Ok(t)
    }

    fn text(&self, f: unsafe extern "C" fn(c_int) -> *mut c_char) -> Option<String> {
        let raw = unsafe { f(self.handle) };
        if raw.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(raw) }
            .to_string_lossy()
            .into_owned();
        unsafe { (self.lib.free)(raw) };
        Some(s)
    }

    /// One IP packet into the tunnel; false when its queue is full.
    pub fn inject(&self, packet: &[u8]) -> bool {
        !packet.is_empty()
            && unsafe { (self.lib.inject)(self.handle, packet.as_ptr(), packet.len()) } == 1
    }

    /// A datagram from the server that came back inside Satmux.
    pub fn deliver_carried(&self, data: &[u8], from: SocketAddrV4) -> bool {
        let Ok(ip) = CString::new(from.ip().to_string()) else {
            return false;
        };
        unsafe {
            (self.lib.deliver_carried)(
                self.handle,
                data.as_ptr(),
                data.len(),
                ip.as_ptr(),
                from.port(),
            ) == 1
        }
    }

    /// Sends through Satmux (true) or straight to the server over UDP.
    pub fn set_carried(&self, on: bool) {
        unsafe { (self.lib.set_carried)(self.handle, on as c_int) }
    }

    /// Time since the newest handshake; None before the first.
    pub fn since_handshake(&self) -> Option<Duration> {
        let secs = unsafe { (self.lib.last_handshake)(self.handle) };
        if secs <= 0 {
            return None;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        Some(Duration::from_secs(now.saturating_sub(secs).max(0) as u64))
    }

    /// The local UDP port of its direct socket.
    pub fn listen_port(&self) -> u16 {
        unsafe { (self.lib.listen_port)(self.handle) as u16 }
    }

    pub fn endpoint_ip(&self) -> Option<Ipv4Addr> {
        self.endpoint.map(|e| *e.ip())
    }
}

impl Drop for Awg {
    fn drop(&mut self) {
        unsafe { (self.lib.stop)(self.handle) };
    }
}
