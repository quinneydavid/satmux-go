//! satmux app core: carriers to one relay, packet mode and the local HTTPS proxy, for the apps
//! (iOS, iPadOS, macOS now; Windows and Android next). The apps call it through the C interface
//! in `include/satmux_tunnel.h`; Rust callers use [`Engine`].

pub mod engine;
pub mod ffi;
pub mod packet;
pub mod proxy;
mod tls;

pub use engine::{Engine, Options, Relay, Sink};
