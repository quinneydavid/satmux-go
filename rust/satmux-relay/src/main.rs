//! satmux-relay: the satmux relay in Rust, a drop-in for `satmux.py server`.
//!
//!   satmux-relay server --state-dir /var/lib/satmux --keyring /var/lib/satmux/keyring.txt \
//!     --health-port 8445 --tun
//!
//! Same flags, wire protocol, keyring pushes, stats file and pages as the Python relay.

mod carrier;
mod config;
mod fetch;
mod http;
mod httpc;
mod net;
mod pair;
mod places;
mod policy;
mod server;
mod stats;
mod tls;
mod tun;
mod vpn;

use tokio::signal::unix::{signal, SignalKind};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args = match config::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = rt.block_on(async move {
        let relay = match server::Relay::build(args) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        };
        if let Err(e) = relay.start().await {
            eprintln!("{e}");
            return 1;
        }
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            eprintln!("signals unavailable");
            return 1;
        };
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = int.recv() => break,
                _ = hup.recv() => relay.reload_keys(),
            }
        }
        relay.log("shutting down");
        relay.shutdown().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        0
    });
    std::process::exit(code);
}
