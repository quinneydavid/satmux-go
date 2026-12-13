//! satmux-cli: the tunnel without the tray, for scripts and tests.
//!
//!   satmux-cli --version
//!   satmux-cli check <satmux://...>     parse the link and rank its relays (no admin needed)
//!   satmux-cli connect <satmux://...>   connect until Ctrl-C (Windows, as administrator)

use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("--version") => {
            println!("satmux-cli {}", satmux_windows::VERSION);
            0
        }
        Some("check") if args.len() == 2 => match satmux_windows::parse_link(&args[1]) {
            Ok(l) => {
                println!("{}", l.name);
                for r in satmux_windows::rank(&l.relays, Duration::from_secs(3)) {
                    println!("  {} ports {:?}", r.host, r.ports);
                }
                for v in &l.profile.vpns {
                    let kind = if v.exit { "exit" } else { "split" };
                    println!("  VPN {} ({kind}) on {}", v.label, v.server);
                }
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Some("connect") if args.len() == 2 => connect(&args[1]),
        _ => {
            eprintln!("usage: satmux-cli --version | check <link> | connect <link>");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(windows)]
fn connect(link: &str) -> i32 {
    match satmux_windows::win::Tunnel::start(link) {
        Ok(t) => {
            println!("Connected to {}. Ctrl-C ends it.", t.relay());
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn connect(_link: &str) -> i32 {
    eprintln!("connect needs Windows");
    1
}
