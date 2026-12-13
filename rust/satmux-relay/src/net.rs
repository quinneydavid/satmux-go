//! Socket tuning, and the initial congestion window on the default routes.

use std::os::fd::AsRawFd;
use std::sync::OnceLock;

use socket2::SockRef;

fn default_is_bbr() -> bool {
    static IS_BBR: OnceLock<bool> = OnceLock::new();
    *IS_BBR.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .map(|s| s.trim() == "bbr")
            .unwrap_or(false)
    })
}

/// TCP_NODELAY, keepalive (30 s, then every 10 s, 6 probes), the MSS, BBR when the kernel has it.
/// Buffers stay autotuned: a fixed size caps one transfer's window on a 600 ms path.
pub fn tune(sock: &SockRef<'_>, mss: u32) {
    let _ = sock.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10))
        .with_retries(6);
    let _ = sock.set_tcp_keepalive(&ka);
    let _ = sock.set_mss(mss);
    if !default_is_bbr() {
        let bbr = b"bbr";
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                bbr.as_ptr().cast(),
                bbr.len() as libc::socklen_t,
            );
        }
    }
}

/// Raises initcwnd/initrwnd on the default IPv4 routes (Linux, root). Returns the route changed,
/// once, for the log. Re-run from housekeeping: a DHCP renewal can rewrite the route.
pub fn tune_routes(n: u32) -> Option<String> {
    if n == 0 || unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let out = std::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    let mut changed = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut words: Vec<String> = line.split_whitespace().map(String::from).collect();
        if words.is_empty()
            || (line.contains(&format!("initcwnd {n}")) && line.contains(&format!("initrwnd {n}")))
        {
            continue;
        }
        for opt in ["initcwnd", "initrwnd"] {
            if let Some(i) = words.iter().position(|w| w == opt) {
                words.drain(i..(i + 2).min(words.len()));
            }
        }
        let mut args = vec!["route".to_string(), "change".to_string()];
        args.extend(words.iter().cloned());
        args.extend([
            "initcwnd".into(),
            n.to_string(),
            "initrwnd".into(),
            n.to_string(),
        ]);
        let ok = std::process::Command::new("ip")
            .args(&args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok && changed.is_none() {
            changed = Some(words.iter().take(3).cloned().collect::<Vec<_>>().join(" "));
        }
    }
    changed
}
