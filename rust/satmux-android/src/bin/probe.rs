//! Drives the Android tunnel against a real relay the way the app does: the profile link, the
//! config event, then packets through a descriptor (a SOCK_SEQPACKET pair stands in for the
//! VpnService TUN). `tests/probe_harness.py` starts the relay:
//!
//!   satmux-android-probe --profile 'satmux://...' --relay 127.0.0.1:8444

use std::sync::mpsc;
use std::time::Duration;

use satmux_android::{profile, Events, Tunnel};
use serde_json::{json, Value};

struct Chan(mpsc::Sender<String>);
impl Events for Chan {
    fn event(&self, json: &str) {
        let _ = self.0.send(json.to_string());
    }
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn checksum(data: &[u8]) -> u16 {
    let mut s: u32 = data
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn icmp_echo(src: [u8; 4], dst: [u8; 4], seq: u16) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0x5a, 0x5a];
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"satmux-android");
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend(icmp);
    ip
}

fn run() -> Result<(), String> {
    let link = arg("--profile").ok_or("--profile")?;
    let (host, port) = arg("--relay")
        .and_then(|r| {
            r.rsplit_once(':')
                .map(|(h, p)| (h.to_string(), p.to_string()))
        })
        .ok_or("--relay host:port")?;
    let p = profile(&link)?;
    let mut relay = p["relays"][0].clone();
    relay["host"] = json!(host);
    relay["ports"] = json!([port.parse::<u16>().map_err(|e| e.to_string())?]);
    let opts = json!({"carriers": 3, "client": "satmux-android-probe", "startTimeout": 20});
    let (tx, rx) = mpsc::channel();
    let mut t = Tunnel::new(&relay.to_string(), &opts.to_string(), Box::new(Chan(tx)))?;
    t.start();
    let cfg: Value = loop {
        let e = rx
            .recv_timeout(Duration::from_secs(25))
            .map_err(|_| "no event from the engine")?;
        let v: Value = serde_json::from_str(&e).map_err(|e| e.to_string())?;
        match v["type"].as_str() {
            Some("config") => break v["config"].clone(),
            Some("error") => return Err(format!("engine: {}", v["error"])),
            _ => {}
        }
    };
    let src: [u8; 4] = cfg["ipv4"]
        .as_str()
        .ok_or("no address")?
        .split('.')
        .filter_map(|x| x.parse().ok())
        .collect::<Vec<u8>>()
        .try_into()
        .map_err(|_| "bad address")?;
    println!("tunnel up: address {} (mtu {})", cfg["ipv4"], cfg["mtu"]);
    let mut fds = [0; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) } != 0 {
        return Err("socketpair".into());
    }
    let [tun, app] = fds;
    t.attach(tun)?;
    unsafe { libc::close(tun) };
    std::thread::sleep(Duration::from_millis(500));
    for i in 0..10 {
        let ping = icmp_echo(src, [1, 1, 1, 1], i);
        unsafe { libc::write(app, ping.as_ptr().cast(), ping.len()) };
    }
    let tv = libc::timeval {
        tv_sec: 10,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            app,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as u32,
        )
    };
    let mut replies = 0;
    let mut buf = [0u8; 65536];
    while replies < 10 {
        let n = unsafe { libc::read(app, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return Err(format!("{replies}/10 echo replies"));
        }
        let pkt = &buf[..n as usize];
        if pkt.len() > 20 && pkt[9] == 1 && pkt[20] == 0 {
            replies += 1;
        }
    }
    println!("packet mode through the descriptor: {replies}/10 echo replies");
    let stats: Value = serde_json::from_str(&t.stats()).map_err(|e| e.to_string())?;
    println!(
        "stats: carriers {}/{}, packets up {} down {}",
        stats["carriersReady"], stats["carriersWanted"], stats["packetsUp"], stats["packetsDown"]
    );
    drop(t);
    unsafe { libc::close(app) };
    Ok(())
}

fn main() {
    match run() {
        Ok(()) => println!("probe passed"),
        Err(e) => {
            eprintln!("probe failed: {e}");
            std::process::exit(1);
        }
    }
}
