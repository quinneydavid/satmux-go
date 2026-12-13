//! Drives the app core through its C interface against a real relay, the way the apps do:
//!
//!   satmux-tunnel-probe --profile 'satmux://...' --relay 127.0.0.1:8444 --echo 127.0.0.1:7
//!
//! (`tests/probe_harness.py` starts the relay and the echo server.) Waits for the tunnel
//! configuration, sends ICMP echoes as packets (the relay's loopback backend answers them),
//! then carries a stream through the local HTTPS proxy to the echo server.

use std::ffi::{c_char, c_void, CStr, CString};
use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use satmux_core::Profile;
use satmux_tunnel::ffi::*;
use serde_json::Value;

enum Msg {
    Packets(Vec<Vec<u8>>),
    Event(String),
}

extern "C" fn on_packets(
    ctx: *mut c_void,
    packets: *const *const u8,
    lens: *const usize,
    count: usize,
) {
    let tx = unsafe { &*(ctx as *const mpsc::Sender<Msg>) };
    let ptrs = unsafe { std::slice::from_raw_parts(packets, count) };
    let lens = unsafe { std::slice::from_raw_parts(lens, count) };
    let list = ptrs
        .iter()
        .zip(lens)
        .map(|(p, l)| unsafe { std::slice::from_raw_parts(*p, *l) }.to_vec())
        .collect();
    let _ = tx.send(Msg::Packets(list));
}

extern "C" fn on_event(ctx: *mut c_void, json: *const c_char) {
    let tx = unsafe { &*(ctx as *const mpsc::Sender<Msg>) };
    let s = unsafe { CStr::from_ptr(json) }
        .to_string_lossy()
        .to_string();
    let _ = tx.send(Msg::Event(s));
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

fn icmp_echo(src: [u8; 4], dst: [u8; 4], ident: u16) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&ident.to_be_bytes());
    icmp.extend_from_slice(&1u16.to_be_bytes());
    icmp.extend_from_slice(b"satmux-tunnel");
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

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn run() -> Result<(), String> {
    let prof = Profile::parse(&arg("--profile").ok_or("--profile")?).map_err(|e| e.0)?;
    let ep = prof
        .endpoints()
        .into_iter()
        .next()
        .ok_or("profile has no relay")?;
    let (host, port) = arg("--relay")
        .and_then(|r| {
            r.rsplit_once(':')
                .map(|(h, p)| (h.to_string(), p.to_string()))
        })
        .ok_or("--relay host:port")?;
    let echo = arg("--echo").ok_or("--echo host:port")?;
    let relay = serde_json::json!({"host": host, "ports": [port.parse::<u16>().map_err(|e| e.to_string())?],
        "psk": hex::encode(&ep.psk), "pin": hex::encode(ep.pin), "proto": prof.proto});
    let opts =
        serde_json::json!({"carriers": 3, "client": "satmux-tunnel-probe", "startTimeout": 20});
    let (tx, rx) = mpsc::channel::<Msg>();
    let ctx = Box::into_raw(Box::new(tx));
    let rj = CString::new(relay.to_string()).unwrap();
    let oj = CString::new(opts.to_string()).unwrap();
    let mut err: *mut c_char = std::ptr::null_mut();
    let t = unsafe {
        satmux_tunnel_new(
            rj.as_ptr(),
            oj.as_ptr(),
            ctx.cast(),
            on_packets,
            on_event,
            &mut err,
        )
    };
    if t.is_null() {
        let e = unsafe { CStr::from_ptr(err) }.to_string_lossy().to_string();
        unsafe { satmux_string_free(err) };
        return Err(e);
    }
    unsafe { satmux_tunnel_start(t) };
    let result = (|| {
        let cfg: Value = loop {
            match rx
                .recv_timeout(Duration::from_secs(25))
                .map_err(|_| "no event from the engine")?
            {
                Msg::Event(e) => {
                    let v: Value = serde_json::from_str(&e).map_err(|e| e.to_string())?;
                    match v["type"].as_str() {
                        Some("config") => break v["config"].clone(),
                        Some("error") => return Err(format!("engine: {}", v["error"])),
                        _ => {}
                    }
                }
                Msg::Packets(_) => {}
            }
        };
        let addr: Vec<u8> = cfg["ipv4"]
            .as_str()
            .ok_or("no address")?
            .split('.')
            .filter_map(|x| x.parse().ok())
            .collect();
        let src: [u8; 4] = addr.try_into().map_err(|_| "bad address")?;
        println!("tunnel up: address {} (mtu {})", cfg["ipv4"], cfg["mtu"]);
        std::thread::sleep(Duration::from_millis(500)); // the other carriers come up
        let pings: Vec<Vec<u8>> = (0..10)
            .map(|i| icmp_echo(src, [1, 1, 1, 1], 2000 + i))
            .collect();
        let ptrs: Vec<*const u8> = pings.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = pings.iter().map(|p| p.len()).collect();
        unsafe { satmux_tunnel_send_packets(t, ptrs.as_ptr(), lens.as_ptr(), pings.len()) };
        let mut replies = 0;
        while replies < pings.len() {
            match rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| format!("{replies}/10 echo replies"))?
            {
                Msg::Packets(ps) => {
                    replies += ps
                        .iter()
                        .filter(|p| p.len() > 20 && p[9] == 1 && p[20] == 0)
                        .count()
                }
                Msg::Event(_) => {}
            }
        }
        println!("packet mode: {replies}/10 echo replies");
        let proxy = unsafe { satmux_tunnel_proxy_start(t) };
        if proxy == 0 {
            return Err("proxy did not start".into());
        }
        let mut s =
            std::net::TcpStream::connect(("127.0.0.1", proxy)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        write!(s, "CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").map_err(|e| e.to_string())?;
        let mut head = [0u8; 39];
        s.read_exact(&mut head).map_err(|e| e.to_string())?;
        if !head.starts_with(b"HTTP/1.1 200") {
            return Err(format!("proxy said {:?}", String::from_utf8_lossy(&head)));
        }
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut w = s.try_clone().map_err(|e| e.to_string())?;
        let p2 = payload.clone();
        let writer = std::thread::spawn(move || w.write_all(&p2));
        let mut got = vec![0u8; payload.len()];
        s.read_exact(&mut got).map_err(|e| format!("stream: {e}"))?;
        let _ = writer.join();
        if got != payload {
            return Err("stream data differs".into());
        }
        println!("stream mode (local proxy): 300 KB echoed intact");
        let st = unsafe { satmux_tunnel_stats(t) };
        let stats = unsafe { CStr::from_ptr(st) }.to_string_lossy().to_string();
        unsafe { satmux_string_free(st) };
        let v: Value = serde_json::from_str(&stats).map_err(|e| e.to_string())?;
        println!(
            "stats: carriers {}/{}, packets up {} down {}, streams opened {}",
            v["carriersReady"],
            v["carriersWanted"],
            v["packetsUp"],
            v["packetsDown"],
            v["streamsOpened"]
        );
        if v["packetsUp"].as_u64() < Some(10) || v["streamsOpened"].as_u64() < Some(1) {
            return Err("stats do not add up".into());
        }
        Ok(())
    })();
    unsafe { satmux_tunnel_free(t) };
    drop(unsafe { Box::from_raw(ctx) });
    result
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
