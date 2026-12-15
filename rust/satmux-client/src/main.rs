//! satmux-client: the satmux client for travel routers, a drop-in for `satmux.py client` there.
//!
//!   satmux-client client --carriers 12 --transparent-port 18082 --listen 127.0.0.1 \
//!     --socks-port 1080 --http-port 18080 --status-file /tmp/satmux-status.json --bind-iface wan,wwan
//!
//! The profile comes from `--profile` or `SATMUX_PROFILE`. Streams open 0-RTT: FT_OPEN goes out
//! with the app's first bytes, and the local app gets its answer at once.
//!
//! `--tun satmux0 --tun-table 202` adds a TUN device for UDP (Linux): packet mode to the same
//! relay, a default route through the device in that table while a carrier is ready.
//! `--vpn-exit <id>` chooses that VPN on the server as the exit (docs/PROTOCOL.md 3.5) for what
//! goes through the device.

mod carrier;
#[cfg(target_os = "linux")]
mod gateway;
mod net;
mod tls;
#[cfg(target_os = "linux")]
mod tun;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use carrier::{Event, Pool};
use satmux_core::frame::{self, FT_FIN, FT_OPEN, FT_RST, MAX_CHUNK};
use satmux_core::{Endpoint, Profile};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn log(msg: &str) {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("{t} [satmux-client] {msg}");
}

#[derive(Default)]
struct Args {
    profile: String,
    carriers: usize,
    listen: String,
    socks_port: u16,
    http_port: u16,
    transparent_port: u16,
    transparent_listen: String,
    status_file: String,
    bind_iface: String,
    tun: String,
    tun_carriers: usize,
    tun_table: u32,
    vpn_exit: String,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        profile: std::env::var("SATMUX_PROFILE").unwrap_or_default(),
        carriers: 6,
        listen: "127.0.0.1".into(),
        socks_port: 1080,
        http_port: 8080,
        transparent_listen: "0.0.0.0".into(),
        tun_carriers: 2,
        ..Default::default()
    };
    let mut it = std::env::args().skip(1).peekable();
    if it.peek().map(String::as_str) == Some("client") {
        it.next();
    }
    while let Some(k) = it.next() {
        if k == "--verbose" || k == "-v" {
            std::env::set_var("SATMUX_VERBOSE", "1");
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        let port = |v: &str| {
            v.parse::<u16>()
                .map_err(|_| format!("{k}: not a port: {v}"))
        };
        match k.as_str() {
            "--profile" => a.profile = v,
            "--carriers" => a.carriers = v.parse().map_err(|_| format!("--carriers: {v}"))?,
            "--listen" => a.listen = v,
            "--socks-port" => a.socks_port = port(&v)?,
            "--http-port" => a.http_port = port(&v)?,
            "--transparent-port" => a.transparent_port = port(&v)?,
            "--transparent-listen" => a.transparent_listen = v,
            "--status-file" => a.status_file = v,
            "--bind-iface" => a.bind_iface = v,
            "--tun" => a.tun = v,
            "--tun-carriers" => {
                a.tun_carriers = v.parse().map_err(|_| format!("--tun-carriers: {v}"))?
            }
            "--tun-table" => a.tun_table = v.parse().map_err(|_| format!("--tun-table: {v}"))?,
            "--vpn-exit" => {
                if v.is_empty()
                    || v.len() > 16
                    || !v
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                {
                    return Err(format!("--vpn-exit: not a VPN id: {v}"));
                }
                a.vpn_exit = v
            }
            // accepted for compatibility with the router's init script; not served here
            "--fast-port" | "--gh-sock" => {}
            other => return Err(format!("unknown option {other}")),
        }
    }
    if a.profile.is_empty() {
        return Err("need --profile satmux://... or SATMUX_PROFILE".into());
    }
    if !a.vpn_exit.is_empty() && a.tun.is_empty() {
        return Err("--vpn-exit needs --tun".into());
    }
    a.carriers = a.carriers.clamp(1, 64);
    a.tun_carriers = a.tun_carriers.clamp(1, 16);
    Ok(a)
}

/// Milliseconds for TCP + TLS with the right certificate, trying the relay's ports in turn.
async fn probe(ep: &Endpoint, ports: &[u16], proto: u8) -> Option<(f64, usize)> {
    for (i, port) in ports.iter().enumerate() {
        let t0 = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(8), async {
            let tcp = net::dial(&ep.host, *port, None).await?;
            TlsConnector::from(tls::config(ep.pin, proto))
                .connect(tls::server_name(&ep.host), tcp)
                .await
        })
        .await;
        if let Ok(Ok(_)) = r {
            return Some((t0.elapsed().as_secs_f64() * 1000.0, i));
        }
    }
    None
}

/// The relay that answers fastest; the profile's own when it is the only one.
async fn choose(prof: &Profile) -> Result<(Endpoint, usize), String> {
    let eps = prof.endpoints();
    if eps.len() == 1 {
        return Ok((eps[0].clone(), 0));
    }
    let results = futures_join(eps.iter().map(|ep| {
        let ports = prof.ports(ep.port);
        let ep = ep.clone();
        let proto = prof.proto;
        async move { (probe(&ep, &ports, proto).await, ep, ports) }
    }))
    .await;
    let mut best: Option<(f64, Endpoint, usize)> = None;
    for (r, ep, ports) in results {
        match r {
            Some((ms, i)) => {
                log(&format!(
                    "relay {}: {ms:.0} ms (port {})",
                    ep.host, ports[i]
                ));
                if best.as_ref().is_none_or(|b| ms < b.0) {
                    best = Some((ms, ep, i));
                }
            }
            None => log(&format!("relay {}: no answer", ep.host)),
        }
    }
    let (_, ep, i) = best.ok_or("no relay in the profile answered")?;
    Ok((ep, i))
}

async fn futures_join<F: std::future::Future + Send + 'static>(
    fs: impl Iterator<Item = F>,
) -> Vec<F::Output>
where
    F::Output: Send + 'static,
{
    let handles: Vec<_> = fs.map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in handles {
        if let Ok(v) = h.await {
            out.push(v);
        }
    }
    out
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Stream compression like satmux.py: none for port 443 or a TLS first record, and off for good
/// after two large frames that zlib did not shrink.
struct Compression {
    level: u8,
    misses: u8,
}

impl Compression {
    fn new(port: u16) -> Self {
        Self {
            level: if port == 443 { 0 } else { 1 },
            misses: 0,
        }
    }
    fn first(&mut self, d: &[u8]) {
        if self.level > 0 && d.len() >= 3 && matches!(d[0], 0x14..=0x17) && d[1] == 3 {
            self.level = 0;
        }
    }
    fn frame(&mut self, sid: u32, d: &[u8]) -> Vec<u8> {
        let f = frame::data_frame(sid, d, self.level);
        if self.level > 0 && f.ftype == frame::FT_DATA_RAW && d.len() > 128 {
            self.misses += 1;
            if self.misses >= 2 {
                self.level = 0;
            }
        }
        f.encode().unwrap_or_default()
    }
}

/// Opens a stream for `host:port`, then carries `local` both ways until either side ends.
/// `first` is data the app already sent (an HTTP proxy request), `ack` what to answer the app
/// once a carrier is there.
async fn relay_stream(
    pool: &Pool,
    host: String,
    port: u16,
    mut local: TcpStream,
    ack: &[u8],
    fail: &[u8],
    first: Option<Vec<u8>>,
) {
    let Some(c) = pool.wait_carrier().await else {
        let _ = local.write_all(fail).await;
        return;
    };
    pool.opens.fetch_add(1, Ordering::Relaxed);
    pool.rtt_saved
        .fetch_add(if is_ip(&host) { 1 } else { 2 }, Ordering::Relaxed);
    let (sid, mut events) = c.open_stream();
    let mut open = Vec::with_capacity(host.len() + 3);
    open.extend_from_slice(host.as_bytes());
    open.push(0);
    open.extend_from_slice(&port.to_be_bytes());
    if !c.send_frame(FT_OPEN, sid, &open).await {
        c.forget_stream(sid);
        let _ = local.write_all(fail).await;
        return;
    }
    if !ack.is_empty() && local.write_all(ack).await.is_err() {
        c.send_frame(FT_RST, sid, &[]).await;
        c.forget_stream(sid);
        return;
    }
    let (mut lr, mut lw) = local.into_split();
    let mut zc = Compression::new(port);
    if let Some(req) = first {
        zc.level = 1;
        c.send(zc.frame(sid, &req)).await;
        zc.level = Compression::new(port).level;
    }
    let up_c = c.clone();
    let up = async move {
        let mut buf = vec![0u8; MAX_CHUNK];
        let mut first_chunk = true;
        loop {
            match lr.read(&mut buf).await {
                Ok(0) => {
                    up_c.send_frame(FT_FIN, sid, &[]).await;
                    return;
                }
                Ok(n) => {
                    if first_chunk {
                        zc.first(&buf[..n]);
                        first_chunk = false;
                    }
                    if !up_c.send(zc.frame(sid, &buf[..n])).await {
                        return;
                    }
                }
                Err(_) => {
                    up_c.send_frame(FT_RST, sid, &[]).await;
                    return;
                }
            }
        }
    };
    let down_c = c.clone();
    let down = async move {
        let mut got_first = false;
        while let Some(ev) = events.recv().await {
            match ev {
                Event::Data(d) => {
                    if !got_first {
                        got_first = true;
                        down_c.open_answered();
                    }
                    if lw.write_all(&d).await.is_err() {
                        down_c.send_frame(FT_RST, sid, &[]).await;
                        break;
                    }
                }
                Event::End => break,
            }
        }
        if !got_first {
            down_c.open_answered();
        }
        let _ = lw.shutdown().await;
    };
    // The relay's FIN/RST ends the stream (the local socket closes, like satmux.py); the local
    // side's EOF only half-closes it (FIN to the relay), and the answer keeps coming.
    let up_task = tokio::spawn(up);
    down.await;
    up_task.abort();
    c.forget_stream(sid);
}

async fn handle_socks5(pool: Arc<Pool>, mut s: TcpStream) -> std::io::Result<()> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    s.write_all(b"\x05\x00").await?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[1] != 1 {
        s.write_all(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            .await?;
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut n = vec![0u8; l[0] as usize];
            s.read_exact(&mut n).await?;
            String::from_utf8_lossy(&n).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Ok(()),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let ok = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    let fail = b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00";
    relay_stream(&pool, host, u16::from_be_bytes(p), s, ok, fail, None).await;
    Ok(())
}

async fn handle_transparent(pool: Arc<Pool>, s: TcpStream) -> std::io::Result<()> {
    let dst = net::original_dst(&s)?;
    relay_stream(&pool, dst.ip().to_string(), dst.port(), s, b"", b"", None).await;
    Ok(())
}

fn split_host_port(hp: &str, default: u16) -> (String, u16) {
    match hp.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse() {
            Ok(port) => (h.trim_matches(|c| c == '[' || c == ']').to_string(), port),
            Err(_) => (hp.to_string(), default),
        },
        _ => (
            hp.trim_matches(|c| c == '[' || c == ']').to_string(),
            default,
        ),
    }
}

async fn handle_http(pool: Arc<Pool>, s: TcpStream) -> std::io::Result<()> {
    let mut r = BufReader::new(s);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), r.read_line(&mut line)).await??;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let (method, target, proto) = (
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
    );
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).await? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        headers.push(h);
    }
    let buffered = r.buffer().to_vec();
    let s = r.into_inner();
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&target, 443);
        let pre = if buffered.is_empty() {
            None
        } else {
            Some(buffered)
        };
        relay_stream(
            &pool,
            host,
            port,
            s,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            pre,
        )
        .await;
        return Ok(());
    }
    let (hostport, path) = if let Some(rest) = target.strip_prefix("http://") {
        match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.to_string(), "/".to_string()),
        }
    } else {
        let host = headers
            .iter()
            .find(|h| h.to_ascii_lowercase().starts_with("host:"))
            .map(|h| h[5..].trim().to_string())
            .unwrap_or_default();
        (host, target.clone())
    };
    let (host, port) = split_host_port(&hostport, 80);
    let mut req = format!("{method} {path} {proto}\r\n").into_bytes();
    for h in headers
        .iter()
        .filter(|h| !h.to_ascii_lowercase().starts_with("proxy-"))
    {
        req.extend_from_slice(h.as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(&buffered);
    relay_stream(
        &pool,
        host,
        port,
        s,
        b"",
        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
        Some(req),
    )
    .await;
    Ok(())
}

/// The client's state as JSON every 2 s (the router page reads it), same fields as satmux.py.
async fn status_writer(pool: Arc<Pool>, path: String, udp: Option<Udp>) {
    loop {
        // carriers whose PINGs go unanswered don't count: the page shows trouble within seconds
        let live: Vec<_> = pool.live().into_iter().filter(|c| !c.quiet()).collect();
        let mut rtts: Vec<f64> = live
            .iter()
            .filter_map(|c| *c.rtt_ms.lock().unwrap())
            .collect();
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mut per = serde_json::Map::new();
        let now = Instant::now();
        for u in &pool.uplinks {
            let resting = pool
                .uplink_rest
                .lock()
                .unwrap()
                .get(u)
                .map(|t| t.saturating_duration_since(now).as_secs())
                .unwrap_or(0);
            let n = live
                .iter()
                .filter(|c| pool.uplink_of.lock().unwrap().get(&c.idx) == Some(u))
                .count();
            per.insert(
                u.clone(),
                serde_json::json!({"carriers": n, "resting_s": resting}),
            );
        }
        let doc = serde_json::json!({
            "version": VERSION,
            "relay": pool.ep.host,
            "port": pool.ports[pool.port_idx.load(Ordering::Relaxed) % pool.ports.len()],
            "carriers": live.len(),
            "wanted": pool.wanted,
            "streams": live.iter().map(|c| c.streams()).sum::<usize>(),
            "uplinks": per,
            "time": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "rtt_ms": rtts.get(rtts.len() / 2).map(|r| (r * 10.0).round() / 10.0),
            "opens": pool.opens.load(Ordering::Relaxed),
            "rtt_saved": pool.rtt_saved.load(Ordering::Relaxed),
            "client": "rust",
            "udp": udp.as_ref().map(|u| u.get()),
        });
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, doc.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn serve<F, Fut>(listener: TcpListener, pool: Arc<Pool>, handler: F)
where
    F: Fn(Arc<Pool>, TcpStream) -> Fut + Send + Copy + 'static,
    Fut: std::future::Future<Output = std::io::Result<()>> + Send + 'static,
{
    loop {
        if let Ok((s, _)) = listener.accept().await {
            net::tune(&socket2::SockRef::from(&s));
            let pool = pool.clone();
            tokio::spawn(async move {
                let _ = handler(pool, s).await;
            });
        }
    }
}

#[cfg(target_os = "linux")]
type Udp = Arc<tun::Status>;
#[cfg(not(target_os = "linux"))]
type Udp = Arc<NoUdp>;
#[cfg(not(target_os = "linux"))]
struct NoUdp;
#[cfg(not(target_os = "linux"))]
impl NoUdp {
    fn get(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
}

/// The TUN device for UDP, when `--tun` names one.
fn start_udp(a: &Args, ep: &Endpoint, ports: &[u16], proto: u8) -> Result<Option<Udp>, String> {
    if a.tun.is_empty() {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        let relay = satmux_tunnel::Relay {
            host: ep.host.clone(),
            ports: ports.to_vec(),
            psk: ep.psk.clone(),
            pin: ep.pin,
            proto,
        };
        let cfg = tun::Config {
            name: a.tun.clone(),
            carriers: a.tun_carriers,
            table: a.tun_table,
            vpn_exit: Some(a.vpn_exit.clone()).filter(|v| !v.is_empty()),
        };
        let status = tun::start(cfg, relay)?;
        log(&format!(
            "UDP on {} ({} carriers{}{})",
            a.tun,
            a.tun_carriers,
            if a.tun_table != 0 {
                format!(", table {}", a.tun_table)
            } else {
                String::new()
            },
            if a.vpn_exit.is_empty() {
                String::new()
            } else {
                format!(", exit VPN {}", a.vpn_exit)
            }
        ));
        Ok(Some(status))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ep, ports, proto);
        Err("--tun needs Linux".into())
    }
}

async fn run(a: Args) -> Result<(), String> {
    let prof = Profile::parse(&a.profile).map_err(|e| e.to_string())?;
    // no relay answers (a login page, no internet yet): keep trying instead of exiting, so the
    // status file and the router page stay meaningful and no restart loop probes every relay
    let mut wait = 5;
    let (ep, port_i) = loop {
        match choose(&prof).await {
            Ok(x) => break x,
            Err(e) => {
                log(&format!("{e}; trying again in {wait} s"));
                if !a.status_file.is_empty() {
                    let doc = serde_json::json!({
                        "version": VERSION,
                        "carriers": 0,
                        "wanted": a.carriers,
                        "streams": 0,
                        "uplinks": {},
                        "time": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
                    });
                    let tmp = format!("{}.tmp", a.status_file);
                    if std::fs::write(&tmp, doc.to_string()).is_ok() {
                        let _ = std::fs::rename(&tmp, &a.status_file);
                    }
                }
                tokio::time::sleep(Duration::from_secs(wait)).await;
                wait = (wait * 2).min(30);
            }
        }
    };
    let ports = prof.ports(ep.port);
    log(&format!("using relay {}:{}", ep.host, ports[port_i]));
    let uplinks: Vec<String> = a
        .bind_iface
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let udp = start_udp(&a, &ep, &ports, prof.proto)?;
    let pool = Pool::new(ep, prof.proto, ports, port_i, a.carriers, uplinks.clone());
    for i in 0..a.carriers {
        tokio::spawn(pool.clone().maintain(i));
    }
    tokio::spawn(pool.clone().keepalive());
    tokio::spawn(pool.clone().uplink_watch());
    if !a.status_file.is_empty() {
        tokio::spawn(status_writer(pool.clone(), a.status_file.clone(), udp));
    }
    let bind = |host: &str, port: u16| {
        let addr = format!("{host}:{port}");
        async move {
            TcpListener::bind(&addr)
                .await
                .map_err(|e| format!("listen {addr}: {e}"))
        }
    };
    let mut tasks = vec![
        tokio::spawn(serve(
            bind(&a.listen, a.socks_port).await?,
            pool.clone(),
            handle_socks5,
        )),
        tokio::spawn(serve(
            bind(&a.listen, a.http_port).await?,
            pool.clone(),
            handle_http,
        )),
    ];
    if a.transparent_port != 0 {
        tasks.push(tokio::spawn(serve(
            bind(&a.transparent_listen, a.transparent_port).await?,
            pool.clone(),
            handle_transparent,
        )));
        log(&format!(
            "transparent TCP on :{} (redirect LAN TCP here)",
            a.transparent_port
        ));
    }
    if !uplinks.is_empty() {
        log(&format!(
            "carriers spread over uplinks {}",
            uplinks.join(", ")
        ));
    }
    log(&format!(
        "{VERSION} SOCKS5={}:{} (0-RTT) | HTTP={}:{} (0-RTT) -> {}:{} ({} carriers, v{} TLS, ChaCha20)",
        a.listen, a.socks_port, a.listen, a.http_port, pool.ep.host, pool.ep.port, a.carriers, prof.proto
    ));
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("satmux-client: {e}");
            std::process::exit(2);
        }
    };
    // Two workers: the travel router's chip has 2 cores (4 threads add little for crypto).
    let workers = std::env::var("SATMUX_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime");
    if let Err(e) = rt.block_on(run(args)) {
        eprintln!("satmux-client: {e}");
        std::process::exit(1);
    }
}
