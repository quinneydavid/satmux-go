//! The tunnel engine: N warm carriers to one relay sharing a session id (a packet session keeps
//! its address across reconnects), packet mode (TUN_OPEN, TUN_CONFIG, FT_IP both ways) and
//! streams for the local HTTPS proxy. The app hands it packets and gets packets and events back.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// Statistics counters: 64-bit where the target has 64-bit atomics, else word-sized (32-bit MIPS
/// routers; byte counts wrap there after 4 GB).
#[cfg(target_has_atomic = "64")]
type Counter = std::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
type Counter = AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use satmux_core::frame::{
    self, FT_DATA_RAW, FT_DATA_ZLIB, FT_FIN, FT_GOAWAY, FT_IP, FT_PING, FT_PONG, FT_RST,
    FT_TUN_CONFIG, FT_TUN_OPEN, HDR_LEN, MAX_PAYLOAD,
};
use satmux_core::handshake::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio_rustls::TlsConnector;

use crate::{packet, tls};

/// Where packets and events go: the app (NEPacketTunnelFlow and its controller), or a test.
pub trait Sink: Send + Sync {
    /// IP packets for the system, in arrival order.
    fn packets(&self, packets: &[&[u8]]);
    /// A JSON event: {"type": "config" | "config_change" | "error" | "ready", ...}.
    fn event(&self, json: &str);
}

#[derive(Clone, Debug)]
pub struct Relay {
    pub host: String,
    pub ports: Vec<u16>,
    pub psk: Vec<u8>,
    pub pin: [u8; 32],
    pub proto: u8,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub carriers: usize,
    pub packet_mode: bool,
    pub queue_limit: usize,
    pub handshake_timeout: f64,
    pub max_backoff: f64,
    pub start_timeout: f64,
    pub client: String,
    /// PING at least this often (s); the relay's ping_interval applies when it is shorter. Phones
    /// keep the relay's (battery); a router asks for 5.
    pub max_ping_interval: f64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            carriers: 6,
            packet_mode: true,
            queue_limit: 256 * 1024,
            handshake_timeout: 20.0,
            max_backoff: 10.0,
            start_timeout: 45.0,
            client: format!("satmux-rust/{}", env!("CARGO_PKG_VERSION")),
            max_ping_interval: 60.0,
        }
    }
}

/// What a carrier hands a stream.
pub enum StreamEvent {
    Data(Vec<u8>),
    End,
}

pub struct Carrier {
    pub port: u16,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    queued: AtomicUsize,
    ready: AtomicBool,
    rtt_ms: Mutex<Option<f64>>,
    last_rx: Mutex<Instant>,
    /// When the oldest PING still waiting for an answer went out (nothing received since).
    ping_out: Mutex<Option<Instant>>,
    closed: Notify,
    alive: AtomicBool,
    ping_interval: Mutex<f64>,
    streams: Mutex<HashMap<u32, mpsc::Sender<StreamEvent>>>,
    next_sid: AtomicU32,
}

impl Carrier {
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// Queues encoded frames as they are.
    pub fn send_frame_bytes(&self, buf: Vec<u8>) -> bool {
        if !self.alive.load(Ordering::Relaxed) {
            return false;
        }
        self.queued.fetch_add(buf.len(), Ordering::Relaxed);
        self.tx.send(buf).is_ok()
    }

    pub fn send_frame(&self, ftype: u8, sid: u32, payload: &[u8]) -> bool {
        let mut b = Vec::with_capacity(HDR_LEN + payload.len());
        if frame::encode_into(&mut b, ftype, sid, payload).is_err() {
            return false;
        }
        self.send_frame_bytes(b)
    }

    fn close(&self) {
        if self.alive.swap(false, Ordering::SeqCst) {
            self.ready.store(false, Ordering::Relaxed);
            self.closed.notify_waiters();
            self.closed.notify_one();
        }
    }

    /// Registers a stream; its events arrive on the receiver.
    pub fn open_stream(&self) -> (u32, mpsc::Receiver<StreamEvent>) {
        let mut sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        if sid == 0 {
            sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel(64);
        self.streams.lock().unwrap().insert(sid, tx);
        (sid, rx)
    }

    pub fn forget_stream(&self, sid: u32) {
        self.streams.lock().unwrap().remove(&sid);
    }
}

#[derive(Default)]
struct Counters {
    packets_up: Counter,
    packets_down: Counter,
    bytes_up: Counter,
    bytes_down: Counter,
    drops_queue: Counter,
    drops_no_carrier: Counter,
    drops_ipv6: Counter,
    reconnects: Counter,
    streams_opened: Counter,
    streams_active: Counter,
}

pub struct Inner {
    pub relay: Relay,
    pub opts: Options,
    sess_id: [u8; 16],
    sink: Arc<dyn Sink>,
    slots: Mutex<Vec<(Option<Arc<Carrier>>, u16)>>,
    port_idx: AtomicUsize,
    running: AtomicBool,
    counters: Counters,
    config: Mutex<Option<Value>>,
    last_error: Mutex<Option<String>>,
    connected_since: Mutex<Option<f64>>,
    redial: Notify,
    started: AtomicBool,
}

fn now_s() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("random bytes");
    b
}

type Res<T> = Result<T, String>;

pub struct Engine {
    pub inner: Arc<Inner>,
    rt: Option<tokio::runtime::Runtime>,
    proxy_port: Option<u16>,
}

impl Engine {
    pub fn new(relay: Relay, opts: Options, sink: Arc<dyn Sink>) -> Res<Self> {
        if relay.ports.is_empty() {
            return Err("relay has no port".into());
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("satmux")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let carriers = opts.carriers.max(1);
        Ok(Self {
            inner: Arc::new(Inner {
                slots: Mutex::new(vec![(None, 0); carriers]),
                relay,
                opts: Options { carriers, ..opts },
                sess_id: random(),
                sink,
                port_idx: AtomicUsize::new(0),
                running: AtomicBool::new(false),
                counters: Counters::default(),
                config: Mutex::new(None),
                last_error: Mutex::new(None),
                connected_since: Mutex::new(None),
                redial: Notify::new(),
                started: AtomicBool::new(false),
            }),
            rt: Some(rt),
            proxy_port: None,
        })
    }

    pub fn runtime(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("runtime")
    }

    /// Dials the carriers. The first TUN_CONFIG (or a failure) arrives as an event.
    pub fn start(&self) {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let rt = self.runtime();
        for idx in 0..self.inner.opts.carriers {
            rt.spawn(self.inner.clone().maintain(idx));
        }
        rt.spawn(self.inner.clone().keepalive());
        let inner = self.inner.clone();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs_f64(inner.opts.start_timeout)).await;
            if inner.running.load(Ordering::Relaxed) && !inner.started.load(Ordering::Relaxed) {
                let why = inner
                    .last_error
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "no carrier came up".into());
                inner.fail(&format!("no tunnel configuration from the relay ({why})"));
            }
        });
    }

    /// Packets from the system (IPv4 goes to the relay; IPv6 TCP connects get a reset back).
    pub fn send_packets(&self, packets: &[&[u8]]) {
        self.inner.send_packets(packets);
    }

    /// After a network change or wake: drop every carrier and dial again at once.
    pub fn reconnect(&self) {
        self.inner.reconnect();
    }

    pub fn stop(&mut self) {
        self.inner.running.store(false, Ordering::SeqCst);
        for c in self.inner.carriers() {
            c.close();
        }
        self.inner.redial.notify_waiters();
        if let Some(rt) = self.rt.take() {
            rt.shutdown_timeout(Duration::from_millis(500));
        }
    }

    pub fn stats(&self) -> Value {
        self.inner.stats()
    }

    /// Starts the local HTTPS proxy on 127.0.0.1 and returns its port (once per engine).
    pub fn proxy_start(&mut self) -> Res<u16> {
        if let Some(p) = self.proxy_port {
            return Ok(p);
        }
        let inner = self.inner.clone();
        let (port, _task) = self
            .runtime()
            .block_on(crate::proxy::start(inner))
            .map_err(|e| e.to_string())?;
        self.proxy_port = Some(port);
        Ok(port)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Inner {
    /// After a network change or wake: drop every carrier and dial again at once.
    pub fn reconnect(&self) {
        for c in self.carriers() {
            c.close();
        }
        self.redial.notify_waiters();
    }

    pub fn carriers(&self) -> Vec<Arc<Carrier>> {
        self.slots
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(c, _)| c.clone())
            .collect()
    }

    pub fn ready(&self) -> Vec<Arc<Carrier>> {
        self.carriers()
            .into_iter()
            .filter(|c| c.ready.load(Ordering::Relaxed))
            .collect()
    }

    fn emit(&self, v: Value) {
        self.sink.event(&v.to_string());
    }

    fn fail(&self, why: &str) {
        if !self.started.swap(true, Ordering::SeqCst) {
            self.emit(json!({"type": "error", "error": why}));
        }
    }

    fn ready_changed(&self) {
        let n = self.ready().len();
        self.emit(json!({"type": "ready", "carriers": n}));
    }

    pub fn send_packets(&self, packets: &[&[u8]]) {
        let ready = self.ready();
        let mut rejects: Vec<Vec<u8>> = vec![];
        let c = &self.counters;
        for p in packets {
            let Some(first) = p.first() else { continue };
            if first >> 4 != 4 {
                c.drops_ipv6.fetch_add(1, Ordering::Relaxed);
                if let Some(r) = packet::ipv6_reject(p) {
                    rejects.push(r);
                }
                continue;
            }
            if ready.is_empty() || p.len() > MAX_PAYLOAD {
                c.drops_no_carrier.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let carrier = &ready[packet::flow_hash(p) as usize % ready.len()];
            if carrier.queued() > self.opts.queue_limit || !carrier.send_frame(FT_IP, 0, p) {
                c.drops_queue.fetch_add(1, Ordering::Relaxed);
            } else {
                c.packets_up.fetch_add(1, Ordering::Relaxed);
                c.bytes_up.fetch_add(p.len() as _, Ordering::Relaxed);
            }
        }
        if !rejects.is_empty() {
            let refs: Vec<&[u8]> = rejects.iter().map(|r| r.as_slice()).collect();
            self.sink.packets(&refs);
        }
    }

    /// The least busy ready carrier, for a new stream.
    pub fn carrier_for_stream(&self) -> Option<Arc<Carrier>> {
        self.ready().into_iter().min_by_key(|c| c.queued())
    }

    pub fn stream_opened(&self) {
        self.counters.streams_opened.fetch_add(1, Ordering::Relaxed);
        self.counters.streams_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stream_closed(&self) {
        self.counters.streams_active.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> Value {
        let c = &self.counters;
        #[allow(clippy::unnecessary_cast)]
        let g = |a: &Counter| a.load(Ordering::Relaxed) as u64;
        let slots = self.slots.lock().unwrap().clone();
        let ready: Vec<&Arc<Carrier>> = slots
            .iter()
            .filter_map(|(c, _)| c.as_ref())
            .filter(|c| c.ready.load(Ordering::Relaxed))
            .collect();
        let rtts: Vec<f64> = ready
            .iter()
            .filter_map(|c| *c.rtt_ms.lock().unwrap())
            .collect();
        let carriers: Vec<Value> = slots
            .iter()
            .map(|(c, port)| {
                let up = c.as_ref().is_some_and(|c| c.ready.load(Ordering::Relaxed));
                let rtt = if up {
                    c.as_ref().and_then(|c| *c.rtt_ms.lock().unwrap())
                } else {
                    None
                };
                json!({"port": port, "ready": up, "rttMs": rtt})
            })
            .collect();
        let cfg = self.config.lock().unwrap().clone().unwrap_or(Value::Null);
        json!({
            "carriersReady": ready.len(), "carriersWanted": self.opts.carriers,
            "packetsUp": g(&c.packets_up), "packetsDown": g(&c.packets_down),
            "bytesUp": g(&c.bytes_up), "bytesDown": g(&c.bytes_down),
            "dropsQueue": g(&c.drops_queue), "dropsNoCarrier": g(&c.drops_no_carrier),
            "dropsIPv6": g(&c.drops_ipv6), "reconnects": g(&c.reconnects), "packetsDiverted": 0,
            "rttMs": if rtts.is_empty() { Value::Null } else { json!(rtts.iter().sum::<f64>() / rtts.len() as f64) },
            "address": cfg.get("ipv4"), "statsURL": cfg.get("stats_url"),
            "lastError": *self.last_error.lock().unwrap(),
            "relay": self.relay.host,
            "streamsActive": g(&c.streams_active), "streamsOpened": g(&c.streams_opened),
            "carriers": carriers,
            "connectedSince": *self.connected_since.lock().unwrap(),
        })
    }

    fn current_port(&self) -> u16 {
        let ports = &self.relay.ports;
        ports[self.port_idx.load(Ordering::Relaxed) % ports.len()]
    }

    async fn connect(&self, port: u16) -> Res<(tokio_rustls::client::TlsStream<TcpStream>, f64)> {
        let r = &self.relay;
        let dial = async {
            let tcp = TcpStream::connect((r.host.as_str(), port))
                .await
                .map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            TlsConnector::from(tls::config(r.pin, r.proto))
                .connect(tls::server_name(&r.host), tcp)
                .await
                .map_err(|e| e.to_string())
        };
        let timeout = Duration::from_secs_f64(self.opts.handshake_timeout);
        let mut s = tokio::time::timeout(timeout, dial)
            .await
            .map_err(|_| format!("port {port}: timed out"))?
            .map_err(|e| format!("port {port}: {e}"))?;
        let flags = if self.opts.packet_mode {
            FLAG_PACKET
        } else {
            0
        };
        let hs = async {
            let expected = if r.proto == V5_VERSION {
                let ts = now_s() as u64;
                let cnonce = random::<16>();
                s.write_all(&v5_client_hello(
                    &r.psk,
                    flags,
                    &self.sess_id,
                    &r.pin,
                    ts,
                    &cnonce,
                ))
                .await
                .map_err(|e| e.to_string())?;
                v5_server_mac(&r.psk, &cnonce, &self.sess_id, &r.pin)
            } else {
                let mut head = [0u8; 36];
                s.read_exact(&mut head).await.map_err(|e| e.to_string())?;
                if &head[..4] != V4_MAGIC {
                    return Err("not a satmux v4 relay".to_string());
                }
                let nonce: [u8; 32] = head[4..].try_into().unwrap();
                s.write_all(&v4_client_hello(
                    &r.psk,
                    &nonce,
                    flags,
                    &self.sess_id,
                    &r.pin,
                ))
                .await
                .map_err(|e| e.to_string())?;
                v4_server_mac(&r.psk, &nonce, &self.sess_id, &r.pin)
            };
            let mut reply = [0u8; SERVER_REPLY_LEN];
            s.read_exact(&mut reply).await.map_err(|e| e.to_string())?;
            let n = check_server_reply(&reply, &expected).map_err(|e| match e {
                ReplyError::Refused => "relay refused the key".to_string(),
                ReplyError::BadMac => "bad server HMAC".to_string(),
            })?;
            let mut info = vec![0u8; n];
            s.read_exact(&mut info).await.map_err(|e| e.to_string())?;
            let ping = serde_json::from_slice::<Value>(&info)
                .ok()
                .and_then(|v| v["ping_interval"].as_f64())
                .unwrap_or(15.0)
                .clamp(5.0, 60.0);
            Ok::<f64, String>(ping)
        };
        let ping = tokio::time::timeout(timeout, hs)
            .await
            .map_err(|_| "handshake timed out".to_string())??;
        Ok((s, ping))
    }

    async fn maintain(self: Arc<Self>, idx: usize) {
        let mut backoff = 1.0f64;
        while self.running.load(Ordering::Relaxed) {
            let port = self.current_port();
            self.slots.lock().unwrap()[idx].1 = port;
            let mut got_through = false;
            match self.connect(port).await {
                Ok((tls, ping)) => {
                    got_through = true;
                    backoff = 1.0;
                    self.run_carrier(idx, port, tls, ping).await;
                }
                Err(e) => *self.last_error.lock().unwrap() = Some(e),
            }
            self.slots.lock().unwrap()[idx].0 = None;
            if !self.running.load(Ordering::Relaxed) {
                break;
            }
            self.counters.reconnects.fetch_add(1, Ordering::Relaxed);
            let mut delay = backoff;
            if !got_through && self.relay.ports.len() > 1 && port == self.current_port() {
                // blocked port or a cabin proxy breaking TLS: the next port gets a quick try
                let n = self.relay.ports.len();
                let _ = self.port_idx.compare_exchange(
                    self.port_idx.load(Ordering::Relaxed),
                    (self.port_idx.load(Ordering::Relaxed) + 1) % n,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                delay = 0.2;
            }
            backoff = (backoff * 1.5).min(self.opts.max_backoff);
            let redial = self.redial.notified();
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs_f64(delay)) => {}
                _ = redial => backoff = 1.0,
            }
        }
    }

    async fn run_carrier(
        &self,
        idx: usize,
        port: u16,
        tls: tokio_rustls::client::TlsStream<TcpStream>,
        ping: f64,
    ) {
        let (mut rd, mut wr) = tokio::io::split(tls);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let c = Arc::new(Carrier {
            port,
            tx,
            queued: AtomicUsize::new(0),
            ready: AtomicBool::new(true),
            rtt_ms: Mutex::new(None),
            last_rx: Mutex::new(Instant::now()),
            ping_out: Mutex::new(None),
            closed: Notify::new(),
            alive: AtomicBool::new(true),
            ping_interval: Mutex::new(ping),
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(1),
        });
        self.slots.lock().unwrap()[idx].0 = Some(c.clone());
        if self.opts.packet_mode {
            let open = json!({"client": self.opts.client}).to_string();
            c.send_frame(FT_TUN_OPEN, 0, open.as_bytes());
        }
        self.ready_changed();
        let wc = c.clone();
        let writer = tokio::spawn(async move {
            let mut out = Vec::with_capacity(1 << 17);
            while let Some(first) = rx.recv().await {
                out.clear();
                out.extend_from_slice(&first);
                while out.len() < (1 << 16) {
                    match rx.try_recv() {
                        Ok(more) => out.extend_from_slice(&more),
                        Err(_) => break,
                    }
                }
                let n = out.len();
                let ok = wr.write_all(&out).await.is_ok() && wr.flush().await.is_ok();
                wc.queued.fetch_sub(n.min(wc.queued()), Ordering::Relaxed);
                if !ok {
                    break;
                }
            }
            wc.close();
        });
        let mut buf = vec![0u8; 1 << 18];
        let mut filled = 0usize;
        let closed = c.closed.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        'outer: loop {
            if !c.alive.load(Ordering::Relaxed) {
                break;
            }
            let n = tokio::select! {
                r = rd.read(&mut buf[filled..]) => match r { Ok(0) | Err(_) => break, Ok(n) => n },
                _ = &mut closed => break,
            };
            filled += n;
            *c.last_rx.lock().unwrap() = Instant::now();
            *c.ping_out.lock().unwrap() = None;
            let mut at = 0;
            let mut down: Vec<(usize, usize)> = vec![];
            while let Some((ftype, sid, len)) = frame::peek(&buf[at..filled]) {
                let (ps, pe) = (at + HDR_LEN, at + len);
                at += len;
                match ftype {
                    FT_IP => down.push((ps, pe)),
                    FT_PING => {
                        c.send_frame(FT_PONG, 0, &buf[ps..pe.min(ps + 64)]);
                    }
                    FT_PONG if pe - ps == 8 => {
                        let sent = f64::from_be_bytes(buf[ps..pe].try_into().unwrap());
                        *c.rtt_ms.lock().unwrap() = Some(((now_s() - sent) * 1000.0).max(0.0));
                    }
                    FT_GOAWAY => break 'outer,
                    FT_TUN_CONFIG => self.handle_config(&buf[ps..pe]),
                    FT_DATA_RAW | FT_DATA_ZLIB | FT_FIN | FT_RST => {
                        if !down.is_empty() {
                            self.deliver(&buf, &mut down);
                        }
                        deliver_stream(&c, ftype, sid, &buf[ps..pe]).await;
                    }
                    _ => {}
                }
            }
            if !down.is_empty() {
                self.deliver(&buf, &mut down);
            }
            buf.copy_within(at..filled, 0);
            filled -= at;
        }
        c.close();
        writer.abort();
        let streams: Vec<_> = c.streams.lock().unwrap().drain().collect();
        for (_, s) in streams {
            let _ = s.try_send(StreamEvent::End);
        }
        self.ready_changed();
    }

    fn deliver(&self, buf: &[u8], down: &mut Vec<(usize, usize)>) {
        let refs: Vec<&[u8]> = down.iter().map(|(s, e)| &buf[*s..*e]).collect();
        let bytes: usize = refs.iter().map(|r| r.len()).sum();
        self.counters
            .packets_down
            .fetch_add(refs.len() as _, Ordering::Relaxed);
        self.counters
            .bytes_down
            .fetch_add(bytes as _, Ordering::Relaxed);
        self.sink.packets(&refs);
        down.clear();
    }

    fn handle_config(&self, payload: &[u8]) {
        let Ok(cfg) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        if let Some(err) = cfg.get("error").and_then(Value::as_str) {
            self.fail(&format!("relay refused packet mode: {err}"));
            return;
        }
        let Some(ip) = cfg.get("ipv4").and_then(Value::as_str).map(String::from) else {
            return;
        };
        let mut current = self.config.lock().unwrap();
        let before = current
            .as_ref()
            .and_then(|c| c.get("ipv4"))
            .and_then(Value::as_str)
            .map(String::from);
        match before {
            None => {
                *current = Some(cfg.clone());
                drop(current);
                *self.connected_since.lock().unwrap() = Some(now_s());
                self.started.store(true, Ordering::SeqCst);
                self.emit(json!({"type": "config", "config": cfg}));
            }
            Some(b) if b != ip => {
                *current = Some(cfg.clone());
                drop(current);
                self.emit(json!({"type": "config_change", "config": cfg}));
            }
            _ => {}
        }
    }

    /// PINGs every ping interval (round trip for the status). A PING unanswered for a few round
    /// trips (at least 3 s) is followed by one every 2 s; a carrier with no answer 10 s after its
    /// first unanswered PING (8 round trips on a slow link) is closed, so a dead link is noticed in
    /// seconds, not a minute. A carrier silent for 3 intervals is closed as before.
    async fn keepalive(self: Arc<Self>) {
        let mut last_ping = Instant::now();
        while self.running.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let ready = self.ready();
            let interval = ready
                .iter()
                .map(|c| *c.ping_interval.lock().unwrap())
                .fold(15.0f64, f64::min)
                .min(self.opts.max_ping_interval)
                .clamp(5.0, 60.0);
            let due = last_ping.elapsed().as_secs_f64() >= interval;
            if due {
                last_ping = Instant::now();
            }
            let stamp = now_s().to_be_bytes();
            for c in &ready {
                // cabin links stall without a reset: a silent carrier is closed
                if c.last_rx.lock().unwrap().elapsed().as_secs_f64() > (3.0 * interval).max(30.0) {
                    c.close();
                    continue;
                }
                let rtt = c.rtt_ms.lock().unwrap().unwrap_or(600.0) / 1000.0;
                let out = *c.ping_out.lock().unwrap();
                match out {
                    Some(t) if t.elapsed().as_secs_f64() > (8.0 * rtt).max(10.0) => c.close(),
                    Some(t)
                        if t.elapsed().as_secs_f64() > (4.0 * rtt).max(3.0)
                            && t.elapsed().as_secs() % 2 == 1 =>
                    {
                        let _ = c.send_frame(FT_PING, 0, &stamp);
                    }
                    Some(_) if due => {
                        let _ = c.send_frame(FT_PING, 0, &stamp);
                    }
                    None if due => {
                        *c.ping_out.lock().unwrap() = Some(Instant::now());
                        let _ = c.send_frame(FT_PING, 0, &stamp);
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn deliver_stream(c: &Carrier, ftype: u8, sid: u32, payload: &[u8]) {
    let sender = c.streams.lock().unwrap().get(&sid).cloned();
    let Some(s) = sender else { return };
    match ftype {
        FT_FIN | FT_RST => {
            c.streams.lock().unwrap().remove(&sid);
            let _ = s.send(StreamEvent::End).await;
        }
        _ => match frame::payload_data(ftype, payload) {
            Ok(d) => {
                let _ = s.send(StreamEvent::Data(d)).await;
            }
            Err(_) => {
                c.streams.lock().unwrap().remove(&sid);
                let _ = s.send(StreamEvent::End).await;
            }
        },
    }
}
