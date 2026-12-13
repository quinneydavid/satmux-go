//! The carrier pool: N TLS carriers to one relay, spread over the uplinks, redialled when they
//! drop. Streams ride one carrier each; a new stream goes to the least busy carrier.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use satmux_core::frame::{self, FT_FIN, FT_GOAWAY, FT_PING, FT_PONG, FT_RST, HDR_LEN};
use satmux_core::handshake::*;
use satmux_core::Endpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::{log, net, tls};

/// What a carrier hands a stream.
pub enum Event {
    Data(Vec<u8>),
    End,
}

pub struct Carrier {
    pub idx: usize,
    tx: mpsc::Sender<Vec<u8>>,
    pub alive: AtomicBool,
    streams: Mutex<HashMap<u32, mpsc::Sender<Event>>>,
    next_sid: AtomicU32,
    pub inflight_opens: AtomicUsize,
    queued: AtomicUsize,
    load: Mutex<(f64, Instant)>,
    pub rtt_ms: Mutex<Option<f64>>,
    last_rx: Mutex<Instant>,
    /// When the oldest PING still waiting for an answer went out (nothing received since).
    ping_out: Mutex<Option<Instant>>,
    closed: Notify,
}

impl Carrier {
    fn record(&self, n: usize) {
        let mut l = self.load.lock().unwrap();
        let now = Instant::now();
        let dt = now.duration_since(l.1).as_secs_f64();
        l.0 = l.0 * 0.35f64.powf(dt) + n as f64;
        l.1 = now;
    }

    fn current_load(&self) -> f64 {
        let l = self.load.lock().unwrap();
        l.0 * 0.35f64.powf(l.1.elapsed().as_secs_f64())
    }

    /// A PING out since `t` is overdue: a few round trips and at least 3 s.
    fn suspect(&self, t: Instant, rtt: Duration) -> bool {
        t.elapsed() > (rtt * 4).max(Duration::from_secs(3))
    }

    /// No answer to a PING for a while: new streams go to other carriers.
    pub fn quiet(&self) -> bool {
        let rtt = Duration::from_secs_f64(self.rtt_ms.lock().unwrap().unwrap_or(600.0) / 1000.0);
        self.ping_out
            .lock()
            .unwrap()
            .is_some_and(|t| self.suspect(t, rtt))
    }

    pub fn streams(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    /// Queues one encoded frame; waits when the carrier's queue is full (backpressure).
    pub async fn send(&self, buf: Vec<u8>) -> bool {
        if !self.alive.load(Ordering::Relaxed) {
            return false;
        }
        self.record(buf.len());
        self.queued.fetch_add(buf.len(), Ordering::Relaxed);
        self.tx.send(buf).await.is_ok()
    }

    pub async fn send_frame(&self, ftype: u8, sid: u32, payload: &[u8]) -> bool {
        let mut b = Vec::with_capacity(HDR_LEN + payload.len());
        if frame::encode_into(&mut b, ftype, sid, payload).is_err() {
            return false;
        }
        self.send(b).await
    }

    /// Registers a stream; its events arrive on the returned receiver.
    pub fn open_stream(&self) -> (u32, mpsc::Receiver<Event>) {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(32);
        self.streams.lock().unwrap().insert(sid, tx);
        self.inflight_opens.fetch_add(1, Ordering::Relaxed);
        (sid, rx)
    }

    /// A stream got its first byte (or ended without one): one fewer open in flight.
    pub fn open_answered(&self) {
        let mut v = self.inflight_opens.load(Ordering::Relaxed);
        while v > 0 {
            match self.inflight_opens.compare_exchange_weak(
                v,
                v - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(now) => v = now,
            }
        }
    }

    pub fn forget_stream(&self, sid: u32) {
        self.streams.lock().unwrap().remove(&sid);
    }

    fn close(&self) {
        self.alive.store(false, Ordering::Relaxed);
        self.closed.notify_waiters();
    }
}

pub struct Pool {
    pub ep: Endpoint,
    pub proto: u8,
    pub ports: Vec<u16>,
    pub port_idx: AtomicUsize,
    pub wanted: usize,
    pub uplinks: Vec<String>,
    pub uplink_rest: Mutex<HashMap<String, Instant>>,
    pub uplink_of: Mutex<HashMap<usize, String>>,
    pub carriers: Mutex<Vec<Option<Arc<Carrier>>>>,
    sess_id: [u8; 16],
    ping_interval_ms: AtomicUsize,
    rr: AtomicUsize,
    /// When a carrier was last handed out (a long gap: the link is down or behind a login page).
    last_pick: Mutex<Instant>,
    pub opens: AtomicUsize,
    pub rtt_saved: AtomicUsize,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("random bytes");
    b
}

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

impl Pool {
    pub fn new(
        ep: Endpoint,
        proto: u8,
        ports: Vec<u16>,
        port_idx: usize,
        wanted: usize,
        uplinks: Vec<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            ep,
            proto,
            ports,
            port_idx: AtomicUsize::new(port_idx),
            wanted,
            uplinks,
            uplink_rest: Mutex::new(HashMap::new()),
            uplink_of: Mutex::new(HashMap::new()),
            carriers: Mutex::new(vec![None; wanted]),
            sess_id: random(),
            ping_interval_ms: AtomicUsize::new(12_000),
            rr: AtomicUsize::new(0),
            last_pick: Mutex::new(Instant::now()),
            opens: AtomicUsize::new(0),
            rtt_saved: AtomicUsize::new(0),
        })
    }

    pub fn live(&self) -> Vec<Arc<Carrier>> {
        self.carriers
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .filter(|c| c.alive.load(Ordering::Relaxed))
            .cloned()
            .collect()
    }

    fn resting(&self, iface: &str) -> bool {
        self.uplink_rest
            .lock()
            .unwrap()
            .get(iface)
            .is_some_and(|t| *t > Instant::now())
    }

    pub fn rest(&self, iface: &str, secs: u64) -> bool {
        let mut r = self.uplink_rest.lock().unwrap();
        let was = r.get(iface).is_some_and(|t| *t > Instant::now());
        r.insert(
            iface.to_string(),
            Instant::now() + Duration::from_secs(secs),
        );
        !was
    }

    /// Each slot keeps "its" uplink while that one is healthy, so carriers split evenly.
    fn pick_uplink(&self, idx: usize) -> Option<String> {
        if self.uplinks.is_empty() {
            return None;
        }
        let healthy: Vec<&String> = self.uplinks.iter().filter(|u| !self.resting(u)).collect();
        let want = &self.uplinks[idx % self.uplinks.len()];
        if healthy.contains(&want) {
            return Some(want.clone());
        }
        let pool: Vec<&String> = if healthy.is_empty() {
            self.uplinks.iter().collect()
        } else {
            healthy
        };
        Some(pool[idx % pool.len()].clone())
    }

    /// The least busy carrier: lightly loaded first, then fewest opens waiting for a first byte.
    pub fn pick(&self) -> Option<Arc<Carrier>> {
        let rr = self.rr.fetch_add(1, Ordering::Relaxed) % 97;
        let live = self.live();
        let healthy: Vec<_> = live.iter().filter(|c| !c.quiet()).cloned().collect();
        // all quiet (a dead link): wait_carrier fails fast instead of handing out a dead carrier
        healthy.into_iter().min_by_key(|c| {
            let ld = c.current_load();
            let bucket = if ld < 4096.0 {
                0
            } else if ld < 65536.0 {
                1
            } else {
                2
            };
            (
                bucket,
                c.inflight_opens.load(Ordering::Relaxed),
                (ld / 4096.0) as u64,
                c.queued.load(Ordering::Relaxed),
                (c.idx + rr) % 97,
            )
        })
    }

    pub async fn wait_carrier(&self) -> Option<Arc<Carrier>> {
        let t0 = Instant::now();
        loop {
            if let Some(c) = self.pick() {
                *self.last_pick.lock().unwrap() = Instant::now();
                return Some(c);
            }
            // no carrier for a while (an outage, a login page): refuse at once rather than hang
            // every app for 8 s
            let down = self.last_pick.lock().unwrap().elapsed() > Duration::from_secs(15);
            let wait = if down {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(8)
            };
            if t0.elapsed() > wait {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn ping_interval(&self) -> Duration {
        Duration::from_millis(self.ping_interval_ms.load(Ordering::Relaxed) as u64)
    }

    async fn connect(&self, idx: usize) -> Res<(TlsStream<TcpStream>, Option<String>)> {
        let port_i = self.port_idx.load(Ordering::Relaxed) % self.ports.len();
        let port = self.ports[port_i];
        let iface = self.pick_uplink(idx);
        let rotate = || {
            if self.ports.len() > 1 {
                let _ = self.port_idx.compare_exchange(
                    port_i,
                    (port_i + 1) % self.ports.len(),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        };
        let dialled = tokio::time::timeout(Duration::from_secs(20), async {
            let tcp = net::dial(&self.ep.host, port, iface.as_deref()).await?;
            let tls = TlsConnector::from(tls::config(self.ep.pin, self.proto))
                .connect(tls::server_name(&self.ep.host), tcp)
                .await?;
            Ok::<_, std::io::Error>(tls)
        })
        .await;
        let mut tls = match dialled {
            Ok(Ok(t)) => t,
            other => {
                if let Some(u) = &iface {
                    // short: behind a login page the link comes back the moment someone signs in
                    if self.rest(u, 5) {
                        log(&format!(
                            "uplink {u} did not reach the relay; resting it 5 s"
                        ));
                    }
                }
                rotate();
                let why = match other {
                    Ok(Err(e)) => e.to_string(),
                    _ => "timed out".into(),
                };
                return Err(format!("port {port}: {why}").into());
            }
        };
        if let Some(u) = &iface {
            if self.uplink_rest.lock().unwrap().remove(u).is_some() {
                log(&format!("uplink {u} is back"));
            }
            self.uplink_of.lock().unwrap().insert(idx, u.clone());
        }
        let cert = self.ep.pin; // the verifier accepted only this certificate
        let psk = &self.ep.psk;
        let expected = if self.proto == V5_VERSION {
            let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let cnonce = random::<16>();
            tls.write_all(&v5_client_hello(psk, 0, &self.sess_id, &cert, ts, &cnonce))
                .await?;
            v5_server_mac(psk, &cnonce, &self.sess_id, &cert)
        } else {
            let mut head = [0u8; 36];
            tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut head)).await??;
            if &head[..4] != V4_MAGIC {
                return Err("not a satmux v4 relay".into());
            }
            let nonce: [u8; 32] = head[4..].try_into()?;
            tls.write_all(&v4_client_hello(psk, &nonce, 0, &self.sess_id, &cert))
                .await?;
            v4_server_mac(psk, &nonce, &self.sess_id, &cert)
        };
        let mut reply = [0u8; SERVER_REPLY_LEN];
        tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut reply)).await??;
        let n = match check_server_reply(&reply, &expected) {
            Ok(n) => n,
            Err(ReplyError::Refused) => {
                return Err("relay refused the key (revoked or wrong key, or the clock is more than 5 minutes off)".into())
            }
            Err(ReplyError::BadMac) => return Err("bad server HMAC".into()),
        };
        let mut info = vec![0u8; n];
        tls.read_exact(&mut info).await?;
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&info) {
            let secs = v["ping_interval"].as_f64().unwrap_or(12.0).clamp(5.0, 60.0);
            self.ping_interval_ms
                .store((secs * 1000.0) as usize, Ordering::Relaxed);
        }
        Ok((tls, iface))
    }

    /// Keeps carrier slot `idx` connected, forever.
    pub async fn maintain(self: Arc<Self>, idx: usize) {
        let mut backoff = 1.0f64;
        loop {
            match self.connect(idx).await {
                Ok((tls, _iface)) => {
                    backoff = 1.0;
                    self.run_carrier(idx, tls).await;
                }
                Err(e) => {
                    if std::env::var_os("SATMUX_VERBOSE").is_some() {
                        log(&format!("carrier #{idx} down: {e}"));
                    }
                }
            }
            self.carriers.lock().unwrap()[idx] = None;
            tokio::time::sleep(Duration::from_secs_f64(backoff)).await;
            backoff = (backoff * 1.5).min(5.0);
        }
    }

    async fn run_carrier(&self, idx: usize, tls: TlsStream<TcpStream>) {
        let (mut rd, wr) = tokio::io::split(tls);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let c = Arc::new(Carrier {
            idx,
            tx,
            alive: AtomicBool::new(true),
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(1),
            inflight_opens: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            load: Mutex::new((0.0, Instant::now())),
            rtt_ms: Mutex::new(None),
            last_rx: Mutex::new(Instant::now()),
            ping_out: Mutex::new(None),
            closed: Notify::new(),
        });
        self.carriers.lock().unwrap()[idx] = Some(c.clone());
        let ready = self.live().len();
        log(&format!(
            "carrier #{idx} ready v{} (warm pool {ready}/{})",
            self.proto, self.wanted
        ));
        let writer = tokio::spawn(write_loop(c.clone(), wr, rx));
        // Frames are read in place: TLS plaintext lands in `buf[filled..]`, each payload is copied
        // once (to its stream), and only a trailing partial frame moves to the front. The buffer
        // is zeroed once: reading into spare Vec capacity would zero it again on every read.
        let mut buf = vec![0u8; 1 << 18];
        let mut filled = 0usize;
        let closed = c.closed.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        'outer: loop {
            let n = tokio::select! {
                r = rd.read(&mut buf[filled..]) => match r { Ok(0) | Err(_) => break, Ok(n) => n },
                _ = &mut closed => break,
            };
            filled += n;
            *c.last_rx.lock().unwrap() = Instant::now();
            *c.ping_out.lock().unwrap() = None;
            c.record(n);
            let mut at = 0;
            while let Some((ftype, sid, len)) = frame::peek(&buf[at..filled]) {
                let payload = &buf[at + HDR_LEN..at + len];
                at += len;
                match ftype {
                    FT_PONG => {
                        if payload.len() == 8 {
                            let sent = f64::from_be_bytes(payload.try_into().unwrap());
                            *c.rtt_ms.lock().unwrap() = Some((now_secs() - sent) * 1000.0);
                        }
                    }
                    FT_PING => {
                        let p = &payload[..payload.len().min(64)];
                        c.send_frame(FT_PONG, 0, p).await;
                    }
                    FT_GOAWAY => {
                        log(&format!(
                            "carrier #{idx}: relay says goaway {}",
                            String::from_utf8_lossy(&payload[..payload.len().min(200)])
                        ));
                        break 'outer;
                    }
                    _ => deliver(&c, ftype, sid, payload).await,
                }
            }
            buf.copy_within(at..filled, 0);
            filled -= at;
        }
        c.close();
        writer.abort();
        let streams: Vec<_> = c.streams.lock().unwrap().drain().collect();
        for (_, s) in streams {
            let _ = s.try_send(Event::End);
        }
    }

    pub async fn drop_carrier(&self, idx: usize, why: &str) {
        let c = self.carriers.lock().unwrap().get(idx).cloned().flatten();
        if let Some(c) = c {
            if c.alive.load(Ordering::Relaxed) {
                log(&format!("carrier #{idx} closed: {why}"));
                c.close();
            }
        }
    }

    /// PINGs every ping interval (at most 5 s: round trip for the status file). A PING
    /// unanswered for a few round trips makes the carrier suspect: it gets no new streams and
    /// is PINGed every 2 s; one silent for 10 s after its first unanswered PING (more on a slow
    /// link) is closed. A satellite outage is noticed in about 15 s instead of a minute.
    pub async fn keepalive(self: Arc<Self>) {
        let mut last_ping = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let iv = self.ping_interval().min(Duration::from_secs(5));
            let due = last_ping.elapsed() >= iv;
            if due {
                last_ping = Instant::now();
            }
            let stamp = now_secs().to_be_bytes();
            for c in self.live() {
                let rtt =
                    Duration::from_secs_f64(c.rtt_ms.lock().unwrap().unwrap_or(600.0) / 1000.0);
                let out = *c.ping_out.lock().unwrap();
                match out {
                    Some(t) if t.elapsed() > (rtt * 8).max(Duration::from_secs(10)) => {
                        self.drop_carrier(
                            c.idx,
                            &format!("no answer for {} s", t.elapsed().as_secs()),
                        )
                        .await;
                    }
                    Some(t) if c.suspect(t, rtt) && t.elapsed().as_secs() % 2 == 1 => {
                        c.send_frame(FT_PING, 0, &stamp).await;
                    }
                    Some(_) if due => {
                        c.send_frame(FT_PING, 0, &stamp).await;
                    }
                    None if due => {
                        *c.ping_out.lock().unwrap() = Some(Instant::now());
                        c.send_frame(FT_PING, 0, &stamp).await;
                    }
                    _ => {}
                }
            }
        }
    }

    /// An uplink whose interface goes down gets its carriers closed at once; a carrier that moved
    /// to another uplink goes home when its own is healthy again and it carries no stream.
    pub async fn uplink_watch(self: Arc<Self>) {
        if self.uplinks.is_empty() {
            return;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            for u in &self.uplinks {
                if let Err(state) = net::iface_up(u) {
                    if self.rest(u, 5) {
                        log(&format!("uplink {u} is {state}"));
                    }
                    let on: Vec<usize> = self
                        .uplink_of
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(_, v)| *v == u)
                        .map(|(k, _)| *k)
                        .collect();
                    for idx in on {
                        self.uplink_of.lock().unwrap().remove(&idx);
                        self.drop_carrier(idx, &format!("uplink {u} {state}")).await;
                    }
                }
            }
            for c in self.live() {
                let home = &self.uplinks[c.idx % self.uplinks.len()];
                let on = self.uplink_of.lock().unwrap().get(&c.idx).cloned();
                if on.as_ref().is_some_and(|o| o != home) && !self.resting(home) && c.streams() == 0
                {
                    self.uplink_of.lock().unwrap().remove(&c.idx);
                    self.drop_carrier(c.idx, &format!("moving back to uplink {home}"))
                        .await;
                    break; // one per second: no burst of redials
                }
            }
        }
    }
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

async fn deliver(c: &Carrier, ftype: u8, sid: u32, payload: &[u8]) {
    let sender = c.streams.lock().unwrap().get(&sid).cloned();
    let Some(s) = sender else { return };
    match ftype {
        FT_FIN | FT_RST => {
            c.streams.lock().unwrap().remove(&sid);
            let _ = s.send(Event::End).await;
        }
        _ => match frame::payload_data(ftype, payload) {
            Ok(d) => {
                // a full stream queue holds this carrier, like the Python client's drain
                let _ = s.send(Event::Data(d)).await;
            }
            Err(_) => {
                c.streams.lock().unwrap().remove(&sid);
                let _ = s.send(Event::End).await;
            }
        },
    }
}

/// Writes queued frames, coalescing what is already waiting into one TLS write.
async fn write_loop(
    c: Arc<Carrier>,
    mut wr: WriteHalf<TlsStream<TcpStream>>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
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
        c.queued.fetch_sub(
            out.len().min(c.queued.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
        if wr.write_all(&out).await.is_err() || wr.flush().await.is_err() {
            break;
        }
    }
    c.close();
}
