//! One authenticated carrier: unified single-task TLS read/write loop (double-buffered outbound
//! queue, no `BiLock` split), frame dispatch, and stream mode (FT_OPEN to a TCP connection on
//! the ground, data both ways, FIN and RST).

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use satmux_core::frame::{
    self, FT_DATA_RAW, FT_DATA_ZLIB, FT_FETCH, FT_FIN, FT_GOAWAY, FT_IP, FT_OPEN, FT_PING, FT_PONG,
    FT_RST, FT_TUN_OPEN, HDR_LEN, MAX_CHUNK, RST_CONNECT_FAILED, RST_LIMIT, RST_POLICY,
    RST_PROTOCOL,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::policy::{now_s, ResolveError, TokenBucket};
use crate::server::{Relay, RTT_PROBE, STATS_HOST};
use crate::stats::CarrierStats;

/// Queued bytes above which a stream waits for the carrier (Python: drain at 256 KB).
const HIGH_WATER: usize = 262144;
/// Maximum queued unsolicited FT_PONG replies per carrier (bounds memory if a client floods
/// PINGs without reading).
const MAX_QUEUED_PONGS: usize = 64;
/// Coalesce bursty `FT_IP` packets into 2-3 full TLS 1.3 records before writing.
const COALESCE_BYTES: usize = 48_000;
const COALESCE_WINDOW: Duration = Duration::from_millis(2);
/// If the carrier has been quiet this long, flush the first packet immediately (0 delay for pings/DNS).
const IDLE_GAP: Duration = Duration::from_millis(5);

pub type SessionKey = (String, [u8; 16]);

struct TxBuf {
    data: Vec<u8>,
    urgent: bool,
    close: bool,
    pongs_queued: usize,
}

pub struct Carrier {
    pub cid: u64,
    pub key_name: String,
    pub peer: String,
    pub session_key: SessionKey,
    pub version: u8,
    tx_buf: Mutex<TxBuf>,
    tx_notify: Notify,
    queued: AtomicUsize,
    drained: Notify,
    pub kill: Notify,
    pub alive: AtomicBool,
    streams: Mutex<HashMap<u32, StreamHandle>>,
    active_streams: AtomicUsize,
    /// Total upload bytes currently buffered across all streams' `UpQueue`s on this carrier.
    up_bytes: Arc<AtomicUsize>,
    /// Milliseconds since `relay.started` when the last bytes arrived on this carrier.
    last_rx_ms: AtomicU64,
    pub rtt_ms: Mutex<Option<f64>>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub stats: CarrierStats,
    pub started: f64,
    pub tun_session: Mutex<Option<SessionKey>>,
    pub tun_ip: AtomicU32,
}

struct StreamHandle {
    /// `None` for `FT_FETCH` streams, which discard any incoming upload data frames.
    up: Option<Arc<UpQueue>>,
    task: JoinHandle<()>,
}

enum Up {
    Data(Vec<u8>),
    Fin,
}

struct UpQueueInner {
    chunks: VecDeque<Vec<u8>>,
    bytes: usize,
    fin: bool,
    closed: bool,
}

/// Non-blocking per-stream uplink queue: `on_frame` pushes synchronously (never blocking the
/// carrier loop or starving writes/other streams). Tracks target write progress and contributes
/// to the carrier-wide upload backlog `carrier_up_bytes`.
struct UpQueue {
    connected: AtomicBool,
    /// Mirrors `inner.bytes` for lock-free inspection when picking the largest backlog to evict.
    queued_bytes: AtomicUsize,
    /// Non-zero millisecond timestamp (since `relay.started`, clamped to >= 1) of the last write
    /// progress (or enqueue from empty) while data is waiting to be written to the target.
    waiting_since_ms: AtomicU64,
    carrier_up_bytes: Arc<AtomicUsize>,
    inner: Mutex<UpQueueInner>,
    notify: Notify,
}

enum PushOutcome {
    ResetSelf,
    CarrierCapExceeded,
}

impl UpQueue {
    fn new(carrier_up_bytes: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self {
            connected: AtomicBool::new(false),
            queued_bytes: AtomicUsize::new(0),
            waiting_since_ms: AtomicU64::new(0),
            carrier_up_bytes,
            inner: Mutex::new(UpQueueInner {
                chunks: VecDeque::new(),
                bytes: 0,
                fin: false,
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    #[inline]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Relaxed)
    }

    fn mark_connected(&self, now_ms: u64) {
        self.connected.store(true, Ordering::Relaxed);
        let q = self.inner.lock().unwrap();
        if !q.chunks.is_empty() {
            self.waiting_since_ms
                .store(now_ms.max(1), Ordering::Relaxed);
        }
    }

    fn mark_progress(&self, now_ms: u64) {
        self.waiting_since_ms
            .store(now_ms.max(1), Ordering::Relaxed);
    }

    fn maybe_clear_waiting(&self) {
        let q = self.inner.lock().unwrap();
        if q.chunks.is_empty() {
            self.waiting_since_ms.store(0, Ordering::Relaxed);
        }
    }

    fn is_stalled(&self, now_ms: u64, stall_ms: u64) -> bool {
        let since = self.waiting_since_ms.load(Ordering::Relaxed);
        since != 0 && now_ms.saturating_sub(since) >= stall_ms
    }

    /// Tries to enqueue `data` without blocking.
    /// - Before connect: enforces `max_pending`.
    /// - After connect: allows up to `max_stream_up` unconditionally; above that, keeps queueing
    ///   while the target is making progress (not stalled for `stall_ms`), bounded by the
    ///   per-carrier total `max_carrier_up`.
    fn try_push_data(
        &self,
        data: Vec<u8>,
        max_pending: usize,
        max_stream_up: usize,
        max_carrier_up: usize,
        now_ms: u64,
        stall_ms: u64,
    ) -> Result<(), (PushOutcome, Vec<u8>)> {
        let notify = {
            let mut q = self.inner.lock().unwrap();
            if q.closed {
                return Ok(());
            }
            let len = data.len();
            if !self.connected.load(Ordering::Relaxed) {
                if q.bytes + len > max_pending {
                    return Err((PushOutcome::ResetSelf, data));
                }
            } else if q.bytes + len > max_stream_up && self.is_stalled(now_ms, stall_ms) {
                return Err((PushOutcome::ResetSelf, data));
            }
            if self.carrier_up_bytes.load(Ordering::Relaxed) + len > max_carrier_up {
                return Err((PushOutcome::CarrierCapExceeded, data));
            }
            let was_empty = q.chunks.is_empty();
            q.bytes += len;
            self.queued_bytes.store(q.bytes, Ordering::Relaxed);
            self.carrier_up_bytes.fetch_add(len, Ordering::Relaxed);
            if self.waiting_since_ms.load(Ordering::Relaxed) == 0 {
                self.waiting_since_ms
                    .store(now_ms.max(1), Ordering::Relaxed);
            }
            q.chunks.push_back(data);
            was_empty
        };
        if notify {
            self.notify.notify_one();
        }
        Ok(())
    }

    fn push_fin(&self) {
        let notify = {
            let mut q = self.inner.lock().unwrap();
            if q.closed || q.fin {
                false
            } else {
                q.fin = true;
                true
            }
        };
        if notify {
            self.notify.notify_one();
        }
    }

    fn close(&self) {
        {
            let mut q = self.inner.lock().unwrap();
            q.closed = true;
            let freed = std::mem::take(&mut q.bytes);
            q.chunks.clear();
            self.queued_bytes.store(0, Ordering::Relaxed);
            self.waiting_since_ms.store(0, Ordering::Relaxed);
            if freed > 0 {
                self.carrier_up_bytes.fetch_sub(freed, Ordering::Relaxed);
            }
        }
        self.notify.notify_one();
    }

    async fn next(&self) -> Option<Up> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut q = self.inner.lock().unwrap();
                if let Some(d) = q.chunks.pop_front() {
                    let n = d.len();
                    q.bytes = q.bytes.saturating_sub(n);
                    self.queued_bytes.store(q.bytes, Ordering::Relaxed);
                    self.carrier_up_bytes.fetch_sub(n, Ordering::Relaxed);
                    return Some(Up::Data(d));
                }
                if q.fin {
                    q.fin = false;
                    return Some(Up::Fin);
                }
                if q.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

impl Drop for UpQueue {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Debug)]
pub struct ProtocolError(pub String);

impl Carrier {
    pub fn new(
        relay: &Arc<Relay>,
        cid: u64,
        key_name: String,
        peer_ip: IpAddr,
        session_key: SessionKey,
        version: u8,
    ) -> Arc<Self> {
        let now_ms = relay.started.elapsed().as_millis() as u64;
        Arc::new(Self {
            cid,
            key_name,
            peer: peer_ip.to_string(),
            session_key,
            version,
            tx_buf: Mutex::new(TxBuf {
                data: Vec::new(),
                urgent: false,
                close: false,
                pongs_queued: 0,
            }),
            tx_notify: Notify::new(),
            queued: AtomicUsize::new(0),
            drained: Notify::new(),
            kill: Notify::new(),
            alive: AtomicBool::new(true),
            streams: Mutex::new(HashMap::new()),
            active_streams: AtomicUsize::new(0),
            up_bytes: Arc::new(AtomicUsize::new(0)),
            last_rx_ms: AtomicU64::new(now_ms),
            rtt_ms: Mutex::new(None),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            stats: CarrierStats::default(),
            started: now_s(),
            tun_session: Mutex::new(None),
            tun_ip: AtomicU32::new(0),
        })
    }

    pub fn idle_secs(&self, relay: &Relay) -> f64 {
        let now_ms = relay.started.elapsed().as_millis() as u64;
        let last_ms = self.last_rx_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last_ms) as f64 / 1000.0
    }

    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    pub fn stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }

    /// Appends one framed message directly into `tx_buf` without heap allocation.
    pub fn send_frame_nowait(&self, ftype: u8, sid: u32, payload: &[u8]) -> bool {
        if !self.alive.load(Ordering::Relaxed) || payload.len() > frame::MAX_PAYLOAD {
            return false;
        }
        let n = HDR_LEN + payload.len();
        let urgent = ftype != FT_IP;
        let notify = {
            let mut q = self.tx_buf.lock().unwrap();
            if q.close {
                return false;
            }
            let was_empty = q.data.is_empty();
            let was_below = q.data.len() < COALESCE_BYTES;
            let was_urgent = q.urgent;
            let _ = frame::encode_into(&mut q.data, ftype, sid, payload);
            if urgent {
                q.urgent = true;
            }
            was_empty || (urgent && !was_urgent) || (was_below && q.data.len() >= COALESCE_BYTES)
        };
        self.queued.fetch_add(n, Ordering::Relaxed);
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.stats.wire_down.fetch_add(n as u64, Ordering::Relaxed);
        if notify {
            self.tx_notify.notify_one();
        }
        true
    }

    /// Appends a frame seeded with `src` directly into `tx_buf` and mutates its payload in place.
    /// Reverts without notifying if `mutate` returns `false`.
    pub fn send_frame_mut<F>(&self, ftype: u8, sid: u32, src: &[u8], mutate: F) -> bool
    where
        F: FnOnce(&mut [u8]) -> bool,
    {
        if !self.alive.load(Ordering::Relaxed) || src.len() > frame::MAX_PAYLOAD {
            return false;
        }
        let n = HDR_LEN + src.len();
        let urgent = ftype != FT_IP;
        let notify = {
            let mut q = self.tx_buf.lock().unwrap();
            if q.close {
                return false;
            }
            let was_empty = q.data.is_empty();
            let was_below = q.data.len() < COALESCE_BYTES;
            let was_urgent = q.urgent;
            let base = q.data.len();
            q.data.reserve(n);
            q.data.push(ftype);
            q.data.extend_from_slice(&sid.to_be_bytes());
            q.data.extend_from_slice(&(src.len() as u16).to_be_bytes());
            q.data.extend_from_slice(src);
            if !mutate(&mut q.data[base + HDR_LEN..base + n]) {
                q.data.truncate(base);
                return false;
            }
            if urgent {
                q.urgent = true;
            }
            was_empty || (urgent && !was_urgent) || (was_below && q.data.len() >= COALESCE_BYTES)
        };
        self.queued.fetch_add(n, Ordering::Relaxed);
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.stats.wire_down.fetch_add(n as u64, Ordering::Relaxed);
        if notify {
            self.tx_notify.notify_one();
        }
        true
    }

    async fn wait_backpressure(&self) -> bool {
        while self.queued() > HIGH_WATER && self.alive.load(Ordering::Relaxed) {
            let n = self.drained.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.queued() <= HIGH_WATER {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), n).await;
        }
        self.alive.load(Ordering::Relaxed)
    }

    /// Encodes `data` into `MAX_CHUNK`-sized `FT_DATA_RAW` frames under a single lock, then
    /// applies backpressure.
    pub async fn send_raw_chunks(&self, sid: u32, data: &[u8]) -> bool {
        if !self.alive.load(Ordering::Relaxed) {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        let chunks = data.len().div_ceil(MAX_CHUNK);
        let wire_n = data.len() + chunks * HDR_LEN;
        let notify = {
            let mut q = self.tx_buf.lock().unwrap();
            if q.close {
                return false;
            }
            let was_empty = q.data.is_empty();
            let was_urgent = q.urgent;
            q.data.reserve(wire_n);
            for ch in data.chunks(MAX_CHUNK) {
                let _ = frame::encode_into(&mut q.data, FT_DATA_RAW, sid, ch);
            }
            q.urgent = true;
            was_empty || !was_urgent
        };
        self.queued.fetch_add(wire_n, Ordering::Relaxed);
        self.tx_bytes.fetch_add(wire_n as u64, Ordering::Relaxed);
        self.stats
            .wire_down
            .fetch_add(wire_n as u64, Ordering::Relaxed);
        self.stats
            .payload_down
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        self.stats
            .dwire_down
            .fetch_add(wire_n as u64, Ordering::Relaxed);
        if notify {
            self.tx_notify.notify_one();
        }
        self.wait_backpressure().await
    }

    pub fn send_ctrl(&self, _relay: &Relay, ftype: u8, sid: u32, payload: &[u8]) -> bool {
        self.send_frame_nowait(ftype, sid, payload)
    }

    /// Queues an `FT_PONG` reply, dropping extras once `MAX_QUEUED_PONGS` are already pending
    /// in `tx_buf` so a client flooding PINGs without reading cannot grow memory unboundedly.
    pub fn send_pong(&self, payload: &[u8]) -> bool {
        if !self.alive.load(Ordering::Relaxed) || payload.len() > frame::MAX_PAYLOAD {
            return false;
        }
        let n = HDR_LEN + payload.len();
        let notify = {
            let mut q = self.tx_buf.lock().unwrap();
            if q.close || q.pongs_queued >= MAX_QUEUED_PONGS {
                return false;
            }
            let was_empty = q.data.is_empty();
            let was_urgent = q.urgent;
            let _ = frame::encode_into(&mut q.data, FT_PONG, 0, payload);
            q.urgent = true;
            q.pongs_queued += 1;
            was_empty || !was_urgent
        };
        self.queued.fetch_add(n, Ordering::Relaxed);
        self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.stats.wire_down.fetch_add(n as u64, Ordering::Relaxed);
        if notify {
            self.tx_notify.notify_one();
        }
        true
    }

    /// Stops everything: streams, the writer (after what is queued), the frame loop.
    pub fn close(&self) {
        if self.alive.swap(false, Ordering::SeqCst) {
            {
                let mut streams = self.streams.lock().unwrap();
                for (_, s) in streams.drain() {
                    if let Some(up) = s.up {
                        up.close();
                    }
                    s.task.abort();
                }
                self.active_streams.store(0, Ordering::Relaxed);
            }
            {
                let mut q = self.tx_buf.lock().unwrap();
                q.close = true;
            }
            self.tx_notify.notify_one();
            self.kill.notify_one();
            self.drained.notify_waiters();
        }
    }

    /// GOAWAY with a reason, then close once it is written (at most 2 s).
    pub async fn goaway(&self, relay: &Relay, reason: &str) {
        let body = serde_json::json!({ "reason": reason }).to_string();
        self.send_ctrl(relay, FT_GOAWAY, 0, body.as_bytes());
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.queued() > 0 && Instant::now() < deadline && self.alive.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.close();
    }

    pub fn streams_remove(&self, sid: u32) {
        let mut streams = self.streams.lock().unwrap();
        if streams.remove(&sid).is_some() {
            self.active_streams.store(streams.len(), Ordering::Relaxed);
        }
    }
}

enum IoStep {
    Read(usize),
    WriteErr,
    Closed,
}

/// Drives both reads and writes on `stream` in one task (no `tokio::io::split` / `BiLock`),
/// coalescing outgoing frames into single TLS writes and removing the carrier when done.
pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    relay: Arc<Relay>,
    c: Arc<Carrier>,
    mut stream: S,
) {
    let mut rd_buf = vec![0u8; 1 << 18];
    let mut filled = 0usize;
    let mut rd_eof = false;
    let mut wr_buf: Vec<u8> = Vec::with_capacity(1 << 16);
    let mut wr_pos = 0usize;
    let mut wr_need_flush = false;
    let mut wr_close = false;
    let mut open_bucket = TokenBucket::new(relay.args.open_rate, relay.args.open_burst);
    let mut last_flush = Instant::now() - IDLE_GAP;
    let mut coalesce_armed = false;
    let mut flush_due = false;
    let mut drain_armed = false;

    let result: Result<(), ProtocolError> = async {
        let tx_wait = c.tx_notify.notified();
        tokio::pin!(tx_wait);
        let kill_wait = c.kill.notified();
        tokio::pin!(kill_wait);
        let coalesce = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(coalesce);
        let drain_timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(drain_timer);

        loop {
            if !rd_eof && filled == rd_buf.len() {
                return Err(ProtocolError("frame larger than the read buffer".into()));
            }
            let step = std::future::poll_fn(|cx| {
                let mut spins = 0u8;
                loop {
                    // 0. If closed externally, stop reading and enter drain-and-close mode so
                    //    every frame already in wr_buf or tx_buf is flushed before shutdown.
                    if !wr_close
                        && (!c.alive.load(Ordering::Relaxed)
                            || kill_wait.as_mut().poll(cx).is_ready())
                    {
                        wr_close = true;
                        rd_eof = true;
                    }

                    // If our burst-coalesce timer expired, mark flush_due and disarm so we
                    // drain all arrived packets in one read before flushing them together.
                    if coalesce_armed && coalesce.as_mut().poll(cx).is_ready() {
                        coalesce_armed = false;
                        flush_due = true;
                    }

                    let mut read_pending = false;
                    let pace_read = coalesce_armed && c.active_streams.load(Ordering::Relaxed) == 0;

                    // 1. Opportunistic pre-write read when write buffer is idle and queued < 64 KB
                    //    so a burst of arrived packet-mode frames coalesces into one TLS write.
                    if !rd_eof
                        && !pace_read
                        && wr_pos == wr_buf.len()
                        && !wr_need_flush
                        && c.queued() < 65_536
                    {
                        let cap = (rd_buf.len() - filled).min(65536);
                        let mut rb = ReadBuf::new(&mut rd_buf[filled..filled + cap]);
                        match Pin::new(&mut stream).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    rd_eof = true;
                                    wr_close = true;
                                    c.close();
                                } else {
                                    return Poll::Ready(IoStep::Read(n));
                                }
                            }
                            Poll::Ready(Err(_)) => {
                                rd_eof = true;
                                wr_close = true;
                                c.close();
                            }
                            Poll::Pending => {
                                read_pending = true;
                            }
                        }
                    }

                    // 2. Flush any in-progress write buffer, or swap once from tx_buf when ready.
                    //    In drain-and-close mode (wr_close), ignore coalescing and drain everything.
                    let mut swapped = false;
                    let mut deferred = false;
                    let mut write_pending = false;
                    loop {
                        if wr_pos < wr_buf.len() {
                            match Pin::new(&mut stream).poll_write(cx, &wr_buf[wr_pos..]) {
                                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                                    return Poll::Ready(IoStep::WriteErr);
                                }
                                Poll::Ready(Ok(n)) => {
                                    wr_pos += n;
                                    wr_need_flush = true;
                                    continue;
                                }
                                Poll::Pending => {
                                    write_pending = true;
                                    break;
                                }
                            }
                        }
                        if wr_need_flush {
                            match Pin::new(&mut stream).poll_flush(cx) {
                                Poll::Ready(Ok(())) => {
                                    wr_need_flush = false;
                                    last_flush = Instant::now();
                                    let n = wr_buf.len();
                                    wr_buf.clear();
                                    wr_pos = 0;
                                    if wr_buf.capacity() > (1 << 19) {
                                        wr_buf.shrink_to(1 << 18);
                                    }
                                    if n > 0 {
                                        let prev = c.queued.fetch_sub(n, Ordering::Relaxed);
                                        if prev > HIGH_WATER {
                                            c.drained.notify_waiters();
                                        }
                                    }
                                }
                                Poll::Ready(Err(_)) => return Poll::Ready(IoStep::WriteErr),
                                Poll::Pending => {
                                    write_pending = true;
                                    break;
                                }
                            }
                        }
                        if swapped && !wr_close {
                            break;
                        }
                        if coalesce_armed && coalesce.as_mut().poll(cx).is_ready() {
                            coalesce_armed = false;
                            flush_due = true;
                        }
                        let got = {
                            let mut q = c.tx_buf.lock().unwrap();
                            if q.close {
                                wr_close = true;
                                rd_eof = true;
                            }
                            if !q.data.is_empty() {
                                let flush_now = wr_close
                                    || q.urgent
                                    || q.data.len() >= COALESCE_BYTES
                                    || flush_due
                                    || last_flush.elapsed() >= IDLE_GAP;
                                if flush_now {
                                    std::mem::swap(&mut q.data, &mut wr_buf);
                                    q.urgent = false;
                                    q.pongs_queued = 0;
                                    wr_pos = 0;
                                    coalesce_armed = false;
                                    flush_due = false;
                                    true
                                } else {
                                    deferred = true;
                                    false
                                }
                            } else {
                                coalesce_armed = false;
                                flush_due = false;
                                false
                            }
                        };
                        if got {
                            swapped = true;
                            continue;
                        }
                        if deferred {
                            if !coalesce_armed {
                                coalesce
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + COALESCE_WINDOW);
                                coalesce_armed = true;
                            }
                            if coalesce.as_mut().poll(cx).is_ready() {
                                coalesce_armed = false;
                                flush_due = true;
                                continue;
                            }
                            break;
                        }
                        if wr_close {
                            return Poll::Ready(IoStep::Closed);
                        }
                        break;
                    }

                    // Re-check external close if it happened while we were flushing.
                    if !wr_close
                        && (!c.alive.load(Ordering::Relaxed)
                            || kill_wait.as_mut().poll(cx).is_ready())
                    {
                        wr_close = true;
                        rd_eof = true;
                        continue;
                    }

                    // 3. Unconditionally poll read whenever step 1 did not already see Pending
                    //    (unless rd_eof or in a <=2 ms packet-only coalesce pause). This ensures
                    //    client frames (PING, OPEN, uploads, tunnel ACKs) are NEVER gated by
                    //    downlink queue depth or stalled writes.
                    let pace_read = coalesce_armed && c.active_streams.load(Ordering::Relaxed) == 0;
                    if !rd_eof && !read_pending && !pace_read {
                        let cap = (rd_buf.len() - filled).min(65536);
                        let mut rb = ReadBuf::new(&mut rd_buf[filled..filled + cap]);
                        match Pin::new(&mut stream).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    rd_eof = true;
                                    wr_close = true;
                                    c.close();
                                    continue;
                                }
                                return Poll::Ready(IoStep::Read(n));
                            }
                            Poll::Ready(Err(_)) => {
                                rd_eof = true;
                                wr_close = true;
                                c.close();
                                continue;
                            }
                            Poll::Pending => {}
                        }
                    }

                    // Bound draining during close/half-close so a dead peer cannot hang forever.
                    if wr_close && write_pending {
                        if !drain_armed {
                            let d =
                                Duration::from_secs_f64(relay.args.drain_timeout_secs.max(0.01));
                            drain_timer.as_mut().reset(tokio::time::Instant::now() + d);
                            drain_armed = true;
                        }
                        if drain_timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(IoStep::Closed);
                        }
                    }

                    // 4. If write buffer is idle, register tx_notify and re-check tx_buf (no lost wakeups).
                    if wr_pos == wr_buf.len() && !wr_need_flush {
                        while tx_wait.as_mut().poll(cx).is_ready() {
                            tx_wait.set(c.tx_notify.notified());
                        }
                        let has_ready_work = {
                            let q = c.tx_buf.lock().unwrap();
                            q.close
                                || (!q.data.is_empty()
                                    && (wr_close
                                        || !deferred
                                        || q.urgent
                                        || q.data.len() >= COALESCE_BYTES))
                        };
                        if has_ready_work {
                            spins += 1;
                            if spins < 8 {
                                continue;
                            }
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    return Poll::Pending;
                }
            })
            .await;

            let n = match step {
                IoStep::Read(n) => n,
                IoStep::WriteErr | IoStep::Closed => return Ok(()),
            };
            filled += n;
            c.last_rx_ms.store(
                relay.started.elapsed().as_millis() as u64,
                Ordering::Relaxed,
            );
            let mut at = 0;
            while let Some((ftype, sid, len)) = frame::peek(&rd_buf[at..filled]) {
                let payload = &rd_buf[at + HDR_LEN..at + len];
                at += len;
                c.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                relay
                    .metrics
                    .bytes_rx
                    .fetch_add(len as u64, Ordering::Relaxed);
                c.stats.wire_up.fetch_add(len as u64, Ordering::Relaxed);
                on_frame(&relay, &c, &mut open_bucket, ftype, sid, payload)?;
                if !c.alive.load(Ordering::Relaxed) {
                    // Break so the outer loop drains any queued writes before closing.
                    break;
                }
            }
            if at > 0 {
                if at == filled {
                    filled = 0;
                } else {
                    rd_buf.copy_within(at..filled, 0);
                    filled -= at;
                }
            }
        }
    }
    .await;

    if let Err(e) = result {
        relay
            .metrics
            .protocol_errors
            .fetch_add(1, Ordering::Relaxed);
        if relay.args.verbose {
            relay.log(&format!("carrier #{} protocol error: {}", c.cid, e.0));
        }
    }
    let drain_t = Duration::from_secs_f64(relay.args.drain_timeout_secs.max(0.01));
    let _ = tokio::time::timeout(drain_t, stream.shutdown()).await;
    c.close();
    c.queued.store(0, Ordering::Relaxed);
    c.drained.notify_waiters();
    relay.carrier_gone(&c);
}

fn on_frame(
    relay: &Arc<Relay>,
    c: &Arc<Carrier>,
    open_bucket: &mut TokenBucket,
    ftype: u8,
    sid: u32,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    match ftype {
        FT_PING => {
            c.send_pong(&payload[..payload.len().min(64)]);
            return Ok(());
        }
        FT_PONG => {
            if payload.len() == RTT_PROBE.len() + 8 && payload.starts_with(RTT_PROBE) {
                let sent = f64::from_be_bytes(payload[RTT_PROBE.len()..].try_into().unwrap());
                let rtt = (relay.mono() - sent) * 1000.0;
                if (0.0..120000.0).contains(&rtt) {
                    *c.rtt_ms.lock().unwrap() = Some(rtt);
                    let mut st = relay.stats.lock().unwrap();
                    st.sample("rtt", rtt);
                    st.add_egress(&c.peer, false, Some(rtt));
                }
            }
            return Ok(());
        }
        FT_IP if c.version == 4 => {
            crate::tun::from_client(relay, c, payload);
            return Ok(());
        }
        FT_TUN_OPEN if c.version == 4 => return crate::tun::open(relay, c, payload),
        FT_OPEN | FT_FETCH => {
            if sid == 0 {
                return Err(ProtocolError(format!("stream id {sid} invalid or in use")));
            }
            let mut streams = c.streams.lock().unwrap();
            if streams.contains_key(&sid) {
                return Err(ProtocolError(format!("stream id {sid} invalid or in use")));
            }
            if streams.len() >= relay.args.max_streams || !open_bucket.take() {
                drop(streams);
                relay
                    .metrics
                    .streams_refused_limit
                    .fetch_add(1, Ordering::Relaxed);
                c.send_ctrl(relay, FT_RST, sid, &[RST_LIMIT]);
                return Ok(());
            }
            let payload_vec = payload.to_vec();
            let (up, task) = if ftype == FT_OPEN {
                let up = UpQueue::new(c.up_bytes.clone());
                let task = tokio::spawn(stream_task(
                    relay.clone(),
                    c.clone(),
                    sid,
                    payload_vec,
                    up.clone(),
                ));
                (Some(up), task)
            } else {
                // FT_FETCH streams have no upstream reader; drop any upload frames sent to them.
                let task = tokio::spawn(crate::fetch::run(
                    relay.clone(),
                    c.clone(),
                    sid,
                    payload_vec,
                ));
                (None, task)
            };
            streams.insert(sid, StreamHandle { up, task });
            c.active_streams.store(streams.len(), Ordering::Relaxed);
            return Ok(());
        }
        FT_DATA_RAW | FT_DATA_ZLIB | FT_FIN | FT_RST => {}
        t => return Err(ProtocolError(format!("unknown frame type {t}"))),
    }
    match ftype {
        FT_FIN => {
            let up = {
                let streams = c.streams.lock().unwrap();
                match streams.get(&sid) {
                    Some(s) => s.up.clone(),
                    None => return Ok(()),
                }
            };
            if let Some(up) = up {
                up.push_fin();
            }
        }
        FT_RST => {
            let removed = {
                let mut streams = c.streams.lock().unwrap();
                let r = streams.remove(&sid);
                if r.is_some() {
                    c.active_streams.store(streams.len(), Ordering::Relaxed);
                }
                r
            };
            if let Some(s) = removed {
                if let Some(up) = s.up {
                    up.close();
                }
                s.task.abort();
            }
        }
        _ => {
            // Look up the stream BEFORE inflating or counting stats so garbage/late data for a
            // closed or unknown stream is ignored cleanly (never closing the carrier).
            let up = {
                let streams = c.streams.lock().unwrap();
                match streams.get(&sid) {
                    Some(s) => s.up.clone(),
                    None => return Ok(()),
                }
            };
            let raw =
                frame::payload_data(ftype, payload).map_err(|e| ProtocolError(e.to_string()))?;
            relay
                .metrics
                .stream_bytes_up
                .fetch_add(raw.len() as u64, Ordering::Relaxed);
            c.stats
                .payload_up
                .fetch_add(raw.len() as u64, Ordering::Relaxed);
            c.stats
                .dwire_up
                .fetch_add((HDR_LEN + payload.len()) as u64, Ordering::Relaxed);
            let Some(up) = up else {
                // FT_FETCH stream: discard upload data without buffering.
                return Ok(());
            };
            let now_ms = relay.started.elapsed().as_millis() as u64;
            let stall_ms = (relay.args.stream_up_stall_secs.max(0.01) * 1000.0) as u64;
            let mut pending_data = raw;
            loop {
                match up.try_push_data(
                    pending_data,
                    relay.args.max_pending,
                    relay.args.max_stream_up_bytes,
                    relay.args.max_carrier_up_bytes,
                    now_ms,
                    stall_ms,
                ) {
                    Ok(()) => break,
                    Err((PushOutcome::ResetSelf, _)) => {
                        reset_stream_limit(relay, c, sid);
                        break;
                    }
                    Err((PushOutcome::CarrierCapExceeded, data)) => {
                        // Carrier-wide upload backlog cap exceeded: reset the stream with the
                        // largest backlog, not necessarily the one receiving the last frame.
                        let victim = {
                            let streams = c.streams.lock().unwrap();
                            let mut best_sid = sid;
                            let mut best_bytes = up.queued_bytes() + data.len();
                            for (&other_sid, sh) in streams.iter() {
                                if other_sid == sid {
                                    continue;
                                }
                                if let Some(ref oup) = sh.up {
                                    let b = oup.queued_bytes();
                                    if b > best_bytes {
                                        best_bytes = b;
                                        best_sid = other_sid;
                                    }
                                }
                            }
                            best_sid
                        };
                        reset_stream_limit(relay, c, victim);
                        if victim == sid {
                            break;
                        }
                        pending_data = data;
                    }
                }
            }
        }
    }
    Ok(())
}

fn reset_stream_limit(relay: &Relay, c: &Carrier, sid: u32) {
    let removed = {
        let mut streams = c.streams.lock().unwrap();
        let r = streams.remove(&sid);
        if r.is_some() {
            c.active_streams.store(streams.len(), Ordering::Relaxed);
        }
        r
    };
    if let Some(rm) = removed {
        if let Some(up) = rm.up {
            up.close();
        }
        rm.task.abort();
    }
    c.send_ctrl(relay, FT_RST, sid, &[RST_LIMIT]);
}

/// Plain-text streams get zlib level 1 until it stops helping; TLS (port 443 or a TLS record
/// first) and anything that does not shrink get none.
pub struct StreamCompression {
    pub level: u8,
    misses: u8,
}

impl StreamCompression {
    pub fn new(port: u16) -> Self {
        Self {
            level: if port == 443 { 0 } else { 1 },
            misses: 0,
        }
    }

    pub fn first(&mut self, data: &[u8]) {
        if self.level > 0 && data.len() >= 3 && (0x14..=0x17).contains(&data[0]) && data[1] == 3 {
            self.level = 0;
        }
    }

    pub fn sent(&mut self, ftype: u8, len: usize) {
        if self.level > 0 && ftype == FT_DATA_RAW && len > HDR_LEN + 128 {
            self.misses += 1;
            if self.misses >= 2 {
                self.level = 0;
            }
        }
    }
}

thread_local! {
    static ZLIB_SCRATCH: RefCell<(Box<miniz_oxide::deflate::core::CompressorOxide>, Vec<u8>)> = {
        use miniz_oxide::deflate::core::{create_comp_flags_from_zip_params, CompressorOxide};
        let flags = create_comp_flags_from_zip_params(1, 1, 0);
        RefCell::new((Box::new(CompressorOxide::new(flags)), Vec::with_capacity(MAX_CHUNK + 64)))
    };
}

/// Fast pre-screen before running zlib level 1 (~115 µs reset+deflate in miniz_oxide).
/// Deflate only shrinks data via skewed byte frequencies (Huffman) or repeated >=3-byte
/// sequences (LZ77). If a chunk has both near-uniform byte frequencies and almost no 3-byte
/// matches, deflate cannot save >8 bytes.
fn looks_incompressible(data: &[u8]) -> bool {
    let n = data.len();
    if n < 256 {
        return false;
    }
    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let mut sum_sq: u64 = 0;
    for &c in &freq {
        sum_sq += (c as u64) * (c as u64);
    }
    let expected = n as u64 + (((n as u64) * (n as u64)) >> 8);
    if sum_sq * 100 > expected * 135 {
        return false;
    }
    let mut seen = [0u32; 1024];
    let mut matches = 0u32;
    let step = if n > 4096 { 2 } else { 1 };
    let mut i = 0;
    while i + 3 <= n {
        let tri = ((data[i] as u32) << 16)
            | ((data[i + 1] as u32) << 8)
            | (data[i + 2] as u32)
            | 0x0100_0000;
        let h = (tri.wrapping_mul(0x9e37_79b1) >> 22) as usize;
        if seen[h] == tri {
            matches += 1;
            if matches >= 8 {
                return false;
            }
        } else {
            seen[h] = tri;
        }
        i += step;
    }
    true
}

/// Compresses `data` into `ZLIB_SCRATCH`'s reusable buffer using a thread-local `CompressorOxide`
/// (avoiding a ~300 KB heap alloc + zero-init per call). Invokes `f(Some(compressed))` if it
/// saves more than 8 bytes, otherwise `f(None)`.
fn with_zlib_if_smaller<R>(data: &[u8], level: u8, f: impl FnOnce(Option<&[u8]>) -> R) -> R {
    if level == 1 && looks_incompressible(data) {
        return f(None);
    }
    use miniz_oxide::deflate::core::{compress, TDEFLFlush, TDEFLStatus};
    use miniz_oxide::DataFormat;
    ZLIB_SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        let (comp, out) = &mut *guard;
        comp.reset();
        comp.set_format_and_level(DataFormat::Zlib, level);
        let max_out = data.len() + 32;
        if out.len() < max_out {
            out.resize(max_out, 0);
        }
        let mut in_slice = data;
        let mut out_pos = 0usize;
        let shrunk = loop {
            let (status, bytes_in, bytes_out) = compress(
                comp,
                in_slice,
                &mut out[out_pos..max_out],
                TDEFLFlush::Finish,
            );
            out_pos += bytes_out;
            match status {
                TDEFLStatus::Done => break out_pos + 8 < data.len(),
                TDEFLStatus::Okay if bytes_in <= in_slice.len() => {
                    in_slice = &in_slice[bytes_in..];
                    if out_pos + 8 >= data.len() || max_out.saturating_sub(out_pos) < 30 {
                        break false;
                    }
                }
                _ => break false,
            }
        };
        if shrunk {
            f(Some(&out[..out_pos]))
        } else {
            f(None)
        }
    })
}

/// One data frame down to the device, counted for the stats page.
pub async fn send_data(
    _relay: &Relay,
    c: &Carrier,
    sid: u32,
    data: &[u8],
    level: u8,
) -> (bool, u8, usize) {
    let (ok, ftype, n) = if data.len() >= 128 && level > 0 {
        with_zlib_if_smaller(data, level, |comp| {
            let (ftype, payload) = match comp {
                Some(z) => (FT_DATA_ZLIB, z),
                None => (FT_DATA_RAW, data),
            };
            let n = HDR_LEN + payload.len();
            c.stats
                .payload_down
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            c.stats.dwire_down.fetch_add(n as u64, Ordering::Relaxed);
            (c.send_frame_nowait(ftype, sid, payload), ftype, n)
        })
    } else {
        let n = HDR_LEN + data.len();
        c.stats
            .payload_down
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        c.stats.dwire_down.fetch_add(n as u64, Ordering::Relaxed);
        (c.send_frame_nowait(FT_DATA_RAW, sid, data), FT_DATA_RAW, n)
    };
    if !ok {
        return (false, ftype, n);
    }
    (c.wait_backpressure().await, ftype, n)
}

fn parse_open(payload: &[u8]) -> Option<(&str, u16)> {
    let nul = payload.iter().position(|b| *b == 0)?;
    let host = std::str::from_utf8(&payload[..nul]).ok()?;
    let p = payload.get(nul + 1..nul + 3)?;
    Some((
        host.trim_matches(['[', ']']),
        u16::from_be_bytes([p[0], p[1]]),
    ))
}

async fn stream_task(
    relay: Arc<Relay>,
    c: Arc<Carrier>,
    sid: u32,
    payload: Vec<u8>,
    up: Arc<UpQueue>,
) {
    let Some((host, port)) = parse_open(&payload) else {
        up.close();
        c.streams_remove(sid);
        c.send_ctrl(&relay, FT_RST, sid, &[RST_PROTOCOL]);
        return;
    };
    let host_ip = host.parse::<IpAddr>().ok();
    let t0 = Instant::now();
    let conn = if host == STATS_HOST && relay.args.health_port != 0 {
        let hh = match relay.args.health_host.as_str() {
            "0.0.0.0" | "::" | "" => "127.0.0.1",
            h => h,
        };
        let addr = format!("{hh}:{}", relay.args.health_port);
        match tokio::time::timeout(relay.connect_timeout(), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err((RST_CONNECT_FAILED, e.to_string())),
            Err(_) => Err((RST_CONNECT_FAILED, "timed out".into())),
        }
    } else if let Some(ip) = host_ip {
        connect_checked_ip(&relay, ip, port).await
    } else {
        connect_checked(&relay, host, port).await
    };
    let mut target = match conn {
        Ok(t) => t,
        Err((reason, why)) => {
            if reason == RST_POLICY {
                relay
                    .metrics
                    .streams_denied_policy
                    .fetch_add(1, Ordering::Relaxed);
                relay.stats.lock().unwrap().add("denied", 1, "");
            }
            if relay.args.verbose {
                relay.log(&format!("open sid={sid} failed: {why}"));
            }
            up.close();
            c.streams_remove(sid);
            c.send_ctrl(&relay, FT_RST, sid, &[reason]);
            return;
        }
    };
    {
        let saved = if host_ip.is_some() { 1 } else { 2 };
        relay.stats.lock().unwrap().record_open(
            t0.elapsed().as_secs_f64() * 1000.0,
            saved,
            &c.key_name,
        );
    }
    crate::net::tune(&socket2::SockRef::from(&target), 1400);
    if !c.alive.load(Ordering::Relaxed) {
        up.close();
        return;
    }
    relay.metrics.streams_opened.fetch_add(1, Ordering::Relaxed);
    up.mark_connected(relay.started.elapsed().as_millis() as u64);
    let (mut trd, mut twr) = target.split();

    let upward = async {
        let stall_dur = Duration::from_secs_f64(relay.args.stream_up_stall_secs.max(0.01));
        while let Some(m) = up.next().await {
            match m {
                Up::Data(d) => {
                    let mut pos = 0;
                    while pos < d.len() {
                        match tokio::time::timeout(stall_dur, twr.write(&d[pos..])).await {
                            Ok(Ok(0)) | Ok(Err(_)) => return,
                            Ok(Ok(n)) => {
                                pos += n;
                                up.mark_progress(relay.started.elapsed().as_millis() as u64);
                            }
                            Err(_) => {
                                if up.queued_bytes() + (d.len() - pos)
                                    > relay.args.max_stream_up_bytes
                                {
                                    c.send_ctrl(&relay, FT_RST, sid, &[RST_LIMIT]);
                                    return;
                                }
                            }
                        }
                    }
                    up.maybe_clear_waiting();
                }
                Up::Fin => {
                    let _ = twr.shutdown().await;
                }
            }
        }
        std::future::pending::<()>().await
    };
    let downward = async {
        let mut zc = StreamCompression::new(port);
        let mut first = true;
        let mut buf = vec![0u8; 4096];
        loop {
            if !c.alive.load(Ordering::Relaxed) {
                break;
            }
            match trd.read(&mut buf).await {
                Ok(0) => {
                    c.send_ctrl(&relay, FT_FIN, sid, &[]);
                    break;
                }
                Ok(n) => {
                    relay
                        .metrics
                        .stream_bytes_down
                        .fetch_add(n as u64, Ordering::Relaxed);
                    if first {
                        zc.first(&buf[..n]);
                        first = false;
                    }
                    let ok = if zc.level == 0 {
                        c.send_raw_chunks(sid, &buf[..n]).await
                    } else {
                        let mut ok = true;
                        for ch in buf[..n].chunks(MAX_CHUNK) {
                            let (sent_ok, ft, len) = send_data(&relay, &c, sid, ch, zc.level).await;
                            zc.sent(ft, len);
                            if !sent_ok {
                                ok = false;
                                break;
                            }
                        }
                        ok
                    };
                    if !ok {
                        break;
                    }
                    if n == buf.len() && buf.len() < 65536 {
                        buf.resize(65536, 0);
                    }
                }
                Err(_) => {
                    c.send_ctrl(&relay, FT_RST, sid, &[RST_CONNECT_FAILED]);
                    break;
                }
            }
        }
    };
    tokio::select! {
        _ = upward => {}
        _ = downward => {}
    }
    up.close();
    c.streams_remove(sid);
}

async fn connect_checked_ip(
    relay: &Relay,
    ip: IpAddr,
    port: u16,
) -> Result<TcpStream, (u8, String)> {
    if !relay.policy.port_allowed(port) {
        return Err((RST_POLICY, format!("port {port} not allowed")));
    }
    if !relay.policy.ip_allowed(ip) {
        return Err((
            RST_POLICY,
            format!("{ip} resolves only to addresses the relay may not reach"),
        ));
    }
    let addr = std::net::SocketAddr::new(ip, port);
    match tokio::time::timeout(relay.connect_timeout(), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err((RST_CONNECT_FAILED, format!("connect {ip}:{port}: {e}"))),
        Err(_) => Err((
            RST_CONNECT_FAILED,
            format!("connect {ip}:{port}: timed out"),
        )),
    }
}

/// Resolve with the egress policy, then connect to the first allowed address that answers.
pub async fn connect_checked(
    relay: &Relay,
    host: &str,
    port: u16,
) -> Result<TcpStream, (u8, String)> {
    let addrs = relay
        .policy
        .resolve(host, port)
        .await
        .map_err(|e| match e {
            ResolveError::Policy(m) => (RST_POLICY, m),
            ResolveError::Failed(m) => (RST_CONNECT_FAILED, m),
        })?;
    let mut last = String::new();
    for addr in addrs.iter().take(4) {
        match tokio::time::timeout(relay.connect_timeout(), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "timed out".into(),
        }
    }
    Err((RST_CONNECT_FAILED, format!("connect {host}:{port}: {last}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::sync::OnceLock;

    use satmux_core::frame::Frame;
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::Args;

    fn test_cert() -> &'static (String, String) {
        static CERT: OnceLock<(String, String)> = OnceLock::new();
        CERT.get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("satmux-relay-test-{}", std::process::id()));
            crate::tls::ensure_cert(dir.to_str().unwrap(), |_| {}).expect("test cert")
        })
    }

    pub(crate) fn test_relay_with(configure: impl FnOnce(&mut Args)) -> Arc<Relay> {
        let (cert, key) = test_cert();
        let mut args = Args {
            psk_hex: "00112233445566778899aabbccddeeff".into(),
            cert: cert.clone(),
            key: key.clone(),
            allow_private: true,
            allow_cidr: vec!["127.0.0.0/8".into()],
            geoip_url: String::new(),
            tun: false,
            tun_backend: "loopback".into(),
            ..Default::default()
        };
        configure(&mut args);
        Relay::build(args).expect("test relay")
    }

    pub(crate) fn test_relay(tun: bool) -> Arc<Relay> {
        test_relay_with(|a| a.tun = tun)
    }

    fn encode_frame(ftype: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HDR_LEN + payload.len());
        frame::encode_into(&mut out, ftype, sid, payload).unwrap();
        out
    }

    async fn read_frame<R: AsyncRead + Unpin>(rd: &mut R) -> Option<(u8, u32, Vec<u8>)> {
        let mut hdr = [0u8; HDR_LEN];
        match rd.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("read frame hdr: {e}"),
        }
        let ftype = hdr[0];
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            rd.read_exact(&mut payload).await.expect("read payload");
        }
        Some((ftype, sid, payload))
    }

    fn new_test_carrier(relay: &Arc<Relay>, cid: u64) -> Arc<Carrier> {
        let c = Carrier::new(
            relay,
            cid,
            "test".into(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            ("test".into(), [1u8; 16]),
            4,
        );
        relay.carriers.lock().unwrap().insert(cid, c.clone());
        c
    }

    #[test]
    fn open_payload() {
        let mut p = b"example.com".to_vec();
        p.push(0);
        p.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_open(&p), Some(("example.com", 443)));
        assert_eq!(parse_open(b"nozero"), None);
    }

    #[test]
    fn compression_choice() {
        let mut z = StreamCompression::new(80);
        z.first(&[0x16, 3, 1]);
        assert_eq!(z.level, 0);
        let mut z = StreamCompression::new(80);
        z.sent(FT_DATA_RAW, 500);
        z.sent(FT_DATA_RAW, 500);
        assert_eq!(z.level, 0);
        assert_eq!(StreamCompression::new(443).level, 0);
    }

    #[test]
    fn zlib_scratch_matches_core() {
        let text = b"satmux ".repeat(200);
        let compressed = with_zlib_if_smaller(&text, 1, |c| c.map(|s| s.to_vec())).unwrap();
        assert_eq!(frame::inflate(&compressed, 1 << 20).unwrap(), text);
        // Incompressible pseudo-random bytes should return None.
        let mut x = 0x1234_5678u32;
        let rand: Vec<u8> = (0..2000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        assert!(!with_zlib_if_smaller(&rand, 1, |c| c.is_some()));
        // Uniform byte histogram but repeated 256-byte pattern must still compress via LZ77.
        let rep: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        assert!(!looks_incompressible(&rep));
        let c_rep = with_zlib_if_smaller(&rep, 1, |c| c.map(|s| s.to_vec())).unwrap();
        assert_eq!(frame::inflate(&c_rep, 1 << 20).unwrap(), rep);
    }

    fn pseudo_random(len: usize, mut seed: u32) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect()
    }

    /// Regression test #1: client frames (PING, OPEN, uploads) must keep being read even while
    /// the downlink is saturated above HIGH_WATER (256 KiB), and PING gets its PONG once the
    /// client resumes reading.
    #[tokio::test]
    async fn reads_continue_and_ping_answered_while_downlink_saturated() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 1);
        // Small duplex buffer so the downlink saturates deterministically when client stops reading.
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Origin 1: blasts 512 KiB of incompressible data downward to saturate c.queued() > HIGH_WATER.
        let flood_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flood_port = flood_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = flood_l.accept().await.unwrap();
            let blob = pseudo_random(512 * 1024, 0xdead_beef);
            let _ = s.write_all(&blob).await;
            let _ = s.shutdown().await;
        });

        // Origin 2: waits for an upload sent WHILE the client is NOT reading the saturated downlink.
        let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_port = sink_l.local_addr().unwrap().port();
        let (got_tx, got_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (mut s, _) = sink_l.accept().await.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got).await;
            let _ = got_tx.send(got);
        });

        // Open flood stream and intentionally DO NOT read from cli_rd yet.
        let open1 = Frame::open(1, "127.0.0.1", flood_port).encode().unwrap();
        cli_wr.write_all(&open1).await.unwrap();

        // Wait until downlink queue exceeds HIGH_WATER (256 KiB).
        tokio::time::timeout(Duration::from_secs(3), async {
            while c.queued() <= HIGH_WATER {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("downlink should saturate above HIGH_WATER");

        // While STILL not reading from cli_rd, send a PING and upload on stream 2.
        let rx_before = c.rx_bytes.load(Ordering::Relaxed);
        cli_wr
            .write_all(&encode_frame(FT_PING, 0, b"sat-ping"))
            .await
            .unwrap();
        cli_wr
            .write_all(&Frame::open(2, "127.0.0.1", sink_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_DATA_RAW, 2, b"upload-while-saturated"))
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_FIN, 2, &[]))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        // Stream 2's upload must arrive at sink_l BEFORE the client reads a single downlink byte.
        let uploaded = tokio::time::timeout(Duration::from_secs(2), got_rx)
            .await
            .expect("upload must not stall while downlink is saturated")
            .unwrap();
        assert_eq!(uploaded, b"upload-while-saturated");
        assert!(c.rx_bytes.load(Ordering::Relaxed) > rx_before);

        // Now resume reading and verify our PONG arrives promptly alongside the flood data.
        let mut got_pong = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some((ft, _sid, payload)) = read_frame(&mut cli_rd).await {
                if ft == FT_PONG && payload == b"sat-ping" {
                    got_pong = true;
                    break;
                }
            }
        })
        .await
        .expect("PONG must arrive once client reads again");
        assert!(got_pong);

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Regression test #2: a stalled upstream target that never reads (even while also writing
    /// back toward the carrier) must not freeze writes, deadlock the carrier, or block other
    /// streams and PINGs. When the carrier upload cap is exceeded, the stream with the largest
    /// backlog is reset rather than the healthy stream that sent the last frame.
    #[tokio::test]
    async fn stalled_upstream_does_not_freeze_other_streams_or_ping() {
        let relay = test_relay_with(|a| {
            a.max_stream_up_bytes = 256 * 1024;
            a.max_carrier_up_bytes = 2 * 1024 * 1024;
            a.stream_up_stall_secs = 0.15;
        });
        let c = new_test_carrier(&relay, 2);
        let (client_io, server_io) = tokio::io::duplex(16384);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Origin 1: never reads, and also writes 512 KiB of incompressible data back to exercise
        // the downlink backpressure + stalled-upload deadlock path.
        let stalled_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_port = stalled_l.local_addr().unwrap().port();
        let (acc_tx, acc_rx) = tokio::sync::oneshot::channel::<()>();
        let _stalled_guard = tokio::spawn(async move {
            let (mut s, _) = stalled_l.accept().await.unwrap();
            let _ = acc_tx.send(());
            let blob = pseudo_random(512 * 1024, 0xcafe_babe);
            let _ = s.write_all(&blob).await;
            // Hold socket open without ever reading.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        // Origin 2: healthy echo server.
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = echo_l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = s.shutdown().await;
        });

        // Drain cli_rd concurrently so duplex backpressure doesn't stall our test client.
        let reader_task = tokio::spawn(async move {
            let mut got_pong = false;
            let mut got_rst1 = false;
            let mut stream2_data = Vec::new();
            let mut stream2_fin = false;
            while let Some((ft, sid, payload)) = read_frame(&mut cli_rd).await {
                match (ft, sid) {
                    (FT_PONG, 0) if payload == b"ping-ok" => got_pong = true,
                    (FT_RST, 1) => got_rst1 = true,
                    (FT_DATA_RAW | FT_DATA_ZLIB, 2) => {
                        stream2_data.extend_from_slice(&frame::payload_data(ft, &payload).unwrap());
                    }
                    (FT_FIN, 2) => stream2_fin = true,
                    _ => {}
                }
                if got_pong && got_rst1 && stream2_fin {
                    break;
                }
            }
            (got_pong, got_rst1, stream2_data, stream2_fin)
        });

        // Open stalled stream 1 and wait for target to accept so we test the post-connect path.
        cli_wr
            .write_all(&Frame::open(1, "127.0.0.1", stalled_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), acc_rx)
            .await
            .expect("stalled target should accept")
            .unwrap();

        // Blast 12 MiB (> Linux loopback socket buffers + 2 MiB carrier cap) to stream 1.
        let chunk = encode_frame(FT_DATA_RAW, 1, &vec![0x77u8; MAX_CHUNK]);
        for _ in 0..768 {
            cli_wr.write_all(&chunk).await.unwrap();
        }

        // Open healthy stream 2 + send PING on the same carrier.
        cli_wr
            .write_all(&Frame::open(2, "127.0.0.1", echo_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_DATA_RAW, 2, b"hello-healthy-stream"))
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_FIN, 2, &[]))
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_PING, 0, b"ping-ok"))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        let (got_pong, got_rst1, stream2_data, stream2_fin) =
            tokio::time::timeout(Duration::from_secs(5), reader_task)
                .await
                .expect("carrier must not freeze or deadlock when one upstream stalls")
                .unwrap();
        assert!(got_pong, "PING must be answered");
        assert!(got_rst1, "wedged stream 1 should be reset with RST_LIMIT");
        assert!(stream2_fin, "stream 2 must finish");
        assert_eq!(stream2_data, b"hello-healthy-stream");

        drop(cli_wr);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Regression test A: a slow-but-steady upstream target must be able to upload well past
    /// `max_stream_up_bytes` (and > 4 MiB total) without getting RST_LIMIT as long as it keeps
    /// accepting bytes within `stream_up_stall_secs` and stays within `max_carrier_up_bytes`.
    #[tokio::test]
    async fn slow_steady_upstream_uploads_past_limit_without_reset() {
        let relay = test_relay_with(|a| {
            a.max_stream_up_bytes = 256 * 1024;
            a.max_carrier_up_bytes = 16 * 1024 * 1024;
            a.stream_up_stall_secs = 0.5;
        });
        let c = new_test_carrier(&relay, 6);
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        let total_upload = 5 * 1024 * 1024; // 5 MiB (> 4 MiB default and 20x test 256 KiB limit)
        let slow_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_port = slow_l.local_addr().unwrap().port();
        let (acc_tx, acc_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<usize>();
        tokio::spawn(async move {
            let (mut s, _) = slow_l.accept().await.unwrap();
            let _ = acc_tx.send(());
            let mut got = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        got += n;
                        // Slow, steady pace: ~12 MB/s (every 5 ms), keeping progress alive
                        // while forcing the UpQueue backlog well past max_stream_up_bytes.
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            }
            let _ = done_tx.send(got);
        });

        cli_wr
            .write_all(&Frame::open(1, "127.0.0.1", slow_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), acc_rx)
            .await
            .expect("slow target should accept")
            .unwrap();

        // Blast all 5 MiB + FIN quickly so UpQueue grows well past max_stream_up_bytes.
        let chunk = encode_frame(FT_DATA_RAW, 1, &vec![0x33u8; MAX_CHUNK]);
        let mut peak_up = 0usize;
        for _ in 0..(total_upload / MAX_CHUNK) {
            cli_wr.write_all(&chunk).await.unwrap();
            peak_up = peak_up.max(c.up_bytes.load(Ordering::Relaxed));
        }
        cli_wr
            .write_all(&encode_frame(FT_FIN, 1, &[]))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("slow steady target should receive all 5 MiB")
            .unwrap();
        assert_eq!(received, total_upload);
        assert!(
            peak_up > relay.args.max_stream_up_bytes,
            "test should exercise UpQueue above max_stream_up_bytes (peak={peak_up})"
        );

        // Verify the stream finished with FT_FIN, NOT FT_RST.
        let (ft, sid, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut cli_rd))
            .await
            .expect("expected FIN")
            .expect("frame");
        assert_eq!((ft, sid), (FT_FIN, 1));

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Regression test A2: when the carrier upload backlog cap is exceeded by one stalled stream,
    /// a frame arriving on a different (healthy) stream evicts the stream with the largest backlog,
    /// not the stream that received the last frame.
    #[tokio::test]
    async fn carrier_cap_evicts_largest_backlog_stream() {
        let relay = test_relay_with(|a| {
            a.max_stream_up_bytes = 256 * 1024;
            a.max_carrier_up_bytes = 512 * 1024;
            a.stream_up_stall_secs = 30.0;
        });
        let c = new_test_carrier(&relay, 7);
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Stream 1: stalled target (never reads).
        let stalled_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_port = stalled_l.local_addr().unwrap().port();
        let (acc_tx, acc_rx) = tokio::sync::oneshot::channel::<()>();
        let _stalled_guard = tokio::spawn(async move {
            let (_s, _) = stalled_l.accept().await.unwrap();
            let _ = acc_tx.send(());
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        // Stream 2: healthy echo server.
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = echo_l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = s.shutdown().await;
        });

        cli_wr
            .write_all(&Frame::open(1, "127.0.0.1", stalled_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), acc_rx)
            .await
            .unwrap()
            .unwrap();

        // Fill stream 1 until c.up_bytes is just under the 512 KiB carrier cap (e.g. > 480 KiB).
        let chunk = encode_frame(FT_DATA_RAW, 1, &vec![0x11u8; MAX_CHUNK]);
        let mut sent_chunks = 0usize;
        while c.up_bytes.load(Ordering::Relaxed) < 480 * 1024 && sent_chunks < 600 {
            cli_wr.write_all(&chunk).await.unwrap();
            cli_wr.flush().await.unwrap();
            sent_chunks += 1;
            tokio::task::yield_now().await;
        }
        assert!(
            c.up_bytes.load(Ordering::Relaxed) >= 480 * 1024
                && c.up_bytes.load(Ordering::Relaxed) <= 512 * 1024,
            "stream 1 should sit just below carrier cap (up_bytes={})",
            c.up_bytes.load(Ordering::Relaxed)
        );

        // Now open stream 2 and send 48 KiB (pushing carrier total > 512 KiB). Stream 1 (the
        // largest backlog) must be evicted with FT_RST(1, RST_LIMIT), while stream 2 succeeds.
        cli_wr
            .write_all(&Frame::open(2, "127.0.0.1", echo_port).encode().unwrap())
            .await
            .unwrap();
        let payload2 = b"stream-2-survives!".repeat(2700); // ~48.6 KiB
        for ch in payload2.chunks(MAX_CHUNK) {
            cli_wr
                .write_all(&encode_frame(FT_DATA_RAW, 2, ch))
                .await
                .unwrap();
        }
        cli_wr
            .write_all(&encode_frame(FT_FIN, 2, &[]))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        let mut got_rst1 = false;
        let mut echoed = Vec::new();
        let mut got_fin2 = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some((ft, sid, payload)) = read_frame(&mut cli_rd).await {
                match (ft, sid) {
                    (FT_RST, 1) => got_rst1 = true,
                    (FT_RST, 2) => panic!("healthy stream 2 must not be evicted"),
                    (FT_DATA_RAW | FT_DATA_ZLIB, 2) => {
                        echoed.extend_from_slice(&frame::payload_data(ft, &payload).unwrap());
                    }
                    (FT_FIN, 2) => {
                        got_fin2 = true;
                        break;
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("stream 2 should complete and stream 1 should be evicted");
        assert!(got_rst1, "stream 1 (largest backlog) must be reset");
        assert!(got_fin2);
        assert_eq!(echoed, payload2);

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Regression test B: FT_FETCH streams must discard incoming upload data frames instead of
    /// buffering them in memory.
    #[tokio::test]
    async fn fetch_stream_discards_upload_data() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 8);
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Hanging HTTP origin so the FT_FETCH stream stays open while client sends FT_DATA.
        let hang_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_port = hang_l.local_addr().unwrap().port();
        let _hang_guard = tokio::spawn(async move {
            let (_s, _) = hang_l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let req = format!("GET\nhttp://127.0.0.1:{hang_port}/slow");
        let comp = miniz_oxide::deflate::compress_to_vec_zlib(req.as_bytes(), 1);
        cli_wr
            .write_all(&encode_frame(FT_FETCH, 1, &comp))
            .await
            .unwrap();
        let junk = encode_frame(FT_DATA_RAW, 1, &vec![0x99u8; MAX_CHUNK]);
        for _ in 0..64 {
            cli_wr.write_all(&junk).await.unwrap(); // 1 MiB of upload data to a fetch stream
        }
        cli_wr
            .write_all(&encode_frame(FT_PING, 0, b"fetch-ok"))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        let (ft, sid, payload) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut cli_rd))
                .await
                .expect("PONG expected")
                .expect("frame");
        assert_eq!(
            (ft, sid, payload.as_slice()),
            (FT_PONG, 0, b"fetch-ok".as_slice())
        );
        assert_eq!(
            c.up_bytes.load(Ordering::Relaxed),
            0,
            "FT_FETCH must hold zero upload bytes in memory"
        );

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Optional C: flooding PINGs while not reading must not grow queued PONGs without bound.
    #[tokio::test]
    async fn ping_flood_without_reading_is_capped() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 9);
        let (client_io, server_io) = tokio::io::duplex(1024);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        let ping = encode_frame(FT_PING, 0, &[0x41u8; 64]);
        let count = 300usize;
        for _ in 0..count {
            cli_wr.write_all(&ping).await.unwrap();
        }
        cli_wr.flush().await.unwrap();
        // Wait until relay has read all 300 PING frames while client is NOT reading.
        let want_rx = (count * ping.len()) as u64;
        tokio::time::timeout(Duration::from_secs(2), async {
            while c.rx_bytes.load(Ordering::Relaxed) < want_rx {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("relay should read all PINGs");

        // Half-close and count how many PONGs were actually queued/sent.
        cli_wr.shutdown().await.unwrap();
        let mut pongs = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some((ft, _, _)) = read_frame(&mut cli_rd).await {
                if ft == FT_PONG {
                    pongs += 1;
                }
            }
        })
        .await
        .expect("drain pongs");
        // Duplex (1024 B) holds ~14 frames, plus at most MAX_QUEUED_PONGS (64) in tx_buf + 1 wr_buf batch.
        assert!(
            pongs > 0 && pongs < count,
            "excess PONGs should be dropped while client is not reading (got {pongs}/{count})"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Optional extra test: packet-mode (FT_IP) uplink reads continue even under downlink queue pressure.
    #[tokio::test]
    async fn packet_mode_reads_continue_under_queue_pressure() {
        let relay = test_relay_with(|a| {
            a.tun = true;
            a.tun_backend = "loopback".into();
        });
        let c = new_test_carrier(&relay, 10);
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Open packet session and read TUN_CONFIG to learn assigned client IP.
        cli_wr
            .write_all(&encode_frame(FT_TUN_OPEN, 0, b"{}"))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();
        let (ft, _, cfg_bytes) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut cli_rd))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(ft, satmux_core::frame::FT_TUN_CONFIG);
        let cfg: serde_json::Value = serde_json::from_slice(&cfg_bytes).unwrap();
        let src_ip: Ipv4Addr = cfg["ipv4"].as_str().unwrap().parse().unwrap();

        // Saturate downlink > tun_queue_bytes (256 KiB) while client stops reading.
        let flood_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flood_port = flood_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = flood_l.accept().await.unwrap();
            let blob = pseudo_random(512 * 1024, 0x1357_2468);
            let _ = s.write_all(&blob).await;
            let _ = s.shutdown().await;
        });
        cli_wr
            .write_all(&Frame::open(1, "127.0.0.1", flood_port).encode().unwrap())
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while c.queued() <= relay.args.tun_queue_bytes {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("downlink should saturate above tun_queue_bytes");

        // Build a valid 28-byte IPv4/UDP packet from src_ip -> 198.51.100.7.
        let mut pkt = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        pkt.extend_from_slice(&src_ip.octets());
        pkt.extend_from_slice(&[198, 51, 100, 7]);
        pkt.extend_from_slice(&40000u16.to_be_bytes());
        pkt.extend_from_slice(&9u16.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        let csum = crate::tun::checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());

        // Send 20 FT_IP packets while STILL not reading cli_rd.
        let ip_frame = encode_frame(FT_IP, 0, &pkt);
        for _ in 0..20 {
            cli_wr.write_all(&ip_frame).await.unwrap();
        }
        cli_wr.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while relay.metrics.tun_packets_up.load(Ordering::Relaxed) < 20 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("FT_IP uplink packets must keep being read under downlink queue pressure");
        assert_eq!(relay.metrics.tun_packets_up.load(Ordering::Relaxed), 20);
        assert!(relay.metrics.tun_drops_queue.load(Ordering::Relaxed) > 0);

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }

    /// Optional extra test: when a peer stops reading (dead TCP socket) and the carrier closes
    /// with bytes still queued, draining stops at `drain_timeout_secs` instead of hanging forever.
    #[tokio::test]
    async fn dead_peer_drain_hits_cutoff() {
        let relay = test_relay_with(|a| {
            a.drain_timeout_secs = 0.15;
        });
        let c = new_test_carrier(&relay, 11);
        let (_client_io, server_io) = tokio::io::duplex(4096);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Queue 32 KiB (> 4 KiB duplex buffer) while keeping _client_io open and unread.
        let payload = vec![0x22u8; 4096];
        for _ in 0..8 {
            c.send_ctrl(&relay, FT_DATA_RAW, 1, &payload);
        }
        let t0 = Instant::now();
        c.close();

        tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("dead peer drain must hit cutoff instead of hanging")
            .unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(1),
            "expected drain cutoff around 150 ms, got {elapsed:?}"
        );
        assert_eq!(c.queued(), 0);
    }

    /// Regression test #3: when a client half-closes (or the carrier closes with frames already
    /// queued), every frame queued before the close is delivered before EOF.
    #[tokio::test]
    async fn client_half_close_delivers_all_queued_frames() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 3);
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        // Queue 24 frames (~1.5 KiB total + multiple pings) via client writes, then immediately
        // half-close the client's write side before reading a single byte back.
        let mut expected = Vec::new();
        for i in 0..24u32 {
            let tag = format!("frame-{i:02}-{}", "x".repeat(48)).into_bytes();
            expected.push(tag.clone());
            cli_wr
                .write_all(&encode_frame(FT_PING, 0, &tag))
                .await
                .unwrap();
        }
        // Also pre-queue a larger frame directly on the carrier so wr_buf/tx_buf exceeds duplex.
        let big = vec![0x42u8; 64];
        c.send_ctrl(&relay, FT_PONG, 0, &big);
        cli_wr.flush().await.unwrap();
        cli_wr.shutdown().await.unwrap();

        // Now drain everything until clean EOF.
        let mut got = Vec::new();
        let mut got_big = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some((ft, _sid, payload)) = read_frame(&mut cli_rd).await {
                assert_eq!(ft, FT_PONG);
                if payload == big {
                    got_big = true;
                } else {
                    got.push(payload);
                }
            }
        })
        .await
        .expect("all queued frames must flush before EOF on half-close");

        assert!(got_big, "pre-queued frame must be delivered");
        assert_eq!(
            got, expected,
            "every PING sent before half-close must get its PONG"
        );
        tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("carrier task should exit cleanly")
            .unwrap();
    }

    /// Regression test #3b: calling `c.close()` with frames already queued in `tx_buf` (exceeding
    /// the socket buffer) must still flush every queued frame before shutting down.
    #[tokio::test]
    async fn server_close_flushes_queued_frames() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 5);
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        let mut expected = Vec::new();
        for i in 0..16u32 {
            let p = vec![i as u8; 512]; // 16 * 519 B = 8.3 KiB > 4 KiB duplex buffer
            assert!(c.send_ctrl(&relay, FT_PONG, 0, &p));
            expected.push(p);
        }
        c.close();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some((ft, _sid, payload)) = read_frame(&mut client_io).await {
                assert_eq!(ft, FT_PONG);
                got.push(payload);
            }
        })
        .await
        .expect("server close must flush all queued frames before EOF");
        assert_eq!(got, expected);
        tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("carrier task should exit cleanly")
            .unwrap();
    }

    /// Regression test #4: garbage FT_DATA_ZLIB for an unknown or closed stream id must be
    /// ignored without closing the carrier or counting upload bytes.
    #[tokio::test]
    async fn bad_zlib_for_unknown_stream_ignored() {
        let relay = test_relay(false);
        let c = new_test_carrier(&relay, 4);
        let (client_io, server_io) = tokio::io::duplex(16384);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_io);
        let runner = tokio::spawn(run(relay.clone(), c.clone(), server_io));

        cli_wr
            .write_all(&encode_frame(
                FT_DATA_ZLIB,
                999,
                b"not valid zlib garbage!!!",
            ))
            .await
            .unwrap();
        cli_wr
            .write_all(&encode_frame(FT_PING, 0, b"still-here"))
            .await
            .unwrap();
        cli_wr.flush().await.unwrap();

        let (ft, sid, payload) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut cli_rd))
                .await
                .expect("carrier must stay up after bad zlib on unknown stream")
                .expect("expected PONG frame");
        assert_eq!(
            (ft, sid, payload.as_slice()),
            (FT_PONG, 0, b"still-here".as_slice())
        );
        assert_eq!(relay.metrics.protocol_errors.load(Ordering::Relaxed), 0);
        assert_eq!(relay.metrics.stream_bytes_up.load(Ordering::Relaxed), 0);
        assert_eq!(c.stats.payload_up.load(Ordering::Relaxed), 0);
        assert_eq!(c.stats.dwire_up.load(Ordering::Relaxed), 0);

        drop(cli_wr);
        drop(cli_rd);
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    }
}
