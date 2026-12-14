//! The relay: shared state, the carrier port (admission, TLS, the v5 and v4 handshakes),
//! housekeeping and shutdown.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use satmux_core::frame::FT_PING;
use satmux_core::handshake::{
    same, v4_client_mac, v4_server_mac, v5_client_mac, v5_server_mac, V4_ALPN, V4_MAGIC,
    V4_VERSION, V5_CLIENT_HELLO_LEN, V5_MAGIC, V5_VERSION,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::LazyConfigAcceptor;

use crate::carrier::{self, Carrier};
use crate::config::{Args, Net};
use crate::policy::{now_s, EgressPolicy, Guard, Keyring, ReplayCache};
use crate::stats::{Metrics, StatsRecorder};
use crate::tun::{self, Backend, LinuxTun, TunState};
use crate::vpn::{self, VpnManager};
use crate::{http, places, tls, VERSION};

pub const STATS_HOST: &str = "stats.satmux";
pub const RTT_PROBE: &[u8] = b"\x00satmux-rtt";
const V4_CLIENT_HELLO_LEN: usize = 4 + 1 + 1 + 16 + 32;

pub struct Admin {
    pub nets: Vec<Net>,
    pub pubkey: [u8; 32],
    pub serial: Mutex<u64>,
    pub serial_path: String,
}

pub struct Relay {
    pub args: Args,
    pub started: Instant,
    pub keyring: Mutex<Keyring>,
    pub metrics: Metrics,
    pub stats: Mutex<StatsRecorder>,
    pub guard: Mutex<Guard>,
    pub replay: Mutex<ReplayCache>,
    pub policy: EgressPolicy,
    pub cert_hash: [u8; 32],
    tls: Arc<rustls::ServerConfig>,
    tls_plain: Arc<rustls::ServerConfig>,
    pub carriers: Mutex<BTreeMap<u64, Arc<Carrier>>>,
    cid_seq: AtomicU64,
    pub unauth: AtomicUsize,
    per_key: Mutex<HashMap<String, usize>>,
    pub stopping: AtomicBool,
    pub admin: Option<Admin>,
    pub regions_doc: Mutex<Option<Value>>,
    pub region_wants: Mutex<Vec<Value>>,
    pub pairing: Mutex<crate::pair::Pairing>,
    /// Key name -> when a carrier with that key was last open (epoch s), for the push report.
    pub key_seen: Mutex<HashMap<String, f64>>,
    pub tun: Option<RwLock<TunState>>,
    pub tun_gw: Ipv4Addr,
    pub backend: Option<Backend>,
    pub stats_url: String,
    pub upstream_tls: Arc<rustls::ClientConfig>,
    pub places_pending: Mutex<HashSet<String>>,
    /// VPNs on this server (docs/PROTOCOL.md 3.5): in memory only.
    pub vpns: Arc<VpnManager>,
    vpn_gen: AtomicU64,
    /// Signed VPN lists from pushes, applied in the order they came.
    vpn_tx: tokio::sync::mpsc::UnboundedSender<Vec<Value>>,
    vpn_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Vec<Value>>>>,
}

pub fn log_line(msg: &str) {
    let t = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    };
    println!("{t} {msg}");
}

enum HsError {
    /// Wrong key or wrong protocol: counts towards a ban.
    Auth(String),
    ClockSkew(String),
    AdminPushed,
    /// Dropped or timed out: normal on cabin Wi-Fi, never banned.
    Aborted,
}

impl Relay {
    pub fn log(&self, msg: &str) {
        log_line(&format!("[satmux-server] {msg}"));
    }

    /// Seconds since start: the clock in relay RTT probes.
    pub fn mono(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs_f64(self.args.connect_timeout.max(0.1))
    }

    fn handshake_timeout(&self) -> Duration {
        Duration::from_secs_f64(self.args.handshake_timeout.max(0.1))
    }

    pub fn inc(&self, name: &str) {
        self.metrics.inc(name, 1);
    }

    /// Flushes lock-free per-carrier counters into `self.stats`.
    pub fn flush_stats(&self) {
        let carriers: Vec<Arc<Carrier>> = self.carriers.lock().unwrap().values().cloned().collect();
        let mut st = self.stats.lock().unwrap();
        for c in &carriers {
            c.stats.drain_into(&mut st, &c.key_name);
        }
    }

    pub fn gauges(&self) -> Vec<(&'static str, u64)> {
        let carriers = self.carriers.lock().unwrap();
        vec![
            ("carriers_active", carriers.len() as u64),
            (
                "handshakes_in_progress",
                self.unauth.load(Ordering::Relaxed) as u64,
            ),
            (
                "tun_sessions_active",
                self.tun
                    .as_ref()
                    .map_or(0, |t| t.read().unwrap().sessions.len()) as u64,
            ),
            (
                "streams_active",
                carriers.values().map(|c| c.stream_count() as u64).sum(),
            ),
            (
                "keys_active",
                self.keyring.lock().unwrap().active().len() as u64,
            ),
        ]
    }

    pub fn build(args: Args) -> Result<Arc<Self>, String> {
        let psk_hex = if args.psk_hex.is_empty() {
            std::env::var("SATMUX_PSK")
                .or_else(|_| std::env::var("ORB_MUX_PSK"))
                .unwrap_or_default()
        } else {
            args.psk_hex.clone()
        };
        let keyring = Keyring::new(&args.keyring, &psk_hex)?;
        let mut args = args;
        if args.cert.is_empty() || args.key.is_empty() {
            if args.state_dir.is_empty() {
                return Err("TLS needs --cert and --key (or --state-dir to generate them): see `satmux.py keygen`".into());
            }
            let (c, k) = tls::ensure_cert(&args.state_dir, |m| log_line(&format!("[satmux] {m}")))?;
            args.cert = c;
            args.key = k;
        }
        let admin = if args.admin_pubkey.is_empty() {
            None
        } else {
            if args.admin_from.is_empty() || args.relay_name.is_empty() || args.keyring.is_empty() {
                return Err("--admin-pubkey needs --admin-from, --relay-name and --keyring".into());
            }
            if !std::path::Path::new(&args.admin_pubkey).exists() {
                return Err(format!("--admin-pubkey {} not found", args.admin_pubkey));
            }
            let serial_path = format!("{}.serial", args.keyring);
            let serial = std::fs::read_to_string(&serial_path)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            Some(Admin {
                nets: args
                    .admin_from
                    .iter()
                    .map(|c| Net::parse(c))
                    .collect::<Result<_, _>>()?,
                pubkey: tls::ed25519_pubkey(&args.admin_pubkey)?,
                serial: Mutex::new(serial),
                serial_path,
            })
        };
        let st = tls::server(&args.cert, &args.key, args.accept_v4)?;
        let stats_path = if !args.stats_file.is_empty() {
            args.stats_file.clone()
        } else if !args.state_dir.is_empty() {
            format!("{}/stats.json", args.state_dir)
        } else {
            String::new()
        };
        let stats = StatsRecorder::new(&stats_path, |m| log_line(&format!("[satmux-server] {m}")));
        let (tun_state, tun_gw, backend, stats_url) = if args.tun {
            let t = TunState::new(&args.tun_net)?;
            let gw = t.gw;
            let prefix = t.prefix;
            if args.tun_backend == "loopback" {
                (
                    Some(RwLock::new(t)),
                    gw,
                    Some(Backend::Loopback),
                    String::new(),
                )
            } else {
                let lt = LinuxTun::open(&args.tun_name, &format!("{}/{}", t.net.addr, prefix))?;
                let ports: Vec<u16> = if args.health_port != 0 && args.stats_on_tunnel {
                    vec![args.health_port]
                } else {
                    vec![]
                };
                if args.tun_setup {
                    lt.setup(gw, prefix, args.tun_mtu, &ports, &|m| log_line(m))?;
                }
                let url = if args.health_port != 0 && args.stats_on_tunnel && args.tun_setup {
                    format!("http://{gw}:{}/", args.health_port)
                } else {
                    String::new()
                };
                (
                    Some(RwLock::new(t)),
                    gw,
                    Some(Backend::Linux(Arc::new(lt))),
                    url,
                )
            }
        } else {
            (None, Ipv4Addr::UNSPECIFIED, None, String::new())
        };
        let vpns = {
            let routing = args.tun
                && args.vpn_backend == "wg"
                && args.tun_setup
                && matches!(backend, Some(Backend::Linux(_)));
            let unavailable = if !args.tun {
                "packet mode is off on this server"
            } else if args.vpn_backend == "wg" && !routing {
                "VPNs need the TUN device with --tun-setup"
            } else {
                ""
            };
            let (test, wg, awg, ovpn) = (
                args.vpn_backend == "test",
                args.vpn_wireguard_go.clone(),
                args.vpn_amneziawg_go.clone(),
                args.vpn_openvpn.clone(),
            );
            let make: vpn::MakeLink = Box::new(move |v, ifname| {
                Ok(if test {
                    Box::new(vpn::TestLink::for_vpn(v, ifname)) as Box<dyn vpn::Link>
                } else if v.kind == "openvpn" {
                    Box::new(vpn::OpenVpnLink::new(v, ifname, &ovpn)?)
                } else {
                    Box::new(vpn::WgGoLink::new(v, ifname, &wg, &awg)?)
                })
            });
            let run: Option<vpn::Run> = routing.then(|| Box::new(vpn::run_quiet) as vpn::Run);
            let net = tun_state
                .as_ref()
                .map(|t| {
                    let t = t.read().unwrap();
                    vpn::Cidr::parse(&format!("{}/{}", t.net.addr, t.prefix))
                })
                .transpose()?;
            Arc::new(VpnManager::new(make, run, net, unavailable))
        };
        let (vpn_tx, vpn_rx) = tokio::sync::mpsc::unbounded_channel();
        Ok(Arc::new(Self {
            vpns,
            vpn_gen: AtomicU64::new(0),
            vpn_tx,
            vpn_rx: Mutex::new(Some(vpn_rx)),
            guard: Mutex::new(Guard::new(
                args.handshake_rate,
                args.handshake_burst,
                args.max_auth_failures,
                args.ban_seconds,
            )),
            replay: Mutex::new(ReplayCache::new(args.clock_skew)),
            policy: EgressPolicy::new(&args)?,
            started: Instant::now(),
            keyring: Mutex::new(keyring),
            metrics: Metrics::default(),
            stats: Mutex::new(stats),
            cert_hash: st.cert_hash,
            tls: st.config,
            tls_plain: st.plain,
            carriers: Mutex::new(BTreeMap::new()),
            cid_seq: AtomicU64::new(0),
            unauth: AtomicUsize::new(0),
            per_key: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            admin,
            regions_doc: Mutex::new(None),
            region_wants: Mutex::new(vec![]),
            pairing: Mutex::new(crate::pair::Pairing::default()),
            key_seen: Mutex::new(HashMap::new()),
            tun: tun_state,
            tun_gw,
            backend,
            stats_url,
            upstream_tls: tls::upstream(),
            places_pending: Mutex::new(HashSet::new()),
            args,
        }))
    }

    pub async fn start(self: &Arc<Self>) -> Result<(), String> {
        let a = &self.args;
        let bind = |host: &str, port: u16| {
            format!(
                "{}:{port}",
                if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_string()
                }
            )
        };
        let carrier_l = TcpListener::bind(bind(&a.host, a.port))
            .await
            .map_err(|e| format!("{}:{}: {e}", a.host, a.port))?;
        log_line(&format!(
            "[satmux-server {VERSION}] carrier v4 (TLS) on {}:{} pin={}",
            a.host,
            a.port,
            hex::encode(self.cert_hash)
        ));
        if a.legacy_port != 0 {
            self.log("the legacy v3 carrier is not available in this relay; --legacy-port ignored");
        }
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                match carrier_l.accept().await {
                    Ok((s, peer)) => {
                        let r = me.clone();
                        tokio::spawn(async move { r.handle_carrier(s, peer).await });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        });
        if a.health_port != 0 {
            let l = TcpListener::bind(bind(&a.health_host, a.health_port))
                .await
                .map_err(|e| format!("{}:{}: {e}", a.health_host, a.health_port))?;
            self.log(&format!(
                "health on http://{}:{}/healthz",
                a.health_host, a.health_port
            ));
            tokio::spawn(http::serve_health(self.clone(), l));
        }
        if !self.stats_url.is_empty() {
            if let Some(t) = &self.tun {
                let gw = t.read().unwrap().gw;
                match TcpListener::bind(format!("{gw}:{}", a.health_port)).await {
                    Ok(l) => {
                        self.log(&format!(
                            "stats page for packet-mode clients on {}",
                            self.stats_url
                        ));
                        tokio::spawn(http::serve_health(self.clone(), l));
                    }
                    Err(e) => self.log(&format!("stats page on the tunnel: {e}")),
                }
            }
        }
        if let Some(b) = &self.backend {
            let net = self.tun.as_ref().map(|t| {
                let t = t.read().unwrap();
                format!("net={}/{} gw={}", t.net.addr, t.prefix, t.gw)
            });
            self.log(&format!(
                "packet mode: backend={} {}",
                b.name(),
                net.unwrap_or_default()
            ));
            if let Backend::Linux(lt) = b {
                tokio::spawn(lt.clone().read_loop(self.clone()));
            }
        }
        tokio::spawn(self.clone().housekeeping());
        tokio::spawn(places::locate_relay(self.clone()));
        if let Some(rx) = self.vpn_rx.lock().unwrap().take() {
            tokio::spawn(self.clone().apply_vpn_pushes(rx));
        }
        Ok(())
    }

    /// A signed VPN list from a push (kept in memory only; applied in the background, in order).
    pub fn vpn_push(&self, items: Vec<Value>) {
        let _ = self.vpn_tx.send(items);
    }

    async fn apply_vpn_pushes(
        self: Arc<Self>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<Vec<Value>>,
    ) {
        while let Some(mut items) = rx.recv().await {
            while let Ok(newer) = rx.try_recv() {
                items = newer; // only the latest list matters
            }
            let m = self.vpns.clone();
            let changed = tokio::task::spawn_blocking(move || {
                let changed = m.configure(&items);
                if changed {
                    m.status();
                    m.take_dirty(); // the routes go in right after this anyway
                }
                changed
            })
            .await
            .unwrap_or(false);
            if changed {
                self.vpn_sync();
            }
        }
    }

    /// Installs the VPN routes for every device address in the background (a snapshot taken now).
    pub fn vpn_sync(&self) {
        if !self.vpns.routing() {
            return;
        }
        let Some(tun) = self.tun.as_ref() else {
            return;
        };
        let gen = self.vpn_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let sessions: HashMap<Ipv4Addr, String> = tun
            .read()
            .unwrap()
            .sessions
            .values()
            .map(|s| (s.ip, s.key.0.clone()))
            .collect();
        let m = self.vpns.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(move || m.sync_sessions(&sessions, gen));
            }
            Err(_) => m.sync_sessions(&sessions, gen),
        }
    }

    fn admit(&self, peer: IpAddr) -> bool {
        if self.stopping.load(Ordering::Relaxed)
            || self.unauth.load(Ordering::Relaxed) >= self.args.max_handshakes
            || !self.guard.lock().unwrap().allow(peer)
        {
            self.inc("handshakes_refused");
            return false;
        }
        true
    }

    fn auth_failed(&self, ip: IpAddr, why: &str) {
        self.inc("handshakes_failed");
        self.stats.lock().unwrap().add("auth_failures", 1, "");
        if self.guard.lock().unwrap().fail(ip) {
            self.inc("bans");
            self.log(&format!(
                "banned {ip} for {:.0}s after repeated auth failures",
                self.args.ban_seconds
            ));
        }
        if self.args.verbose {
            self.log(&format!("auth failed from {ip}: {why}"));
        }
    }

    fn key_has_room(&self, name: &str) -> bool {
        self.per_key.lock().unwrap().get(name).copied().unwrap_or(0)
            < self.args.max_carriers_per_key
    }

    pub fn server_info(&self) -> Vec<u8> {
        let mut features = vec!["stream", "fetch"];
        if self.args.tun {
            features.push("tun");
        }
        json!({"server": format!("satmux/{VERSION}"), "impl": "rust", "features": features,
               "ping_interval": self.args.ping_interval, "idle_timeout": self.args.idle_timeout,
               "max_streams": self.args.max_streams})
        .to_string()
        .into_bytes()
    }

    async fn handle_carrier(self: Arc<Self>, sock: TcpStream, peer: SocketAddr) {
        let ip = crate::policy::unmap(peer.ip());
        if !self.admit(ip) {
            return;
        }
        crate::net::tune(&socket2::SockRef::from(&sock), 1280);
        self.unauth.fetch_add(1, Ordering::Relaxed);
        let res = self.handshake(sock, ip).await;
        self.unauth.fetch_sub(1, Ordering::Relaxed);
        let (stream, key, sess_id, version) = match res {
            Ok(v) => v,
            Err(HsError::Auth(why)) => return self.auth_failed(ip, &why),
            Err(HsError::ClockSkew(why)) => {
                self.inc("handshakes_clock_skew");
                return self.log(&format!("refused {ip}: {why} (fix the device clock)"));
            }
            Err(HsError::AdminPushed) => return,
            Err(HsError::Aborted) => return self.inc("handshakes_aborted"),
        };
        if !self.key_has_room(&key) {
            self.inc("carriers_refused_limit");
            return;
        }
        self.inc("handshakes_ok");
        self.inc(&format!("handshakes_v{version}"));
        let cid = self.cid_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let c = Carrier::new(
            &self,
            cid,
            key.clone(),
            ip,
            (key.clone(), sess_id),
            V4_VERSION,
        );
        {
            let mut st = self.stats.lock().unwrap();
            st.add("handshakes", 1, "");
            st.add_egress(&c.peer, true, None);
        }
        places::see(&self, &c.peer);
        self.carriers.lock().unwrap().insert(cid, c.clone());
        *self.per_key.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
        if self.args.verbose {
            self.log(&format!("carrier #{cid} v{version} key={key} from {ip}"));
        }
        carrier::run(self.clone(), c, stream).await;
    }

    pub fn carrier_gone(&self, c: &Carrier) {
        if self.carriers.lock().unwrap().remove(&c.cid).is_none() {
            return;
        }
        {
            let mut st = self.stats.lock().unwrap();
            c.stats.drain_into(&mut st, &c.key_name);
        }
        if let Some(n) = self.per_key.lock().unwrap().get_mut(&c.key_name) {
            *n = n.saturating_sub(1);
        }
        self.key_seen
            .lock()
            .unwrap()
            .insert(c.key_name.clone(), now_s());
        tun::carrier_gone(self, c);
    }

    async fn handshake(
        &self,
        sock: TcpStream,
        ip: IpAddr,
    ) -> Result<(TlsStream<TcpStream>, String, [u8; 16], u8), HsError> {
        let accept = async {
            let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), sock).await?;
            let offered: Vec<Vec<u8>> = start
                .client_hello()
                .alpn()
                .map(|a| a.map(|p| p.to_vec()).collect())
                .unwrap_or_default();
            let cfg = if offered.is_empty()
                || offered.iter().any(|p| self.tls.alpn_protocols.contains(p))
            {
                self.tls.clone()
            } else {
                self.tls_plain.clone()
            };
            start.into_stream(cfg).await
        };
        let mut s = tokio::time::timeout(self.handshake_timeout(), accept)
            .await
            .map_err(|_| HsError::Aborted)?
            .map_err(|_| HsError::Aborted)?;
        let alpn_v4 = s.get_ref().1.alpn_protocol() == Some(V4_ALPN.as_bytes());
        if alpn_v4 && self.args.accept_v4 {
            let (k, sid) = self.handshake_v4(&mut s).await?;
            Ok((s, k, sid, 4))
        } else {
            let (k, sid) = self.handshake_v5(&mut s, ip).await?;
            Ok((s, k, sid, 5))
        }
    }

    async fn read_exact(
        &self,
        s: &mut TlsStream<TcpStream>,
        buf: &mut [u8],
    ) -> Result<(), HsError> {
        tokio::time::timeout(self.handshake_timeout(), s.read_exact(buf))
            .await
            .map_err(|_| HsError::Aborted)?
            .map_err(|_| HsError::Aborted)?;
        Ok(())
    }

    fn find_key(&self, check: impl Fn(&[u8]) -> bool) -> Option<(String, Vec<u8>)> {
        let mut found = None;
        for k in self.keyring.lock().unwrap().active() {
            if check(&k.psk) {
                found = Some((k.name, k.psk));
            }
        }
        found
    }

    async fn reply(
        &self,
        s: &mut TlsStream<TcpStream>,
        name: &str,
        mac: [u8; 32],
    ) -> Result<(), HsError> {
        if self.key_has_room(name) {
            let info = self.server_info();
            let mut out = mac.to_vec();
            out.extend_from_slice(&(info.len() as u16).to_be_bytes());
            out.extend_from_slice(&info);
            s.write_all(&out).await.map_err(|_| HsError::Aborted)?;
            s.flush().await.map_err(|_| HsError::Aborted)?;
        }
        Ok(())
    }

    async fn handshake_v4(
        &self,
        s: &mut TlsStream<TcpStream>,
    ) -> Result<(String, [u8; 16]), HsError> {
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| HsError::Aborted)?;
        let mut greet = V4_MAGIC.to_vec();
        greet.extend_from_slice(&nonce);
        s.write_all(&greet).await.map_err(|_| HsError::Aborted)?;
        s.flush().await.map_err(|_| HsError::Aborted)?;
        let mut hello = [0u8; V4_CLIENT_HELLO_LEN];
        self.read_exact(s, &mut hello).await?;
        if &hello[..4] != V4_MAGIC || hello[4] != V4_VERSION {
            return Err(HsError::Auth("bad magic or version".into()));
        }
        let flags = hello[5];
        let sess_id: [u8; 16] = hello[6..22].try_into().unwrap();
        let cmac = &hello[22..54];
        let ch = self.cert_hash;
        let (name, psk) = self
            .find_key(|psk| same(cmac, &v4_client_mac(psk, &nonce, flags, &sess_id, &ch)))
            .ok_or_else(|| HsError::Auth("bad client mac".into()))?;
        self.reply(s, &name, v4_server_mac(&psk, &nonce, &sess_id, &ch))
            .await?;
        Ok((name, sess_id))
    }

    async fn handshake_v5(
        &self,
        s: &mut TlsStream<TcpStream>,
        ip: IpAddr,
    ) -> Result<(String, [u8; 16]), HsError> {
        let mut head = [0u8; 4];
        self.read_exact(s, &mut head).await?;
        if &head != V5_MAGIC {
            if http::decoy(self, s, ip, &head).await {
                return Err(HsError::AdminPushed);
            }
            return Err(HsError::Auth("not a satmux client".into()));
        }
        let mut hello = [0u8; V5_CLIENT_HELLO_LEN];
        hello[..4].copy_from_slice(&head);
        self.read_exact(s, &mut hello[4..]).await?;
        if hello[4] != V5_VERSION {
            http::decoy(self, s, ip, b"").await;
            return Err(HsError::Auth("unsupported version".into()));
        }
        let flags = hello[5];
        let sess_id: [u8; 16] = hello[6..22].try_into().unwrap();
        let ts = u64::from_be_bytes(hello[22..30].try_into().unwrap());
        let cnonce: [u8; 16] = hello[30..46].try_into().unwrap();
        let cmac = &hello[46..78];
        let ch = self.cert_hash;
        let Some((name, psk)) =
            self.find_key(|psk| same(cmac, &v5_client_mac(psk, flags, &sess_id, ts, &cnonce, &ch)))
        else {
            http::decoy(self, s, ip, b"").await;
            return Err(HsError::Auth("bad client mac".into()));
        };
        let off = now_s() - ts as f64;
        if off.abs() > self.args.clock_skew {
            http::decoy(self, s, ip, b"").await;
            return Err(HsError::ClockSkew(format!(
                "key {name}: client clock off by {off:+.0}s"
            )));
        }
        if !self.replay.lock().unwrap().add(cnonce, ts) {
            self.inc("handshakes_replayed");
            http::decoy(self, s, ip, b"").await;
            return Err(HsError::Auth("replayed hello".into()));
        }
        self.reply(s, &name, v5_server_mac(&psk, &cnonce, &sess_id, &ch))
            .await?;
        Ok((name, sess_id))
    }

    /// Per device (keyring name): connected now, when last seen (epoch s), carriers open.
    pub fn device_report(&self) -> Value {
        let now = now_s() as i64;
        let names: Vec<String> = self
            .keyring
            .lock()
            .unwrap()
            .active()
            .into_iter()
            .map(|k| k.name)
            .collect();
        let per_key = self.per_key.lock().unwrap();
        let seen = self.key_seen.lock().unwrap();
        let mut out = serde_json::Map::new();
        for name in names {
            let n = per_key.get(&name).copied().unwrap_or(0);
            let last = if n > 0 {
                Some(now)
            } else {
                seen.get(&name).map(|t| *t as i64)
            };
            out.insert(
                name,
                json!({"connected": n > 0, "last_seen": last, "carriers": n}),
            );
        }
        Value::Object(out)
    }

    pub fn reload_keys(&self) {
        let mut k = self.keyring.lock().unwrap();
        match k.reload() {
            Ok(()) => {
                let names: Vec<String> = k.active().into_iter().map(|k| k.name).collect();
                drop(k);
                self.log(&format!("keyring reloaded: {}", names.join(", ")));
            }
            Err(e) => {
                drop(k);
                self.log(&format!("keyring reload failed, keeping old keys: {e}"));
            }
        }
    }

    async fn housekeeping(self: Arc<Self>) {
        let routes = |r: &Arc<Self>| {
            let n = r.args.initcwnd;
            let r = r.clone();
            tokio::task::spawn_blocking(move || {
                if let Some(route) = crate::net::tune_routes(n) {
                    r.log(&format!(
                        "initial TCP window {n} on the default route ({route})"
                    ));
                }
            });
        };
        routes(&self);
        let mut last_routes = Instant::now();
        let mut last_probe: Option<Instant> = None;
        let mut last_save = Instant::now();
        let mut last_vpn_retry = Instant::now();
        let tick = Duration::from_secs_f64((self.args.idle_timeout / 3.0).clamp(0.2, 5.0));
        while !self.stopping.load(Ordering::Relaxed) {
            tokio::time::sleep(tick).await;
            if last_routes.elapsed() > Duration::from_secs(600) {
                last_routes = Instant::now();
                routes(&self);
            }
            if self.vpns.active() {
                let retry = last_vpn_retry.elapsed() > Duration::from_secs(60);
                if retry {
                    last_vpn_retry = Instant::now();
                }
                let m = self.vpns.clone();
                let started = tokio::task::spawn_blocking(move || {
                    let started = retry && m.retry() == Some(true);
                    m.status();
                    // an OpenVPN connected (or an interface went away): its routes go in again
                    m.take_dirty() || started
                })
                .await
                .unwrap_or(false);
                if started {
                    self.vpn_sync();
                }
            }
            let list: Vec<Arc<Carrier>> = self.carriers.lock().unwrap().values().cloned().collect();
            for c in &list {
                let idle = c.idle_secs(&self);
                if idle > self.args.idle_timeout {
                    self.inc("carriers_idle_closed");
                    c.close();
                    self.carrier_gone(c);
                } else if !self.keyring.lock().unwrap().is_active(&c.key_name) {
                    let (r, c) = (self.clone(), c.clone());
                    tokio::spawn(async move { c.goaway(&r, "key revoked or expired").await });
                }
            }
            tun::expire(&self);
            let n = self.carriers.lock().unwrap().len();
            self.flush_stats();
            self.stats.lock().unwrap().gauge("carriers", json!(n));
            if self.args.rtt_probe_interval > 0.0
                && last_probe
                    .is_none_or(|t| t.elapsed().as_secs_f64() >= self.args.rtt_probe_interval)
            {
                last_probe = Some(Instant::now());
                let mut probe = RTT_PROBE.to_vec();
                probe.extend_from_slice(&self.mono().to_be_bytes());
                for c in &list {
                    c.send_ctrl(&self, FT_PING, 0, &probe);
                }
            }
            if last_save.elapsed() >= Duration::from_secs(60) {
                last_save = Instant::now();
                self.save_stats();
            }
        }
    }

    pub fn save_stats(&self) {
        self.flush_stats();
        if let Err(e) = self.stats.lock().unwrap().save() {
            self.log(&e);
        }
    }

    pub async fn shutdown(self: &Arc<Self>) {
        self.stopping.store(true, Ordering::Relaxed);
        let list: Vec<Arc<Carrier>> = self.carriers.lock().unwrap().values().cloned().collect();
        let mut tasks = vec![];
        for c in list {
            let r = self.clone();
            tasks.push(tokio::spawn(async move {
                c.goaway(&r, "server shutting down").await
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let m = self.vpns.clone();
        let _ = tokio::task::spawn_blocking(move || m.close()).await;
        self.save_stats();
    }
}
