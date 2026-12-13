//! satmux-probe: drives satmux-core against a real relay.
//!
//!   satmux-probe --profile 'satmux://...' --relay 127.0.0.1:8444 --echo 127.0.0.1:7000 [--carriers 3]
//!
//! TLS 1.3 with ChaCha20-Poly1305 only, the relay certificate checked against the profile's pin,
//! then the v5 (or v4) handshake. Checks stream mode (FT_OPEN + data + FIN to an echo server, on
//! every carrier) and packet mode (TUN_OPEN, then ICMP echoes through the relay's loopback
//! backend). Exit status 0 when every check passes.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as ring_provider, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use satmux_core::frame::{self, Frame, FT_FIN, FT_IP, FT_PING, FT_RST, FT_TUN_CONFIG, FT_TUN_OPEN};
use satmux_core::handshake::*;
use satmux_core::{Endpoint, Profile};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Accepts exactly the certificate whose SHA-256 is the profile's pin; signatures are still
/// checked with the provider's algorithms.
#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if same(&Sha256::digest(end.as_ref()), &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "relay certificate does not match the pin (wrong relay or interception)".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// ChaCha20 only: no AES hardware on small routers, and Rust's AES-GCM there runs at a tenth of
/// ChaCha20's speed (GL-MG1300: 16 vs 126 Mbit/s).
fn provider() -> Arc<CryptoProvider> {
    let mut p = ring_provider::default_provider();
    p.cipher_suites = vec![ring_provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    Arc::new(p)
}

fn tls_config(pin: [u8; 32], proto: u8) -> Res<Arc<rustls::ClientConfig>> {
    let prov = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            pin,
            provider: prov,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![if proto == V5_VERSION {
        V5_ALPN
    } else {
        V4_ALPN
    }
    .as_bytes()
    .to_vec()];
    Ok(Arc::new(cfg))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("random bytes");
    b
}

struct Carrier {
    tls: TlsStream<TcpStream>,
    buf: Vec<u8>,
    pending: VecDeque<Frame>,
    info: serde_json::Value,
}

impl Carrier {
    async fn connect(
        addr: &str,
        ep: &Endpoint,
        proto: u8,
        flags: u8,
        sess_id: &[u8; 16],
    ) -> Res<Self> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let name = ServerName::try_from(ep.host.clone())?;
        let mut tls = TlsConnector::from(tls_config(ep.pin, proto)?)
            .connect(name, tcp)
            .await?;
        let suite = tls
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()));
        if suite.as_deref() != Some("TLS13_CHACHA20_POLY1305_SHA256") {
            return Err(format!("negotiated {suite:?}, wanted ChaCha20").into());
        }
        let cert_hash = ep.pin; // the verifier accepted only this certificate
        let expected = if proto == V5_VERSION {
            let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let cnonce = random::<16>();
            tls.write_all(&v5_client_hello(
                &ep.psk, flags, sess_id, &cert_hash, ts, &cnonce,
            ))
            .await?;
            v5_server_mac(&ep.psk, &cnonce, sess_id, &cert_hash)
        } else {
            let mut head = [0u8; 36];
            tls.read_exact(&mut head).await?;
            if &head[..4] != V4_MAGIC {
                return Err("not a satmux v4 relay".into());
            }
            let nonce: [u8; 32] = head[4..].try_into()?;
            tls.write_all(&v4_client_hello(
                &ep.psk, &nonce, flags, sess_id, &cert_hash,
            ))
            .await?;
            v4_server_mac(&ep.psk, &nonce, sess_id, &cert_hash)
        };
        let mut reply = [0u8; SERVER_REPLY_LEN];
        tls.read_exact(&mut reply).await?;
        let n = check_server_reply(&reply, &expected)
            .map_err(|e| format!("relay refused the handshake: {e:?}"))?;
        let mut info = vec![0u8; n];
        tls.read_exact(&mut info).await?;
        let info = if info.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&info)?
        };
        Ok(Self {
            tls,
            buf: Vec::new(),
            pending: VecDeque::new(),
            info,
        })
    }

    async fn send(&mut self, frames: &[Frame]) -> Res<()> {
        let mut out = Vec::new();
        for f in frames {
            frame::encode_into(&mut out, f.ftype, f.sid, &f.payload)?;
        }
        self.tls.write_all(&out).await?;
        Ok(())
    }

    /// The next frame, answering relay PINGs on the way.
    async fn recv(&mut self) -> Res<Frame> {
        loop {
            if self.pending.is_empty() {
                self.pending.extend(frame::decode_all(&mut self.buf));
            }
            if let Some(f) = self.pending.pop_front() {
                if f.ftype == FT_PING {
                    self.send(&[Frame::new(frame::FT_PONG, 0, f.payload)])
                        .await?;
                    continue;
                }
                return Ok(f);
            }
            let mut chunk = [0u8; 65536];
            let n = self.tls.read(&mut chunk).await?;
            if n == 0 {
                return Err("relay closed the carrier".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

async fn stream_check(c: &mut Carrier, sid: u32, echo: (&str, u16), size: usize) -> Res<()> {
    let data: Vec<u8> = (0..size).map(|i| b"satmux probe "[i % 13]).collect();
    let mut frames = vec![Frame::open(sid, echo.0, echo.1)];
    frames.extend(
        data.chunks(frame::MAX_CHUNK)
            .map(|ch| frame::data_frame(sid, ch, 1)),
    );
    frames.push(Frame::new(FT_FIN, sid, Vec::new()));
    c.send(&frames).await?;
    let mut got = Vec::new();
    loop {
        let f = c.recv().await?;
        if f.sid != sid {
            continue;
        }
        match f.ftype {
            FT_FIN => break,
            FT_RST => return Err(format!("stream {sid} reset: {:?}", f.payload).into()),
            _ => got.extend(f.data()?),
        }
    }
    if got != data {
        return Err(format!(
            "stream {sid}: echoed {} bytes, sent {}",
            got.len(),
            data.len()
        )
        .into());
    }
    Ok(())
}

fn ip_checksum(data: &[u8]) -> u16 {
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
    icmp.extend_from_slice(b"satmux-probe");
    let c = ip_checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let c = ip_checksum(&ip);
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

fn host_port(v: &str) -> Res<(String, u16)> {
    let (h, p) = v.rsplit_once(':').ok_or("need host:port")?;
    Ok((
        h.trim_matches(|c| c == '[' || c == ']').to_string(),
        p.parse()?,
    ))
}

async fn run() -> Res<()> {
    let prof = Profile::parse(&arg("--profile").ok_or("need --profile satmux://...")?)?;
    let relay = arg("--relay").ok_or("need --relay host:port")?;
    let (echo_host, echo_port) = host_port(&arg("--echo").ok_or("need --echo host:port")?)?;
    let carriers: usize = arg("--carriers").unwrap_or_else(|| "3".into()).parse()?;
    let ep = prof.endpoints().remove(0);
    let sess_id = random::<16>();

    // stream mode: one stream per carrier, small and large (the large one crosses frames and zlib)
    let mut tasks = Vec::new();
    for i in 0..carriers {
        let (relay, ep, echo_host) = (relay.clone(), ep.clone(), echo_host.clone());
        tasks.push(tokio::spawn(async move {
            let mut c = Carrier::connect(&relay, &ep, prof.proto, 0, &sess_id).await?;
            stream_check(&mut c, 1, (&echo_host, echo_port), 13).await?;
            stream_check(&mut c, 3, (&echo_host, echo_port), 200_000).await?;
            Res::Ok(i)
        }));
    }
    for t in tasks {
        t.await??;
    }
    println!("stream mode: {carriers} carriers, v{} handshake, ChaCha20, small and 200 KB streams echoed", prof.proto);

    // packet mode
    let mut c = Carrier::connect(&relay, &ep, prof.proto, FLAG_PACKET, &sess_id).await?;
    c.send(&[Frame::new(
        FT_TUN_OPEN,
        0,
        br#"{"client": "satmux-probe"}"#.to_vec(),
    )])
    .await?;
    let cfg = loop {
        let f = c.recv().await?;
        if f.ftype == FT_TUN_CONFIG {
            break serde_json::from_slice::<serde_json::Value>(&f.payload)?;
        }
    };
    let addr: std::net::Ipv4Addr = cfg["ipv4"]
        .as_str()
        .ok_or_else(|| format!("no address: {cfg}"))?
        .parse()?;
    let (src, dst) = (addr.octets(), [8, 8, 8, 8]);
    let pings: Vec<Frame> = (0..24)
        .map(|i| Frame::new(FT_IP, 0, icmp_echo(src, dst, 1000 + i)))
        .collect();
    c.send(&pings).await?;
    let mut replies = 0;
    while replies < 24 {
        let f = tokio::time::timeout(Duration::from_secs(10), c.recv()).await??;
        if f.ftype != FT_IP {
            continue;
        }
        let p = &f.payload;
        if p.len() < 28 || p[12..16] != dst || p[16..20] != src || p[20] != 0 {
            return Err("packet mode: reply has wrong addresses or is not an echo reply".into());
        }
        replies += 1;
    }
    println!(
        "packet mode: address {addr}, 24/24 ICMP replies, relay info {}",
        c.info
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    match tokio::time::timeout(Duration::from_secs(120), run()).await {
        Ok(Ok(())) => println!("probe passed"),
        Ok(Err(e)) => {
            eprintln!("probe FAILED: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("probe FAILED: timed out");
            std::process::exit(1);
        }
    }
}
