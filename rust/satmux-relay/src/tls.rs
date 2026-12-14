//! TLS: the relay's own certificate (TLS 1.3, pinned by devices), and verified TLS for ground
//! fetches and location lookups.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use satmux_core::handshake::{V4_ALPN, V5_ALPN};
use sha2::{Digest, Sha256};

pub struct ServerTls {
    pub config: Arc<rustls::ServerConfig>,
    /// For clients whose ALPN list has nothing we offer: a web server would carry on without
    /// ALPN instead of refusing, so this does too.
    pub plain: Arc<rustls::ServerConfig>,
    pub cert_hash: [u8; 32],
}

/// v5 clients and anyone else (browsers, scanners) negotiate http/1.1; "satmux/4" is offered only
/// while old clients are still accepted.
pub fn server(cert: &str, key: &str, accept_v4: bool) -> Result<ServerTls, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{cert}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    let first = certs
        .first()
        .ok_or_else(|| format!("{cert}: no certificate"))?;
    let cert_hash: [u8; 32] = Sha256::digest(first.as_ref()).into();
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e}"))?;
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("certificate: {e}"))?;
    cfg.ignore_client_order = true;
    cfg.alpn_protocols = vec![V5_ALPN.as_bytes().to_vec()];
    if accept_v4 {
        cfg.alpn_protocols.push(V4_ALPN.as_bytes().to_vec());
    }
    cfg.send_tls13_tickets = 0;
    let mut plain = cfg.clone();
    plain.alpn_protocols = vec![];
    Ok(ServerTls {
        config: Arc::new(cfg),
        plain: Arc::new(plain),
        cert_hash,
    })
}

/// Verified TLS to origins (ground fetch, location service), with the Mozilla roots.
pub fn upstream() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(cfg)
}

/// cert.pem and key.pem in `dir`, made once with openssl when missing (same as `satmux.py`).
pub fn ensure_cert(dir: &str, log: impl Fn(&str)) -> Result<(String, String), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let cert = format!("{dir}/cert.pem");
    let key = format!("{dir}/key.pem");
    if std::path::Path::new(&cert).exists() && std::path::Path::new(&key).exists() {
        return Ok((cert, key));
    }
    let run = |args: &[&str]| {
        std::process::Command::new("openssl")
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    let ok = run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        &key,
        "-out",
        &cert,
        "-days",
        "3650",
        "-subj",
        "/CN=localhost",
    ]) || (run(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        &key,
    ]) && run(&[
        "req",
        "-x509",
        "-new",
        "-key",
        &key,
        "-out",
        &cert,
        "-days",
        "3650",
        "-subj",
        "/CN=localhost",
    ]));
    if !ok {
        return Err("openssl is needed once to create the relay certificate".into());
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600));
    log(&format!("created relay certificate {cert}"));
    Ok((cert, key))
}

/// The raw 32-byte Ed25519 key in a PEM public key (SubjectPublicKeyInfo).
pub fn ed25519_pubkey(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let b64: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = base64_decode(b64.trim()).ok_or_else(|| format!("{path}: not PEM"))?;
    // SPKI for Ed25519 is 44 bytes: 12 bytes of header (OID 1.3.101.112), then the key
    if der.len() != 44
        || der[..12]
            != [
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ]
    {
        return Err(format!("{path}: not an Ed25519 public key"));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&der[12..]);
    Ok(k)
}

pub fn ed25519_verify(pubkey: &[u8; 32], message: &[u8], sig: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey)
        .verify(message, sig)
        .is_ok()
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let bytes: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = vec![];
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
                n <<= 6;
            } else {
                n = (n << 6) | val(*c)?;
            }
            let _ = i;
        }
        n <<= 6 * (4 - chunk.len() as u32);
        let b = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&b[..3 - pad.min(3)]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("YWJj").unwrap(), b"abc");
    }
}
