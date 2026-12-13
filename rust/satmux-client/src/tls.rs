//! TLS to the relay: 1.3 only, ChaCha20-Poly1305 only, the certificate pinned by SHA-256.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as ring_provider, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use satmux_core::handshake::{same, V4_ALPN, V5_ALPN, V5_VERSION};
use sha2::{Digest, Sha256};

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

/// ChaCha20 only: travel routers have no AES hardware, and AES-GCM there runs at a tenth of
/// ChaCha20's speed (GL-MG1300, one thread: 16 against 126 Mbit/s).
fn provider() -> Arc<CryptoProvider> {
    let mut p = ring_provider::default_provider();
    p.cipher_suites = vec![ring_provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    Arc::new(p)
}

/// The client config for one relay. v5 looks like an HTTPS client and sends the relay's name
/// (SNI) so a cabin proxy that routes port 443 by name forwards it; v4 sends none.
pub fn config(pin: [u8; 32], proto: u8) -> Arc<rustls::ClientConfig> {
    let prov = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 with ChaCha20 is supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier {
            pin,
            provider: prov,
        }))
        .with_no_client_auth();
    let alpn = if proto == V5_VERSION {
        V5_ALPN
    } else {
        V4_ALPN
    };
    cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    cfg.enable_sni = proto == V5_VERSION;
    Arc::new(cfg)
}

pub fn server_name(host: &str) -> ServerName<'static> {
    ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("relay.invalid").unwrap())
}
