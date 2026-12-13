//! Sends raw requests to a service and reads the raw response.
//!
//! Used by the proxy (upstream side), the repeater and the scanner. Every
//! request gets its own connection, so what is sent is exactly the bytes given.
//! Upstream certificates are not verified by default: a testing proxy must
//! reach self-signed and broken targets (the original does the same).

use crate::http::{self, Service};
use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let provider = Arc::new(ring_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

/// Like `tls_config` but with a caller-chosen ALPN list, e.g. `["h2"]`.
/// Not cached: a few connections a session, and the ALPN varies.
fn tls_config_alpn(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let provider = Arc::new(ring_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Opens a connection negotiating a specific ALPN protocol over TLS. For a
/// cleartext service the TCP stream is returned as-is (HTTP/2 over cleartext
/// then relies on the client's prior-knowledge preface). Returns the stream and
/// the ALPN the server actually selected (empty for cleartext).
pub async fn connect_alpn(
    svc: &Service,
    timeout: Duration,
    alpn: &[&[u8]],
) -> Result<(Box<dyn Stream>, Vec<u8>)> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((svc.host.as_str(), svc.port)))
        .await
        .map_err(|_| anyhow!("délai dépassé en se connectant à {}:{}", svc.host, svc.port))?
        .with_context(|| format!("connexion à {}:{} impossible", svc.host, svc.port))?;
    tcp.set_nodelay(true).ok();
    if !svc.secure {
        return Ok((Box::new(tcp), Vec::new()));
    }
    let name = ServerName::try_from(svc.host.clone())
        .map_err(|_| anyhow!("nom d'hôte invalide pour TLS"))?;
    let tls = tokio::time::timeout(
        timeout,
        TlsConnector::from(tls_config_alpn(alpn)).connect(name, tcp),
    )
    .await
    .map_err(|_| anyhow!("délai dépassé pendant la négociation TLS"))?
    .context("négociation TLS échouée")?;
    let selected = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| p.to_vec())
        .unwrap_or_default();
    Ok((Box::new(tls), selected))
}

/// Opens a TCP (and TLS when the service is secure) connection.
pub async fn connect(
    svc: &Service,
    timeout: Duration,
) -> Result<(Box<dyn Stream>, Option<SocketAddr>)> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((svc.host.as_str(), svc.port)))
        .await
        .map_err(|_| anyhow!("délai dépassé en se connectant à {}:{}", svc.host, svc.port))?
        .with_context(|| format!("connexion à {}:{} impossible", svc.host, svc.port))?;
    tcp.set_nodelay(true).ok();
    let peer = tcp.peer_addr().ok();
    if !svc.secure {
        return Ok((Box::new(tcp), peer));
    }
    let name = ServerName::try_from(svc.host.clone())
        .map_err(|_| anyhow!("nom d'hôte invalide pour TLS"))?;
    let tls = tokio::time::timeout(timeout, TlsConnector::from(tls_config()).connect(name, tcp))
        .await
        .map_err(|_| anyhow!("délai dépassé pendant la négociation TLS"))?
        .context("négociation TLS échouée")?;
    Ok((Box::new(tls), peer))
}

pub struct Exchange {
    pub response: Vec<u8>,
    pub elapsed_ms: u64,
    pub remote_ip: Option<String>,
}

/// Sends `request` exactly as given and returns the whole response.
pub async fn send(svc: &Service, request: &[u8], timeout: Duration) -> Result<Exchange> {
    let start = Instant::now();
    let (mut stream, peer) = connect(svc, timeout).await?;
    stream.write_all(request).await?;
    stream.flush().await?;
    let method = http::Msg::new(request).method();
    let mut reader = BufReader::new(stream);
    let response = tokio::time::timeout(timeout, async {
        loop {
            let r = http::read_message(&mut reader, Some(&method)).await?;
            match r {
                // 100 Continue and other interim responses are skipped
                Some(r)
                    if (100..200).contains(&http::Msg::new(&r).status())
                        && http::Msg::new(&r).status() != 101 =>
                {
                    continue
                }
                Some(r) => return Ok::<_, anyhow::Error>(r),
                None => return Err(anyhow!("le serveur a fermé la connexion sans répondre")),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("délai de réponse dépassé ({} s)", timeout.as_secs()))??;
    Ok(Exchange {
        response,
        elapsed_ms: start.elapsed().as_millis() as u64,
        remote_ip: peer.map(|p| p.ip().to_string()),
    })
}

/// Turns a proxy-form request (`GET http://host/path`) into origin form (`GET /path`).
pub fn to_origin_form(raw: &[u8]) -> Vec<u8> {
    let m = http::Msg::new(raw);
    let target = m.target();
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        return raw.to_vec();
    }
    let first = m.first_line();
    let path = m.path();
    let new_first = first.replacen(&target, if path.is_empty() { "/" } else { &path }, 1);
    let mut out = http::from_latin1(&new_first);
    let first_len = raw
        .iter()
        .position(|&c| c == b'\n')
        .map(|i| {
            if i > 0 && raw[i - 1] == b'\r' {
                i - 1
            } else {
                i
            }
        })
        .unwrap_or(raw.len());
    out.extend_from_slice(&raw[first_len..]);
    out
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_form() {
        let out = to_origin_form(b"GET http://a.com/x?y HTTP/1.1\r\nHost: a.com\r\n\r\n");
        assert_eq!(out, b"GET /x?y HTTP/1.1\r\nHost: a.com\r\n\r\n");
        let out = to_origin_form(b"GET http://a.com HTTP/1.1\r\n\r\n");
        assert_eq!(out, b"GET / HTTP/1.1\r\n\r\n");
    }
}
