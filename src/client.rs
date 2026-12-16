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
/// then relies on the client's prior-knowledge preface). Returns the stream, the
/// ALPN the server actually selected (empty for cleartext), and the peer address.
pub async fn connect_alpn(
    svc: &Service,
    timeout: Duration,
    alpn: &[&[u8]],
) -> Result<(Box<dyn Stream>, Vec<u8>, Option<SocketAddr>)> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((svc.host.as_str(), svc.port)))
        .await
        .map_err(|_| anyhow!("délai dépassé en se connectant à {}:{}", svc.host, svc.port))?
        .with_context(|| format!("connexion à {}:{} impossible", svc.host, svc.port))?;
    tcp.set_nodelay(true).ok();
    let peer = tcp.peer_addr().ok();
    if !svc.secure {
        return Ok((Box::new(tcp), Vec::new(), peer));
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
    Ok((Box::new(tls), selected, peer))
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

/// Reads one HTTP/1.x response (skipping interim 1xx) with a deadline.
async fn read_http1_response<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    method: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        loop {
            match http::read_message(reader, Some(method)).await? {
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
    .map_err(|_| anyhow!("délai de réponse dépassé ({} s)", timeout.as_secs()))?
}

/// Sends `request` exactly as given over HTTP/1.1 and returns the whole response.
pub async fn send(svc: &Service, request: &[u8], timeout: Duration) -> Result<Exchange> {
    send_proto(svc, request, timeout, false).await
}

/// Like [`send`], but when `allow_h2` is set and the service is TLS, offers
/// ALPN `h2` and speaks HTTP/2 upstream if the server selects it (otherwise it
/// stays on HTTP/1.1). The response is returned in the same raw byte form the
/// rest of the pipeline uses, with an `HTTP/2` status line.
pub async fn send_proto(
    svc: &Service,
    request: &[u8],
    timeout: Duration,
    allow_h2: bool,
) -> Result<Exchange> {
    let start = Instant::now();
    let method = http::Msg::new(request).method();

    if svc.secure && allow_h2 {
        let (stream, alpn, peer) = connect_alpn(svc, timeout, &[b"h2", b"http/1.1"]).await?;
        if alpn == b"h2" {
            return h2_exchange(svc, stream, request, timeout, start, peer).await;
        }
        // Server stayed on HTTP/1.1: forward the raw bytes over this connection.
        let mut reader = BufReader::new(stream);
        reader.get_mut().write_all(request).await?;
        reader.get_mut().flush().await?;
        let response = read_http1_response(&mut reader, &method, timeout).await?;
        return Ok(Exchange {
            response,
            elapsed_ms: start.elapsed().as_millis() as u64,
            remote_ip: peer.map(|p| p.ip().to_string()),
        });
    }

    let (stream, peer) = connect(svc, timeout).await?;
    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(request).await?;
    reader.get_mut().flush().await?;
    let response = read_http1_response(&mut reader, &method, timeout).await?;
    Ok(Exchange {
        response,
        elapsed_ms: start.elapsed().as_millis() as u64,
        remote_ip: peer.map(|p| p.ip().to_string()),
    })
}

/// Performs one request/response over HTTP/2 on an already-negotiated stream.
async fn h2_exchange(
    svc: &Service,
    stream: Box<dyn Stream>,
    request: &[u8],
    timeout: Duration,
    start: Instant,
    peer: Option<SocketAddr>,
) -> Result<Exchange> {
    let (mut send, conn): (h2::client::SendRequest<bytes::Bytes>, _) =
        tokio::time::timeout(timeout, h2::client::handshake(stream))
            .await
            .map_err(|_| anyhow!("délai pendant la poignée de main HTTP/2"))??;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let out = async {
        let (req, body) = build_h2_request(request, svc)?;
        let eos = body.is_empty();
        let (rf, mut ss) = send.send_request(req, eos)?;
        if !eos {
            ss.send_data(bytes::Bytes::from(body), true)?;
        }
        collect_h2(rf, timeout).await
    }
    .await;
    conn_task.abort();
    Ok(Exchange {
        response: out?,
        elapsed_ms: start.elapsed().as_millis() as u64,
        remote_ip: peer.map(|p| p.ip().to_string()),
    })
}

/// Turns a raw HTTP/1.x request into an `http::Request` plus its body bytes.
fn build_h2_request(raw: &[u8], svc: &Service) -> Result<(::http::Request<()>, Vec<u8>)> {
    let m = http::Msg::new(raw);
    let method = m.method();
    let path = m.path();
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let default_port = if svc.secure { 443 } else { 80 };
    let authority = m.header("host").unwrap_or_else(|| {
        if svc.port == default_port {
            svc.host.clone()
        } else {
            format!("{}:{}", svc.host, svc.port)
        }
    });
    let scheme = if svc.secure { "https" } else { "http" };
    let uri = format!("{scheme}://{authority}{path}");
    let mut b = ::http::Request::builder().method(method.as_str()).uri(&uri);
    for (k, v) in m.headers() {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "transfer-encoding"
                | "content-length"
                | "te"
        ) {
            continue;
        }
        b = b.header(k.as_str(), v.as_str());
    }
    let req = b
        .body(())
        .map_err(|e| anyhow!("requête HTTP/2 invalide : {e}"))?;
    Ok((req, m.body().to_vec()))
}

/// Reads an HTTP/2 response into the raw byte form the pipeline expects.
async fn collect_h2(rf: h2::client::ResponseFuture, timeout: Duration) -> Result<Vec<u8>> {
    let resp = tokio::time::timeout(timeout, rf)
        .await
        .map_err(|_| anyhow!("délai de réponse HTTP/2 dépassé"))??;
    let status = resp.status();
    let headers = resp.headers().clone();
    let mut body = resp.into_body();
    let mut data = Vec::new();
    loop {
        match tokio::time::timeout(timeout, body.data()).await {
            Err(_) => return Err(anyhow!("délai de lecture du corps HTTP/2")),
            Ok(None) => break,
            Ok(Some(chunk)) => {
                let chunk = chunk?;
                let _ = body.flow_control().release_capacity(chunk.len());
                data.extend_from_slice(&chunk);
                if data.len() > http::MAX_BODY {
                    break;
                }
            }
        }
    }
    let mut out = format!(
        "HTTP/2 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    )
    .into_bytes();
    for (k, v) in headers.iter() {
        out.extend_from_slice(k.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&data);
    Ok(out)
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

    #[test]
    fn h2_request_built_from_raw() {
        let svc = Service::new("example.com", 443, true);
        let (req, body) =
            build_h2_request(b"POST /p?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi", &svc)
                .unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri().to_string(), "https://example.com/p?x=1");
        // hop-by-hop / derived headers are dropped
        assert!(req.headers().get("content-length").is_none());
        assert!(req.headers().get("connection").is_none());
        assert_eq!(body, b"hi");
    }

    /// Exercises the full HTTP/2 upstream path over an in-memory h2 connection.
    #[tokio::test]
    async fn upstream_h2_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(req) = conn.accept().await {
                let (request, mut respond) = req.unwrap();
                let mut body = request.into_body();
                while let Some(c) = body.data().await {
                    if let Ok(c) = c {
                        let _ = body.flow_control().release_capacity(c.len());
                    }
                }
                let resp = ::http::Response::builder()
                    .status(200)
                    .header("x-test", "1")
                    .body(())
                    .unwrap();
                let mut s = respond.send_response(resp, false).unwrap();
                let _ = s.send_data(bytes::Bytes::from_static(b"salut h2"), true);
            }
        });
        let svc = Service::new("example.com", 443, true);
        let ex = h2_exchange(
            &svc,
            Box::new(client_io),
            b"GET /p?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
            Duration::from_secs(5),
            Instant::now(),
            None,
        )
        .await
        .unwrap();
        let m = http::Msg::new(&ex.response);
        assert_eq!(m.status(), 200);
        assert_eq!(m.first_line(), "HTTP/2 200 OK");
        assert_eq!(m.header("x-test").as_deref(), Some("1"));
        assert_eq!(m.body(), b"salut h2");
    }
}
