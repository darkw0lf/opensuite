//! The intercepting proxy listener.
//!
//! Plain HTTP requests (absolute-form) and CONNECT tunnels are both handled.
//! Inside a tunnel the first byte decides: a TLS ClientHello is terminated with
//! a certificate for the SNI name signed by the suite's CA, anything else is
//! read as plain HTTP. The listener speaks HTTP/1.1 to the browser.

use crate::client::{self, Stream};
use crate::http::{self, Msg, Service};
use crate::rules::{self, RuleCtx};
use crate::state::{App, Decision, Entry, Pending};
use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::LazyConfigAcceptor;

/// Host names that reach the suite's own page (CA certificate download).
pub const SELF_HOSTS: &[&str] = &["opensuite", "opensuite.local"];

pub async fn run(app: Arc<App>, addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("proxy à l'écoute sur {addr}");
    serve_listener(app, listener).await
}

pub async fn serve_listener(app: Arc<App>, listener: TcpListener) -> Result<()> {
    let addr = listener.local_addr()?;
    loop {
        let (sock, peer) = listener.accept().await?;
        let app = app.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(app, sock, addr).await {
                tracing::debug!("client {peer} : {e:#}");
            }
        });
    }
}

async fn handle_client(app: Arc<App>, sock: TcpStream, listen: SocketAddr) -> Result<()> {
    sock.set_nodelay(true).ok();
    let mut reader = BufReader::new(sock);
    let Some(first) = http::read_message(&mut reader, None).await? else {
        return Ok(());
    };
    let m = Msg::new(&first);
    if m.method().eq_ignore_ascii_case("CONNECT") {
        let target = m.target();
        let (host, port) = split_host_port(&target, 443);
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        if !reader.buffer().is_empty() {
            return Err(anyhow!("données inattendues avant la fin du CONNECT"));
        }
        let mut tcp = reader.into_inner();

        // TLS pass-through: tunnel the bytes untouched
        let passthrough = app
            .config
            .read()
            .unwrap()
            .tls_passthrough
            .iter()
            .any(|p| crate::scope::loose_match(p, &host));
        if passthrough {
            let mut up = TcpStream::connect((host.as_str(), port)).await?;
            tokio::io::copy_bidirectional(&mut tcp, &mut up).await.ok();
            return Ok(());
        }

        let mut b = [0u8; 1];
        let n = tcp.peek(&mut b).await?;
        if n == 0 {
            return Ok(());
        }
        if b[0] == 0x16 {
            let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await?;
            let sni = start.client_hello().server_name().map(|s| s.to_string());
            let name = sni.unwrap_or_else(|| host.clone());
            let http2 = app.config.read().unwrap().http2;
            let cfg = app.ca.server_config(&name, http2)?;
            let tls = start.into_stream(cfg).await?;
            let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            let svc = Service::new(name, port, true);
            if is_h2 {
                crate::h2proxy::serve(app, Box::new(tls) as Box<dyn Stream>, svc).await
            } else {
                serve(
                    app,
                    BufReader::new(Box::new(tls) as Box<dyn Stream>),
                    Some(svc),
                    None,
                    listen,
                )
                .await
            }
        } else {
            let svc = Service::new(host, port, false);
            serve(
                app,
                BufReader::new(Box::new(tcp) as Box<dyn Stream>),
                Some(svc),
                None,
                listen,
            )
            .await
        }
    } else {
        let tcp = reader.into_inner();
        // bytes already buffered belong to a pipelined request: rare; we read the first one already
        serve(
            app,
            BufReader::new(Box::new(tcp) as Box<dyn Stream>),
            None,
            Some(first),
            listen,
        )
        .await
    }
}

fn split_host_port(s: &str, default: u16) -> (String, u16) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once(']') {
            let port = p.trim_start_matches(':').parse().unwrap_or(default);
            return (h.to_ascii_lowercase(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_ascii_lowercase(), p.parse().unwrap_or(default)),
        _ => (s.to_ascii_lowercase(), default),
    }
}

/// Works out where a request goes: from the tunnel, an absolute URL, or the Host header.
fn service_for(tunnel: &Option<Service>, raw: &[u8]) -> Result<Service> {
    if let Some(s) = tunnel {
        return Ok(s.clone());
    }
    let m = Msg::new(raw);
    let t = m.target();
    if t.starts_with("http://") || t.starts_with("https://") {
        return Ok(Service::from_url(&t)?.0);
    }
    let host = m
        .header("host")
        .ok_or_else(|| anyhow!("requête sans hôte"))?;
    let (h, p) = split_host_port(&host, 80);
    Ok(Service::new(h, p, false))
}

async fn serve(
    app: Arc<App>,
    mut conn: BufReader<Box<dyn Stream>>,
    tunnel: Option<Service>,
    mut first: Option<Vec<u8>>,
    listen: SocketAddr,
) -> Result<()> {
    loop {
        let raw = match first.take() {
            Some(r) => r,
            None => match http::read_message(&mut conn, None).await? {
                Some(r) => r,
                None => return Ok(()),
            },
        };
        let svc = match service_for(&tunnel, &raw) {
            Ok(s) => s,
            Err(e) => {
                conn.get_mut()
                    .write_all(&simple_response(400, "Bad Request", &e.to_string()))
                    .await?;
                return Ok(());
            }
        };
        let req_close = wants_close(&raw);

        if is_self(&svc, listen) {
            let resp = self_page(&app, &raw);
            conn.get_mut().write_all(&resp).await?;
            if req_close {
                return Ok(());
            }
            continue;
        }

        let upgrade = Msg::new(&raw).header("upgrade").is_some();
        if upgrade {
            return websocket(app, conn, svc, raw).await;
        }

        let resp = exchange(&app, &svc, raw, None).await;
        conn.get_mut().write_all(&resp).await?;
        conn.get_mut().flush().await?;
        if req_close || wants_close(&resp) {
            return Ok(());
        }
    }
}

fn wants_close(raw: &[u8]) -> bool {
    let m = Msg::new(raw);
    let conn = m
        .header("connection")
        .or_else(|| m.header("proxy-connection"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if conn.contains("close") {
        return true;
    }
    m.first_line().contains("HTTP/1.0") && !conn.contains("keep-alive")
}

fn is_self(svc: &Service, listen: SocketAddr) -> bool {
    if SELF_HOSTS.contains(&svc.host.as_str()) {
        return true;
    }
    let local = matches!(svc.host.as_str(), "127.0.0.1" | "localhost" | "::1")
        || svc.host == listen.ip().to_string();
    local && svc.port == listen.port()
}

pub fn simple_response(code: u16, reason: &str, body: &str) -> Vec<u8> {
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>OpenSuite-rs</title><body style=\"font-family:sans-serif\"><h2>{code} {reason}</h2><p>{}</p></body>",
        crate::decoder::html_encode(body)
    );
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
    .into_bytes()
}

fn self_page(app: &App, raw: &[u8]) -> Vec<u8> {
    let path = Msg::new(raw).path();
    match path.as_str() {
        "/cert" | "/cert.der" | "/cert.crt" => {
            let der = app.ca.ca_der();
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=\"opensuite-ca.der\"\r\nContent-Length: {}\r\n\r\n",
                der.len()
            )
            .into_bytes();
            r.extend_from_slice(&der);
            r
        }
        "/cert.pem" => {
            let pem = app.ca.ca_pem();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-pem-file\r\nContent-Disposition: attachment; filename=\"opensuite-ca.pem\"\r\nContent-Length: {}\r\n\r\n{pem}",
                pem.len()
            )
            .into_bytes()
        }
        _ => {
            let html = "<!doctype html><meta charset=utf-8><title>OpenSuite-rs</title>\
                <body style=\"font-family:sans-serif;max-width:40em;margin:3em auto\">\
                <h1>OpenSuite-rs</h1><p>Le proxy fonctionne.</p>\
                <p>Pour intercepter le HTTPS, installez le certificat de la CA dans votre navigateur :</p>\
                <ul><li><a href=\"/cert\">Certificat CA (DER)</a></li><li><a href=\"/cert.pem\">Certificat CA (PEM)</a></li></ul></body>";
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{html}", html.len())
                .into_bytes()
        }
    }
}

/// Removes what only concerns the hop between browser and proxy.
fn prepare_request(raw: &[u8]) -> Vec<u8> {
    let r = client::to_origin_form(raw);
    http::set_header(&r, "Proxy-Connection", None)
}

/// Asks the user about a message and waits for the answer.
async fn hold(
    app: &Arc<App>,
    kind: &'static str,
    svc: &Service,
    raw: Vec<u8>,
    request_line: String,
) -> Decision {
    let (tx, rx) = oneshot::channel();
    let id = app.next_id();
    app.pending.lock().unwrap().push(Pending {
        id,
        kind,
        service: svc.clone(),
        raw: raw.clone(),
        request_line,
        reply: tx,
    });
    app.emit("intercept", serde_json::json!({ "id": id }));
    let d = rx.await.unwrap_or(Decision::Forward {
        raw,
        edited: false,
        intercept_response: false,
    });
    app.pending.lock().unwrap().retain(|p| p.id != id);
    app.emit("intercept", serde_json::json!({ "id": id, "done": true }));
    d
}

/// Runs one request through rules, interception and upstream, records it, and
/// returns what goes back to the browser. `proto` tags the history entry
/// (e.g. "HTTP/2"); `None` means HTTP/1.x.
pub async fn exchange(app: &Arc<App>, svc: &Service, raw: Vec<u8>, proto: Option<&str>) -> Vec<u8> {
    let (mr, exts, intercept_req, timeout, upstream_h2, strip_alt_svc) = {
        let c = app.config.read().unwrap();
        (
            c.match_replace.clone(),
            app.extensions.read().unwrap().clone(),
            c.intercept_requests,
            Duration::from_secs(c.timeout_secs),
            c.upstream_http2,
            c.strip_alt_svc,
        )
    };
    let proto = proto.map(|s| s.to_string());
    let mut request = rules::apply_all(&mr, &prepare_request(&raw), true);
    if exts.iter().any(|e| e.enabled) {
        request = crate::extensions::apply_request(&exts, request);
    }
    let mut intercepted = false;
    let mut edited = false;
    let mut force_resp = false;

    if intercept_req {
        let should = {
            let c = app.config.read().unwrap();
            rules::chain_matches(
                &c.request_rules,
                &RuleCtx {
                    svc,
                    request: &request,
                    response: None,
                    remote_ip: None,
                    scope: &c.scope,
                    intercepted: false,
                    modified: false,
                },
            )
        };
        if should {
            intercepted = true;
            let line = Msg::new(&request).first_line();
            match hold(app, "request", svc, request.clone(), line).await {
                Decision::Forward {
                    raw: r,
                    edited: e,
                    intercept_response,
                } => {
                    edited = e;
                    force_resp = intercept_response;
                    request = if e {
                        http::fix_content_length(&http::normalise_head(&r))
                    } else {
                        r
                    };
                }
                Decision::Drop => {
                    return simple_response(403, "Dropped", "Requête abandonnée dans OpenSuite-rs.")
                }
            }
        }
    }

    let result = client::send_proto(svc, &request, timeout, upstream_h2).await;
    let (mut response, elapsed, ip, error) = match result {
        Ok(x) => (x.response, x.elapsed_ms, x.remote_ip, None),
        Err(e) => {
            let msg = format!("{e:#}");
            let resp = simple_response(502, "Bad Gateway", &format!("OpenSuite-rs : {msg}"));
            app.record(Entry {
                id: 0,
                time: chrono::Utc::now(),
                tool: "proxy".into(),
                service: svc.clone(),
                request,
                response: None,
                elapsed_ms: 0,
                remote_ip: None,
                edited,
                comment: String::new(),
                highlight: None,
                error: Some(msg),
                protocol: proto.clone(),
            });
            return resp;
        }
    };
    if strip_alt_svc {
        // Prevent the client from upgrading to HTTP/3 (QUIC) out of band.
        response = http::set_header(&response, "Alt-Svc", None);
    }
    response = rules::apply_all(&mr, &response, false);
    if exts.iter().any(|e| e.enabled) {
        response = crate::extensions::apply_response(&exts, response);
    }

    let intercept_resp = {
        let c = app.config.read().unwrap();
        force_resp
            || (c.intercept_responses
                && rules::chain_matches(
                    &c.response_rules,
                    &RuleCtx {
                        svc,
                        request: &request,
                        response: Some(&response),
                        remote_ip: ip.as_deref(),
                        scope: &c.scope,
                        intercepted,
                        modified: edited,
                    },
                ))
    };
    if intercept_resp {
        let line = Msg::new(&request).first_line();
        match hold(app, "response", svc, response.clone(), line).await {
            Decision::Forward {
                raw: r, edited: e, ..
            } => {
                if e {
                    response = http::fix_content_length(&http::normalise_head(&r));
                    edited = true;
                } else {
                    response = r;
                }
            }
            Decision::Drop => {
                response = simple_response(403, "Dropped", "Réponse abandonnée dans OpenSuite-rs.");
            }
        }
    }

    app.record(Entry {
        id: 0,
        time: chrono::Utc::now(),
        tool: "proxy".into(),
        service: svc.clone(),
        request,
        response: Some(response.clone()),
        elapsed_ms: elapsed,
        remote_ip: ip,
        edited,
        comment: String::new(),
        highlight: None,
        error,
        protocol: proto,
    });
    response
}

/// Forwards an upgrade request (WebSocket) and, on 101, relays the bytes both ways.
async fn websocket(
    app: Arc<App>,
    mut conn: BufReader<Box<dyn Stream>>,
    svc: Service,
    raw: Vec<u8>,
) -> Result<()> {
    let mr = app.config.read().unwrap().match_replace.clone();
    let request = rules::apply_all(&mr, &prepare_request(&raw), true);
    let (up, ip) = client::connect(&svc, Duration::from_secs(30)).await?;
    let mut up = BufReader::new(up);
    up.get_mut().write_all(&request).await?;
    let resp = http::read_message(&mut up, Some("GET"))
        .await?
        .ok_or_else(|| anyhow!("pas de réponse à l'upgrade"))?;
    conn.get_mut().write_all(&resp).await?;
    let status = Msg::new(&resp).status();
    app.record(Entry {
        id: 0,
        time: chrono::Utc::now(),
        tool: "proxy".into(),
        service: svc,
        request,
        response: Some(resp),
        elapsed_ms: 0,
        remote_ip: ip.map(|p| p.ip().to_string()),
        edited: false,
        comment: if status == 101 {
            "WebSocket (relayé sans inspection)".into()
        } else {
            String::new()
        },
        highlight: None,
        error: None,
        protocol: None,
    });
    if status == 101 {
        tokio::io::copy_bidirectional(&mut conn, &mut up).await.ok();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// A one-shot upstream server answering every request with a fixed body.
    async fn upstream() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut r = BufReader::new(s);
                    while let Ok(Some(req)) = http::read_message(&mut r, None).await {
                        let body = format!("vu:{}", Msg::new(&req).path());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            body.len()
                        );
                        if r.get_mut().write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn proxies_and_records_http() {
        let dir = tempfile::tempdir().unwrap();
        let ca = crate::ca::CertificateAuthority::load_or_create(dir.path()).unwrap();
        let app = App::new(ca, dir.path().to_path_buf(), "t".into());
        // a match-and-replace rule must apply on the way out
        app.config
            .write()
            .unwrap()
            .match_replace
            .push(crate::rules::MatchReplace {
                enabled: true,
                kind: "request first line".into(),
                matching: "/avant".into(),
                replace: "/apres".into(),
                literal: true,
                comment: String::new(),
            });
        let up = upstream().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let paddr = l.local_addr().unwrap();
        tokio::spawn(serve_listener(app.clone(), l));

        let mut c = TcpStream::connect(paddr).await.unwrap();
        let req = format!("GET http://127.0.0.1:{}/avant?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n", up.port(), up.port());
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let m = Msg::new(&out);
        assert_eq!(m.status(), 200);
        assert_eq!(m.body(), b"vu:/apres?x=1");

        let entries = app.entries.read().unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert!(http::latin1(&e.request).starts_with("GET /apres?x=1 HTTP/1.1\r\n"));
        assert!(Msg::new(&e.request).header("proxy-connection").is_none());
        assert_eq!(e.service.port, up.port());
        // passive checks ran on the recorded response
        assert!(!app.issues.read().unwrap().is_empty());
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("a.com:8443", 443), ("a.com".into(), 8443));
        assert_eq!(split_host_port("a.com", 443), ("a.com".into(), 443));
        assert_eq!(split_host_port("[::1]:8080", 80), ("::1".into(), 8080));
    }
}
