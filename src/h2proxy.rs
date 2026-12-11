//! HTTP/2 interception.
//!
//! When a browser negotiates `h2` over the MITM TLS connection, this module
//! terminates the HTTP/2 connection, turns each stream into a raw HTTP/1.1
//! request, and runs it through the very same pipeline as HTTP/1.1 traffic
//! (`proxy::exchange`: match-and-replace, extensions, interception, upstream,
//! history, passive scan). The upstream hop is HTTP/1.1, which virtually every
//! server also accepts; what the browser speaks — and what the tester sees and
//! edits — is HTTP/2.
//!
//! `::http` is the external `http` crate (h2's message types); `crate::http`
//! is this project's own raw-message module.

use crate::client::Stream;
use crate::http::{self, Msg, Service};
use crate::state::App;
use anyhow::Result;
use bytes::Bytes;
use std::sync::Arc;

/// Connection-level headers that must not cross into (or out of) HTTP/2.
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "upgrade"
            | "trailer"
    )
}

/// Serves one HTTP/2 connection coming from the browser.
pub async fn serve(app: Arc<App>, tls: Box<dyn Stream>, svc: Service) -> Result<()> {
    let mut conn = h2::server::handshake(tls).await?;
    while let Some(accepted) = conn.accept().await {
        let (request, respond) = match accepted {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("flux h2 : {e}");
                continue;
            }
        };
        let app = app.clone();
        let svc = svc.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(app, svc, request, respond).await {
                tracing::debug!("h2 stream : {e:#}");
            }
        });
    }
    Ok(())
}

async fn handle_stream(
    app: Arc<App>,
    svc: Service,
    request: ::http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) -> Result<()> {
    let (parts, mut body) = request.into_parts();
    let raw = build_raw_request(&parts, &svc, &mut body).await?;
    let response = crate::proxy::exchange(&app, &svc, raw, Some("HTTP/2")).await;
    send_h2_response(&mut respond, &response)?;
    Ok(())
}

/// Collects an h2 request (head + streamed body) into a raw HTTP/1.1 message.
async fn build_raw_request(
    parts: &::http::request::Parts,
    svc: &Service,
    body: &mut h2::RecvStream,
) -> Result<Vec<u8>> {
    let method = parts.method.as_str();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| {
            let default = if svc.secure { 443 } else { 80 };
            if svc.port == default {
                svc.host.clone()
            } else {
                format!("{}:{}", svc.host, svc.port)
            }
        });

    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in &parts.headers {
        let n = name.as_str();
        if n == "host" || is_hop_by_hop(n) {
            continue;
        }
        if let Ok(v) = value.to_str() {
            head.push_str(&format!("{n}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    let mut raw = head.into_bytes();

    // body (respect HTTP/2 flow control by releasing capacity as we read)
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let n = chunk.len();
        raw.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(n);
        if raw.len() > http::MAX_BODY {
            anyhow::bail!("corps HTTP/2 trop volumineux");
        }
    }
    Ok(http::fix_content_length(&raw))
}

/// Parses raw HTTP/1.1 response bytes and sends them as an HTTP/2 response.
fn send_h2_response(respond: &mut h2::server::SendResponse<Bytes>, raw: &[u8]) -> Result<()> {
    let m = Msg::new(raw);
    let status = m.status().clamp(100, 599);
    let mut builder = ::http::Response::builder()
        .status(::http::StatusCode::from_u16(status).unwrap_or(::http::StatusCode::BAD_GATEWAY));
    if let Some(headers) = builder.headers_mut() {
        for (name, value) in m.headers() {
            let n = name.to_ascii_lowercase();
            if is_hop_by_hop(&n) || n.starts_with(':') {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                ::http::header::HeaderName::from_bytes(n.as_bytes()),
                ::http::header::HeaderValue::from_bytes(value.as_bytes()),
            ) {
                headers.append(hn, hv);
            }
        }
    }
    let resp = builder
        .body(())
        .map_err(|e| anyhow::anyhow!("réponse h2 invalide : {e}"))?;
    let body = m.body().to_vec();
    let mut send = respond.send_response(resp, body.is_empty())?;
    if !body.is_empty() {
        send.send_data(Bytes::from(body), true)?;
    }
    Ok(())
}
