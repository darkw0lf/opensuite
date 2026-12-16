//! Race: concurrency / race-condition testing.
//!
//! Three modes. **Parallel** simply fires every request at once. **Last-byte
//! sync** opens all HTTP/1.1 connections, sends all but the final byte of each
//! request, then releases the last byte of every request together through a
//! barrier. **Single-packet** is the HTTP/2 version (Kettle's single-packet
//! attack): every request rides one h2 connection, each is sent complete except
//! its final frame, and all the final frames are then released together and
//! coalesced into a single TCP segment, so the server receives them with
//! essentially no jitter between them — tighter than anything HTTP/1.1 allows.

use crate::client;
use crate::http::{self, Msg, Service};
use anyhow::{anyhow, bail};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Barrier, Notify};

#[derive(Clone, Debug, Deserialize)]
pub struct Item {
    pub service: Service,
    /// Raw request, base64.
    pub request: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Parallel,
    LastByte,
    SinglePacket,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RaceRequest {
    pub items: Vec<Item>,
    #[serde(default = "lastbyte")]
    pub mode: Mode,
    #[serde(default = "yes")]
    pub fix_content_length: bool,
}
fn lastbyte() -> Mode {
    Mode::LastByte
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
pub struct RaceResult {
    pub index: usize,
    pub status: u16,
    pub status_line: String,
    pub length: usize,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    /// Base64 of the full response (empty on error).
    pub response: String,
}

fn decode(items: &[Item], fix: bool) -> anyhow::Result<Vec<(Service, Vec<u8>)>> {
    use base64::Engine;
    if items.is_empty() {
        anyhow::bail!("aucune requête");
    }
    if items.len() > 256 {
        anyhow::bail!("trop de requêtes (max 256)");
    }
    items
        .iter()
        .map(|it| {
            let mut raw = base64::engine::general_purpose::STANDARD
                .decode(&it.request)
                .map_err(|e| anyhow!("base64 : {e}"))?;
            raw = http::normalise_head(&raw);
            if fix {
                raw = http::fix_content_length(&raw);
            }
            Ok((it.service.clone(), raw))
        })
        .collect()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

async fn read_response(
    stream: Box<dyn client::Stream>,
    method: &str,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let resp = tokio::time::timeout(timeout, async {
        loop {
            match http::read_message(&mut reader, Some(method)).await? {
                Some(r)
                    if (100..200).contains(&Msg::new(&r).status())
                        && Msg::new(&r).status() != 101 =>
                {
                    continue
                }
                Some(r) => return Ok::<_, anyhow::Error>(r),
                None => return Err(anyhow!("connexion fermée sans réponse")),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("délai de réponse dépassé"))??;
    Ok(resp)
}

pub async fn run(req: RaceRequest, timeout: Duration) -> anyhow::Result<Vec<RaceResult>> {
    let items = decode(&req.items, req.fix_content_length)?;
    match req.mode {
        Mode::Parallel => run_parallel(items, timeout).await,
        Mode::LastByte => run_last_byte(items, timeout).await,
        Mode::SinglePacket => run_single_packet(items, timeout).await,
    }
}

async fn run_parallel(
    items: Vec<(Service, Vec<u8>)>,
    timeout: Duration,
) -> anyhow::Result<Vec<RaceResult>> {
    let futs = items
        .into_iter()
        .enumerate()
        .map(|(index, (svc, raw))| async move {
            let start = Instant::now();
            let out = async {
                let (mut stream, _) = client::connect(&svc, timeout).await?;
                stream.write_all(&raw).await?;
                stream.flush().await?;
                read_response(stream, &Msg::new(&raw).method(), timeout).await
            }
            .await;
            finish(index, out, start)
        });
    Ok(futures::future::join_all(futs).await)
}

async fn run_last_byte(
    items: Vec<(Service, Vec<u8>)>,
    timeout: Duration,
) -> anyhow::Result<Vec<RaceResult>> {
    // Phase 1: connect and send everything but the last byte.
    let primed = futures::future::join_all(items.into_iter().enumerate().map(
        |(index, (svc, raw))| async move {
            let r = async {
                if raw.len() < 2 {
                    anyhow::bail!("requête trop courte");
                }
                let (mut stream, _) = client::connect(&svc, timeout).await?;
                stream.write_all(&raw[..raw.len() - 1]).await?;
                stream.flush().await?;
                Ok::<_, anyhow::Error>((stream, raw))
            }
            .await;
            (index, r)
        },
    ))
    .await;

    let ready = primed.iter().filter(|(_, r)| r.is_ok()).count().max(1);
    let barrier = Arc::new(Barrier::new(ready));

    // Phase 2: release the final byte of every ready connection together.
    let futs = primed.into_iter().map(|(index, r)| {
        let barrier = barrier.clone();
        async move {
            match r {
                Err(e) => RaceResult {
                    index,
                    status: 0,
                    status_line: String::new(),
                    length: 0,
                    elapsed_ms: 0,
                    error: Some(format!("{e:#}")),
                    response: String::new(),
                },
                Ok((mut stream, raw)) => {
                    barrier.wait().await;
                    let start = Instant::now();
                    let out = async {
                        stream.write_all(&raw[raw.len() - 1..]).await?;
                        stream.flush().await?;
                        read_response(stream, &Msg::new(&raw).method(), timeout).await
                    }
                    .await;
                    finish(index, out, start)
                }
            }
        }
    });
    Ok(futures::future::join_all(futs).await)
}

// ---------------------------------------------------------------------------
// Single-packet attack (HTTP/2)
// ---------------------------------------------------------------------------

/// Gate controlling the outbound pump: in `HOLD` the bytes the h2 engine emits
/// are buffered instead of written, so the final frames of every stream can be
/// flushed in one write — one TCP segment — when `release` fires.
const PASS: u8 = 0;
const HOLD: u8 = 1;

struct Gate {
    phase: AtomicU8,
    buf: std::sync::Mutex<Vec<u8>>,
    release: Notify,
}

impl Gate {
    fn new() -> Self {
        Gate {
            phase: AtomicU8::new(PASS),
            buf: std::sync::Mutex::new(Vec::new()),
            release: Notify::new(),
        }
    }
}

/// Forwards what the h2 engine wants to send to the real socket, honouring the
/// gate: pass-through normally, buffered while holding, flushed in one write on
/// release.
async fn pump_out<R, W>(mut from_h2: R, mut to_sock: W, gate: Arc<Gate>)
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        tokio::select! {
            res = from_h2.read(&mut buf) => {
                let n = match res { Ok(0) | Err(_) => break, Ok(n) => n };
                if gate.phase.load(Ordering::SeqCst) == PASS {
                    if to_sock.write_all(&buf[..n]).await.is_err() { break; }
                    let _ = to_sock.flush().await;
                } else {
                    gate.buf.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            }
            _ = gate.release.notified() => {
                let held = std::mem::take(&mut *gate.buf.lock().unwrap());
                if !held.is_empty() {
                    if to_sock.write_all(&held).await.is_err() { break; }
                    let _ = to_sock.flush().await;
                }
                gate.phase.store(PASS, Ordering::SeqCst);
            }
        }
    }
}

/// Turns a raw HTTP/1.x request into an h2 request plus its body bytes.
fn build_h2_request(raw: &[u8], svc: &Service) -> anyhow::Result<(::http::Request<()>, Vec<u8>)> {
    let m = Msg::new(raw);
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
        // hop-by-hop and headers h2 derives or forbids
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

/// Reads an h2 response back into a raw byte form `finish` can parse.
async fn collect_h2(rf: h2::client::ResponseFuture, timeout: Duration) -> anyhow::Result<Vec<u8>> {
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

async fn run_single_packet(
    items: Vec<(Service, Vec<u8>)>,
    timeout: Duration,
) -> anyhow::Result<Vec<RaceResult>> {
    let svc = items[0].0.clone();
    if items.iter().any(|(s, _)| *s != svc) {
        bail!("single-packet : toutes les requêtes doivent viser le même hôte, port et protocole");
    }
    let (stream, alpn, _) = client::connect_alpn(&svc, timeout, &[b"h2"]).await?;
    if svc.secure && alpn != b"h2" {
        bail!("le serveur n'a pas négocié HTTP/2 (ALPN h2) — utilisez le mode last-byte");
    }

    // Insert a gated pump between the h2 engine and the socket.
    let (h2io, myio) = tokio::io::duplex(1 << 20);
    let (sock_r, sock_w) = tokio::io::split(stream);
    let (my_r, my_w) = tokio::io::split(myio);
    let gate = Arc::new(Gate::new());
    let in_task = tokio::spawn(async move {
        let mut sr = sock_r;
        let mut mw = my_w;
        let _ = tokio::io::copy(&mut sr, &mut mw).await;
    });
    let out_task = tokio::spawn(pump_out(my_r, sock_w, gate.clone()));

    let (mut send, conn): (h2::client::SendRequest<Bytes>, _) =
        tokio::time::timeout(timeout, h2::client::handshake(h2io))
            .await
            .map_err(|_| anyhow!("délai pendant la poignée de main HTTP/2"))??;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Prime every stream: headers + all of the body but its last frame.
    let mut pending: Vec<(
        usize,
        h2::client::ResponseFuture,
        h2::SendStream<Bytes>,
        Bytes,
    )> = Vec::new();
    let mut results: Vec<RaceResult> = Vec::new();
    for (index, (_, raw)) in items.iter().enumerate() {
        match prime_h2_stream(&mut send, raw, &svc) {
            Ok((rf, ss, last)) => pending.push((index, rf, ss, last)),
            Err(e) => results.push(finish(index, Err(e), Instant::now())),
        }
    }
    if pending.is_empty() {
        conn_task.abort();
        in_task.abort();
        out_task.abort();
        results.sort_by_key(|r| r.index);
        return Ok(results);
    }

    // Let the primed part reach the server, then hold the socket.
    tokio::time::sleep(Duration::from_millis(100)).await;
    gate.phase.store(HOLD, Ordering::SeqCst);
    let start = Instant::now();
    // Queue every final frame; they accumulate in the gate's buffer.
    for (_, _, ss, last) in pending.iter_mut() {
        ss.reserve_capacity(last.len().max(1));
        let _ = ss.send_data(std::mem::take(last), true);
    }
    // Give the h2 engine a moment to serialise the final frames, then flush
    // them all in one write.
    tokio::time::sleep(Duration::from_millis(40)).await;
    gate.release.notify_one();

    let futs = pending
        .into_iter()
        .map(|(index, rf, _ss, _last)| async move {
            finish(index, collect_h2(rf, timeout).await, start)
        });
    let mut collected = futures::future::join_all(futs).await;
    results.append(&mut collected);
    results.sort_by_key(|r| r.index);

    conn_task.abort();
    in_task.abort();
    out_task.abort();
    Ok(results)
}

#[allow(clippy::type_complexity)]
fn prime_h2_stream(
    send: &mut h2::client::SendRequest<Bytes>,
    raw: &[u8],
    svc: &Service,
) -> anyhow::Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>, Bytes)> {
    let (req, body) = build_h2_request(raw, svc)?;
    let (rf, mut ss) = send.send_request(req, false)?;
    // Send all but the final byte now; keep the last frame to release together.
    if body.len() > 1 {
        ss.reserve_capacity(body.len() - 1);
        ss.send_data(Bytes::copy_from_slice(&body[..body.len() - 1]), false)?;
    }
    let last = if body.is_empty() {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(&body[body.len() - 1..])
    };
    Ok((rf, ss, last))
}

fn finish(index: usize, out: anyhow::Result<Vec<u8>>, start: Instant) -> RaceResult {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match out {
        Ok(resp) => {
            let m = Msg::new(&resp);
            RaceResult {
                index,
                status: m.status(),
                status_line: m.first_line(),
                length: resp.len(),
                elapsed_ms,
                error: None,
                response: b64(&resp),
            }
        }
        Err(e) => RaceResult {
            index,
            status: 0,
            status_line: String::new(),
            length: 0,
            elapsed_ms,
            error: Some(format!("{e:#}")),
            response: String::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn counting_server() -> (
        SocketAddrHelper,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let h = h.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let n = h.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!("req #{n}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (SocketAddrHelper(addr), hits)
    }
    struct SocketAddrHelper(std::net::SocketAddr);

    #[tokio::test]
    async fn last_byte_sync_sends_all() {
        let (addr, _hits) = counting_server().await;
        let svc = Service::new("127.0.0.1", addr.0.port(), false);
        let raw = b64(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let items = vec![
            Item {
                service: svc.clone(),
                request: raw.clone()
            };
            5
        ];
        let res = run(
            RaceRequest {
                items,
                mode: Mode::LastByte,
                fix_content_length: false,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(res.len(), 5);
        assert_eq!(res.iter().filter(|r| r.status == 200).count(), 5);
    }

    #[tokio::test]
    async fn parallel_mode_works() {
        let (addr, _hits) = counting_server().await;
        let svc = Service::new("127.0.0.1", addr.0.port(), false);
        let raw = b64(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let items = vec![
            Item {
                service: svc,
                request: raw
            };
            3
        ];
        let res = run(
            RaceRequest {
                items,
                mode: Mode::Parallel,
                fix_content_length: false,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(res.iter().filter(|r| r.status == 200).count(), 3);
    }

    /// An HTTP/2 (cleartext, prior-knowledge) server recording when each
    /// stream's END_STREAM arrives.
    async fn h2_arrival_server() -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<Instant>>>) {
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let arr = arrivals.clone();
        tokio::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let mut conn = h2::server::handshake(tcp).await.unwrap();
            while let Some(req) = conn.accept().await {
                let (request, mut respond) = req.unwrap();
                let arr = arr.clone();
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    while let Some(chunk) = body.data().await {
                        if let Ok(c) = chunk {
                            let _ = body.flow_control().release_capacity(c.len());
                        }
                    }
                    arr.lock().unwrap().push(Instant::now());
                    let resp = ::http::Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut s) = respond.send_response(resp, false) {
                        let _ = s.send_data(Bytes::from_static(b"ok"), true);
                    }
                });
            }
        });
        (addr, arrivals)
    }

    #[tokio::test]
    async fn single_packet_synchronises_final_frames() {
        let (addr, arrivals) = h2_arrival_server().await;
        let svc = Service::new("127.0.0.1", addr.port(), false);
        // 1-byte body: there is a final DATA frame to withhold and release
        let raw = b64(b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\nZ");
        let items = vec![
            Item {
                service: svc.clone(),
                request: raw
            };
            10
        ];
        let res = run(
            RaceRequest {
                items,
                mode: Mode::SinglePacket,
                fix_content_length: false,
            },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(res.len(), 10);
        assert_eq!(
            res.iter().filter(|r| r.status == 200).count(),
            10,
            "{:?}",
            res.iter()
                .map(|r| (r.status, r.error.clone()))
                .collect::<Vec<_>>()
        );
        // The prime gap is 100 ms; if the final frames were released together the
        // END_STREAM arrivals must cluster far tighter than that.
        let a = arrivals.lock().unwrap().clone();
        assert_eq!(a.len(), 10);
        let spread = a
            .iter()
            .max()
            .unwrap()
            .duration_since(*a.iter().min().unwrap());
        assert!(
            spread < Duration::from_millis(60),
            "arrivées trop étalées : {spread:?}"
        );
    }
}
