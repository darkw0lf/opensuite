//! Race: concurrency / race-condition testing.
//!
//! Two modes. **Parallel** simply fires every request at once. **Last-byte
//! sync** opens all connections, sends all but the final byte of each request,
//! then releases the last byte of every request together through a barrier, so
//! they arrive within the same short window — the HTTP/1.1 way to shrink the
//! gap between requests (an HTTP/2 single-packet variant would be a future
//! addition).

use crate::client;
use crate::http::{self, Msg, Service};
use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::Barrier;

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
}
