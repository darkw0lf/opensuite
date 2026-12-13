//! Collaborator: an out-of-band interaction server.
//!
//! It generates unique payloads (`<token>.<domain>` or `<domain>/<token>`) to
//! plant in a target; any HTTP request or DNS lookup that reaches this server
//! is logged and correlated back to its token. That catches blind
//! vulnerabilities — SSRF, blind XXE, blind command injection, some SQLi —
//! whose only sign is the target calling out to a host you control.
//!
//! For real out-of-band testing the server must be publicly reachable and,
//! for the subdomain scheme, own a wildcard-DNS domain. Run locally it still
//! works for anything that can reach the bind address.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

/// A payload planted during an active scan, awaiting an out-of-band callback.
/// When an interaction with the matching token arrives, the correlator turns it
/// into an issue.
#[derive(Clone, Debug)]
pub struct Probe {
    pub origin: String,
    pub path: String,
    pub vector: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CollabConfig {
    pub enabled: bool,
    /// Public hostname (wildcard domain) shown in payloads, e.g. `oob.exemple.fr`.
    pub domain: String,
    /// Where the HTTP interaction server listens.
    pub http_bind: String,
    /// Where the DNS interaction server listens (UDP). Empty disables DNS.
    pub dns_bind: String,
    /// IP returned in DNS answers so an HTTP callback can follow a DNS one.
    pub answer_ip: String,
}

impl Default for CollabConfig {
    fn default() -> Self {
        CollabConfig {
            enabled: false,
            domain: String::new(),
            http_bind: "0.0.0.0:8070".into(),
            dns_bind: String::new(),
            answer_ip: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Interaction {
    pub id: u64,
    pub time: chrono::DateTime<chrono::Utc>,
    /// http | dns
    pub kind: &'static str,
    pub token: String,
    pub source: String,
    pub summary: String,
    pub detail: String,
}

pub struct Collaborator {
    pub config: RwLock<CollabConfig>,
    pub interactions: RwLock<Vec<Interaction>>,
    /// token -> probe awaiting an out-of-band callback (SSRF checks).
    pub probes: RwLock<HashMap<String, Probe>>,
    ids: AtomicU64,
    handles: Mutex<Vec<JoinHandle<()>>>,
    /// Broadcast handle so a new interaction can notify the UI.
    events: Mutex<Option<tokio::sync::broadcast::Sender<String>>>,
}

fn rand_token() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand::thread_rng();
    (0..12)
        .map(|_| ALPHABET[r.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

impl Default for Collaborator {
    fn default() -> Self {
        Self::new()
    }
}

impl Collaborator {
    pub fn new() -> Self {
        Collaborator {
            config: RwLock::new(CollabConfig::default()),
            interactions: RwLock::new(Vec::new()),
            probes: RwLock::new(HashMap::new()),
            ids: AtomicU64::new(1),
            handles: Mutex::new(Vec::new()),
            events: Mutex::new(None),
        }
    }

    /// Registers a planted payload so a later callback can be attributed.
    pub fn register_probe(&self, token: String, probe: Probe) {
        // keep the table from growing without bound during a long scan
        let mut probes = self.probes.write().unwrap();
        if probes.len() > 5000 {
            probes.clear();
        }
        probes.insert(token, probe);
    }

    pub fn set_events(&self, tx: tokio::sync::broadcast::Sender<String>) {
        *self.events.lock().unwrap() = Some(tx);
    }

    /// Generates a fresh payload for the user to plant in a target.
    pub fn payload(&self) -> serde_json::Value {
        let token = rand_token();
        let c = self.config.read().unwrap();
        let (http, dns, host) = if c.domain.is_empty() {
            let host = c.http_bind.clone();
            (format!("http://{host}/{token}"), String::new(), host)
        } else {
            let host = format!("{token}.{}", c.domain);
            (format!("http://{host}/"), host.clone(), host)
        };
        serde_json::json!({ "token": token, "http": http, "dns": dns, "host": host })
    }

    fn log(
        &self,
        kind: &'static str,
        token: String,
        source: String,
        summary: String,
        detail: String,
    ) {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let it = Interaction {
            id,
            time: chrono::Utc::now(),
            kind,
            token,
            source,
            summary,
            detail,
        };
        if let Some(tx) = self.events.lock().unwrap().as_ref() {
            let mut v = serde_json::to_value(&it).unwrap_or_default();
            if let serde_json::Value::Object(ref mut m) = v {
                m.insert("type".into(), "collab".into());
            }
            let _ = tx.send(v.to_string());
        }
        self.interactions.write().unwrap().push(it);
    }

    /// Stops any running servers.
    pub fn stop(&self) {
        for h in self.handles.lock().unwrap().drain(..) {
            h.abort();
        }
    }

    /// Restarts the servers from the current config.
    pub fn restart(self: &Arc<Self>) -> anyhow::Result<()> {
        self.stop();
        let c = self.config.read().unwrap().clone();
        if !c.enabled {
            return Ok(());
        }
        let mut handles = self.handles.lock().unwrap();
        let http_addr: SocketAddr = c
            .http_bind
            .parse()
            .map_err(|_| anyhow::anyhow!("adresse HTTP invalide : {}", c.http_bind))?;
        let me = self.clone();
        let domain = c.domain.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = http_server(me, http_addr, domain).await {
                tracing::warn!("serveur HTTP Collaborator : {e:#}");
            }
        }));
        if !c.dns_bind.trim().is_empty() {
            let dns_addr: SocketAddr = c
                .dns_bind
                .parse()
                .map_err(|_| anyhow::anyhow!("adresse DNS invalide : {}", c.dns_bind))?;
            let me = self.clone();
            let domain = c.domain.clone();
            let ip = c.answer_ip.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = dns_server(me, dns_addr, domain, ip).await {
                    tracing::warn!("serveur DNS Collaborator : {e:#}");
                }
            }));
        }
        tracing::info!("Collaborator démarré (HTTP {})", c.http_bind);
        Ok(())
    }
}

/// Pulls a token out of a host or path: leftmost DNS label, or first path segment.
fn token_from(host: &str, path: &str, domain: &str) -> String {
    if !domain.is_empty() {
        if let Some(sub) = host.strip_suffix(&format!(".{domain}")) {
            return sub.rsplit('.').next().unwrap_or(sub).to_string();
        }
    }
    path.trim_start_matches('/')
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_string()
}

async fn http_server(
    collab: Arc<Collaborator>,
    addr: SocketAddr,
    domain: String,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (mut sock, peer) = listener.accept().await?;
        let collab = collab.clone();
        let domain = domain.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let n =
                match tokio::time::timeout(std::time::Duration::from_secs(5), sock.read(&mut buf))
                    .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return,
                };
            let raw = &buf[..n];
            let text = crate::http::latin1(raw);
            let m = crate::http::Msg::new(raw);
            let host = m.header("host").unwrap_or_default();
            let host = host.split(':').next().unwrap_or("").to_string();
            let path = m.path();
            let token = token_from(&host, &path, &domain);
            let summary = format!("{} {} (Host: {host})", m.method(), path);
            collab.log("http", token, peer.ip().to_string(), summary, text);
            let body = "OpenSuite-rs collaborator\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

// --- minimal DNS ---

/// Parses the query name of a DNS packet; returns (name, qtype).
fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    while i < pkt.len() {
        let len = pkt[i] as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression in a question is not expected
        }
        i += 1;
        if i + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[i..i + len]).to_string());
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    Some((labels.join("."), qtype))
}

/// Encodes a domain name into DNS wire labels, terminated by a zero byte.
fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let bytes = label.as_bytes();
        out.push(bytes.len().min(63) as u8);
        out.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    out.push(0);
    out
}

/// Builds an authoritative DNS response. Answers A/ANY with `answer_ip`, SOA
/// with a minimal record for `apex` (so real resolvers can negative-cache and
/// proceed), and anything else with an empty NOERROR — every query is still
/// logged by the caller. A real resolver sending EDNS(0) is tolerated: its OPT
/// record sits in the additional section, which we simply do not echo.
fn build_dns_response(
    query: &[u8],
    qtype: u16,
    apex: &str,
    answer_ip: Option<std::net::Ipv4Addr>,
) -> Vec<u8> {
    // question section ends where the name terminates + 4 bytes (qtype+qclass)
    let mut i = 12;
    while i < query.len() && query[i] != 0 {
        let len = query[i] as usize;
        i += 1 + len;
    }
    let q_end = (i + 5).min(query.len()); // null byte + qtype(2) + qclass(2)
    let mut out = Vec::with_capacity(q_end + 48);
    out.extend_from_slice(&query[..q_end]);
    // header flags: QR=1, AA=1, RD copied, RA=0; truncate counts to this question
    out[2] = 0x84 | (query.get(2).copied().unwrap_or(0) & 0x01);
    out[3] = 0x00;
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // exactly one question
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());

    let mut answers = 0u16;
    match (qtype, answer_ip) {
        // A or ANY: hand back the server's address so an HTTP callback follows
        (1, Some(ip)) | (255, Some(ip)) => {
            out.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
            out.extend_from_slice(&1u16.to_be_bytes()); // type A
            out.extend_from_slice(&1u16.to_be_bytes()); // class IN
            out.extend_from_slice(&30u32.to_be_bytes()); // TTL
            out.extend_from_slice(&4u16.to_be_bytes()); // rdlength
            out.extend_from_slice(&ip.octets());
            answers = 1;
        }
        // SOA: a minimal authority record for the zone apex
        (6, _) if !apex.is_empty() => {
            let mname = encode_name(&format!("ns.{apex}"));
            let rname = encode_name(&format!("hostmaster.{apex}"));
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&mname);
            rdata.extend_from_slice(&rname);
            rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
            rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
            rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
            rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
            rdata.extend_from_slice(&30u32.to_be_bytes()); // minimum
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&6u16.to_be_bytes()); // type SOA
            out.extend_from_slice(&1u16.to_be_bytes()); // class IN
            out.extend_from_slice(&30u32.to_be_bytes()); // TTL
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
            answers = 1;
        }
        _ => {}
    }
    out[6..8].copy_from_slice(&answers.to_be_bytes());
    out
}

async fn dns_server(
    collab: Arc<Collaborator>,
    addr: SocketAddr,
    domain: String,
    answer_ip: String,
) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    let ip: Option<std::net::Ipv4Addr> = answer_ip.parse().ok();
    let mut buf = vec![0u8; 1500];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let pkt = &buf[..n];
        if let Some((name, qtype)) = parse_dns_question(pkt) {
            let token = token_from(&name, "", &domain);
            let qt = match qtype {
                1 => "A",
                2 => "NS",
                5 => "CNAME",
                6 => "SOA",
                16 => "TXT",
                28 => "AAAA",
                255 => "ANY",
                _ => "?",
            };
            collab.log(
                "dns",
                token,
                peer.ip().to_string(),
                format!("{qt} {name}"),
                format!("Requête DNS {qt} pour {name}"),
            );
            let apex = if domain.is_empty() {
                name.clone()
            } else {
                domain.clone()
            };
            let resp = build_dns_response(pkt, qtype, &apex, ip);
            let _ = sock.send_to(&resp, peer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_extraction() {
        assert_eq!(
            token_from("abc123.oob.example", "", "oob.example"),
            "abc123"
        );
        assert_eq!(token_from("", "/abc123/x", ""), "abc123");
        assert_eq!(
            token_from("deep.abc123.oob.example", "", "oob.example"),
            "abc123"
        );
    }

    #[test]
    fn dns_round_trip() {
        // query for a.b: header(12) + 1 'a' + 1 'b' + 0 + qtype + qclass
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[1, b'a', 1, b'b', 0]);
        q.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        let (name, qt) = parse_dns_question(&q).unwrap();
        assert_eq!(name, "a.b");
        assert_eq!(qt, 1);
        let ip = Some("1.2.3.4".parse().unwrap());
        let resp = build_dns_response(&q, 1, "b", ip);
        assert_eq!(resp[0..2], q[0..2]); // id echoed
        assert_eq!(resp[2] & 0x80, 0x80); // QR set
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // one answer
        assert_eq!(&resp[resp.len() - 4..], &[1, 2, 3, 4]);
    }

    #[test]
    fn dns_type_aware() {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[1, b'a', 1, b'b', 0]);
        q.extend_from_slice(&[0, 28, 0, 1]); // AAAA, IN
        let ip = Some("1.2.3.4".parse().unwrap());
        // an AAAA query must not get an A record back
        let resp = build_dns_response(&q, 28, "b", ip);
        assert_eq!(
            u16::from_be_bytes([resp[6], resp[7]]),
            0,
            "pas de A pour une requête AAAA"
        );
        // a SOA query gets a SOA answer even without an answer_ip
        q.truncate(12 + 5);
        q.extend_from_slice(&[0, 6, 0, 1]); // SOA, IN (overwrites qtype/class)
        let soa = build_dns_response(&q, 6, "oob.example", None);
        assert_eq!(u16::from_be_bytes([soa[6], soa[7]]), 1, "une réponse SOA");
    }
}
