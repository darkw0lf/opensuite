//! Scans: crawl a target, then audit what was found with the active checks.
//! The passive checks run on all recorded traffic (see `passive`).

pub mod active;
pub mod passive;

use crate::client;
use crate::http::{self, Msg, Service};
use crate::state::{App, Entry, Issue, Severity};
use futures::StreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Tier {
    Lightweight,
    Fast,
    Balanced,
    Deep,
}

impl Tier {
    /// (crawl depth, max pages, payload depth, concurrency)
    fn limits(self) -> (usize, usize, usize, usize) {
        match self {
            Tier::Lightweight => (1, 25, 1, 2),
            Tier::Fast => (2, 75, 2, 4),
            Tier::Balanced => (3, 200, 3, 4),
            Tier::Deep => (6, 1000, 4, 6),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ScanRequest {
    pub url: String,
    #[serde(default = "balanced")]
    pub tier: Tier,
    #[serde(default = "yes")]
    pub crawl: bool,
    #[serde(default = "yes")]
    pub audit: bool,
    #[serde(default)]
    pub cookies: bool,
    /// Extra headers sent with every request (e.g. a session cookie).
    #[serde(default)]
    pub headers: Vec<String>,
}

fn balanced() -> Tier {
    Tier::Balanced
}
fn yes() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct ScanStatus {
    pub id: u64,
    pub target: String,
    pub tier: Tier,
    /// crawling | auditing | finished | cancelled | failed
    pub state: String,
    pub crawled: usize,
    pub to_audit: usize,
    pub audited: usize,
    pub requests: usize,
    pub started: chrono::DateTime<chrono::Utc>,
    pub message: String,
    #[serde(skip)]
    pub cancel: Arc<AtomicBool>,
}

fn update(app: &App, id: u64, f: impl FnOnce(&mut ScanStatus)) {
    if let Some(s) = app.scans.write().unwrap().get_mut(&id) {
        f(s);
    }
    let v = app
        .scans
        .read()
        .unwrap()
        .get(&id)
        .map(|s| serde_json::to_value(s).unwrap_or_default());
    if let Some(v) = v {
        app.emit("scan", v);
    }
}

fn cancelled(app: &App, id: u64) -> bool {
    app.scans
        .read()
        .unwrap()
        .get(&id)
        .map(|s| s.cancel.load(Ordering::Relaxed))
        .unwrap_or(true)
}

/// Starts a scan in the background and returns its id.
pub fn start(app: Arc<App>, req: ScanRequest) -> anyhow::Result<u64> {
    let (svc, _) = Service::from_url(&req.url)?;
    let id = app.next_id();
    app.scans.write().unwrap().insert(
        id,
        ScanStatus {
            id,
            target: req.url.clone(),
            tier: req.tier,
            state: if req.crawl {
                "crawling".into()
            } else {
                "auditing".into()
            },
            crawled: 0,
            to_audit: 0,
            audited: 0,
            requests: 0,
            started: chrono::Utc::now(),
            message: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        },
    );
    tokio::spawn(async move {
        let r = run(app.clone(), id, svc, req).await;
        update(&app, id, |s| match r {
            Ok(()) if s.cancel.load(Ordering::Relaxed) => s.state = "cancelled".into(),
            Ok(()) => s.state = "finished".into(),
            Err(e) => {
                s.state = "failed".into();
                s.message = format!("{e:#}");
            }
        });
    });
    Ok(id)
}

/// Builds a GET request for a URL, with the scan's extra headers.
fn get_request(svc: &Service, path: &str, extra: &[String]) -> Vec<u8> {
    let default = if svc.secure { 443 } else { 80 };
    let host = if svc.port == default {
        svc.host.clone()
    } else {
        format!("{}:{}", svc.host, svc.port)
    };
    let mut s = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) OpenSuite-rs\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: close\r\n"
    );
    for h in extra {
        if h.contains(':') {
            s.push_str(h.trim());
            s.push_str("\r\n");
        }
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// A form found in a page, turned into a request.
fn form_request(
    svc: &Service,
    page_path: &str,
    form: &str,
    extra: &[String],
) -> Option<(Service, Vec<u8>)> {
    let attr = |tag: &str, name: &str| -> Option<String> {
        Regex::new(&format!(
            r#"(?is)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#
        ))
        .ok()?
        .captures(tag)
        .map(|c| {
            c.get(1)
                .or(c.get(2))
                .or(c.get(3))
                .map(|m| crate::decoder::html_decode(m.as_str()))
                .unwrap_or_default()
        })
    };
    let open_end = form.find('>')?;
    let open = &form[..open_end];
    let method = attr(open, "method")
        .unwrap_or_else(|| "get".into())
        .to_ascii_uppercase();
    let action = attr(open, "action").unwrap_or_default();
    let base = url::Url::parse(&format!("{}{}", svc.origin(), page_path)).ok()?;
    let target = base.join(&action).ok()?;
    let (tsvc, mut tpath) = Service::from_url(target.as_str()).ok()?;
    if tsvc != *svc {
        return None;
    }
    let mut fields: Vec<(String, String)> = Vec::new();
    let input = Regex::new(r"(?is)<(input|textarea|select)\b[^>]*>").unwrap();
    for m in input.find_iter(form) {
        let tag = m.as_str();
        let Some(name) = attr(tag, "name") else {
            continue;
        };
        let ty = attr(tag, "type").unwrap_or_default().to_ascii_lowercase();
        if ty == "submit" || ty == "button" || ty == "file" || ty == "image" {
            continue;
        }
        let value = attr(tag, "value")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| match ty.as_str() {
                "email" => "test@example.com".into(),
                "number" => "1".into(),
                "password" => "Test1234!".into(),
                _ => "test".into(),
            });
        fields.push((name, value));
    }
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter())
        .finish();
    if method == "POST" {
        let mut raw = get_request(&tsvc, &tpath, extra);
        raw = http::latin1(&raw).replacen("GET ", "POST ", 1).into_bytes();
        raw = http::set_header(
            &raw,
            "Content-Type",
            Some("application/x-www-form-urlencoded"),
        );
        let mut out = raw;
        out.extend_from_slice(encoded.as_bytes());
        Some((tsvc, http::fix_content_length(&out)))
    } else {
        tpath = tpath.split('?').next().unwrap_or("").to_string();
        if !encoded.is_empty() {
            tpath = format!("{tpath}?{encoded}");
        }
        Some((tsvc.clone(), get_request(&tsvc, &tpath, extra)))
    }
}

/// Links (href, src, action-less) in a page, resolved against it.
pub fn links(base: &str, html: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)\b(?:href|src)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))"#).unwrap();
    let Ok(base) = url::Url::parse(base) else {
        return vec![];
    };
    let mut out = Vec::new();
    for c in re.captures_iter(html) {
        let v = c
            .get(1)
            .or(c.get(2))
            .or(c.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        let v = crate::decoder::html_decode(v.trim());
        if v.starts_with('#')
            || v.starts_with("javascript:")
            || v.starts_with("mailto:")
            || v.starts_with("data:")
            || v.starts_with("tel:")
        {
            continue;
        }
        if let Ok(mut u) = base.join(&v) {
            u.set_fragment(None);
            out.push(u.to_string());
        }
    }
    out
}

/// A key that treats the same path with the same parameter names as one request.
fn audit_key(raw: &[u8]) -> String {
    let m = Msg::new(raw);
    let path = m.path();
    let file = path.split('?').next().unwrap_or("");
    let mut names: Vec<String> = active::points(raw, false)
        .into_iter()
        .map(|p| p.name)
        .collect();
    names.sort();
    format!("{} {} {}", m.method(), file, names.join(","))
}

async fn run(app: Arc<App>, id: u64, svc: Service, req: ScanRequest) -> anyhow::Result<()> {
    let (max_depth, max_pages, payload_depth, conc) = req.tier.limits();
    let timeout = Duration::from_secs(app.config.read().unwrap().timeout_secs);
    let (_, start_path) = Service::from_url(&req.url)?;
    let logout = Regex::new(r"(?i)log-?out|sign-?out|d[ée]connexion|disconnect|/exit").unwrap();
    let form_re = Regex::new(r"(?is)<form\b.*?</form>").unwrap();
    let static_ext = Regex::new(
        r"(?i)\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|webp|avif)(\?|$)",
    )
    .unwrap();

    // in scope: the configured scope, or the start origin when no scope is set
    let in_scope = {
        let app = app.clone();
        let origin = svc.clone();
        move |s: &Service, path: &str| {
            let c = app.config.read().unwrap();
            if c.scope.is_empty() {
                *s == origin
            } else {
                c.scope.in_scope(s, path)
            }
        }
    };

    let mut to_audit: Vec<(Service, Vec<u8>)> = Vec::new();
    let mut audit_seen: HashSet<String> = HashSet::new();
    let mut push_audit = |s: Service, raw: Vec<u8>, list: &mut Vec<(Service, Vec<u8>)>| {
        if !active::points(&raw, req.cookies).is_empty() && audit_seen.insert(audit_key(&raw)) {
            list.push((s, raw));
        }
    };

    let start_raw = get_request(
        &svc,
        if start_path.is_empty() {
            "/"
        } else {
            &start_path
        },
        &req.headers,
    );
    push_audit(svc.clone(), start_raw.clone(), &mut to_audit);

    if req.crawl {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((req.url.clone(), 0));
        seen.insert(req.url.clone());
        let mut fetched = 0;
        while !queue.is_empty() && fetched < max_pages && !cancelled(&app, id) {
            let mut batch = Vec::new();
            while batch.len() < conc && !queue.is_empty() {
                batch.push(queue.pop_front().unwrap());
            }
            let results: Vec<_> = futures::stream::iter(batch.into_iter().map(|(u, d)| {
                let headers = req.headers.clone();
                async move {
                    let (s, p) = Service::from_url(&u).ok()?;
                    let raw = get_request(&s, &p, &headers);
                    let r = client::send(&s, &raw, timeout).await;
                    Some((u, d, s, raw, r))
                }
            }))
            .buffer_unordered(conc)
            .collect()
            .await;
            for (u, depth, s, raw, r) in results.into_iter().flatten() {
                fetched += 1;
                update(&app, id, |st| {
                    st.crawled = fetched;
                    st.requests += 1;
                });
                let Ok(x) = r else { continue };
                let resp = x.response.clone();
                app.record(Entry {
                    id: 0,
                    time: chrono::Utc::now(),
                    tool: "crawler".into(),
                    service: s.clone(),
                    request: raw.clone(),
                    response: Some(x.response),
                    elapsed_ms: x.elapsed_ms,
                    remote_ip: x.remote_ip,
                    edited: false,
                    comment: String::new(),
                    highlight: None,
                    error: None,
                    protocol: None,
                });
                push_audit(s.clone(), raw, &mut to_audit);
                let m = Msg::new(&resp);
                // follow redirects as links
                let mut found = Vec::new();
                if let Some(loc) = m.header("location") {
                    if let Ok(b) = url::Url::parse(&u) {
                        if let Ok(j) = b.join(&loc) {
                            found.push(j.to_string());
                        }
                    }
                }
                if m.mime().contains("html") {
                    let body = String::from_utf8_lossy(&http::decoded_body(&resp)).to_string();
                    found.extend(links(&u, &body));
                    let page_path = Service::from_url(&u).map(|(_, p)| p).unwrap_or_default();
                    for f in form_re.find_iter(&body) {
                        if let Some((fs, fr)) =
                            form_request(&s, &page_path, f.as_str(), &req.headers)
                        {
                            let fpath = Msg::new(&fr).path();
                            if in_scope(&fs, &fpath) && !logout.is_match(&fpath) {
                                push_audit(fs, fr, &mut to_audit);
                            }
                        }
                    }
                }
                if depth + 1 > max_depth {
                    continue;
                }
                for l in found {
                    let Ok((ls, lp)) = Service::from_url(&l) else {
                        continue;
                    };
                    if !in_scope(&ls, &lp) || logout.is_match(&lp) || static_ext.is_match(&lp) {
                        continue;
                    }
                    if seen.insert(l.clone()) && seen.len() <= max_pages * 4 {
                        queue.push_back((l, depth + 1));
                    }
                }
            }
        }
    }

    if !req.audit || cancelled(&app, id) {
        return Ok(());
    }
    let total = to_audit.len();
    update(&app, id, |s| {
        s.state = "auditing".into();
        s.to_audit = total;
    });
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    futures::stream::iter(to_audit.into_iter().map(|(s, raw)| {
        let app = app.clone();
        let done = done.clone();
        let cookies = req.cookies;
        async move {
            if cancelled(&app, id) {
                return;
            }
            let a = active::Auditor {
                app: app.clone(),
                scan_id: Some(id),
                svc: s,
                timeout,
                depth: payload_depth,
            };
            a.audit(&raw, cookies).await;
            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
            update(&app, id, |st| st.audited = n);
        }
    }))
    .buffer_unordered(conc.min(3))
    .collect::<Vec<_>>()
    .await;
    Ok(())
}

/// Watches the Collaborator for out-of-band callbacks and turns any that match a
/// planted probe into an issue. Runs for the life of the process (UI mode) or
/// for the duration of a headless scan plus a grace period.
pub fn spawn_oob_correlator(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last: u64 = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(800)).await;
            let news: Vec<_> = {
                let its = app.collab.interactions.read().unwrap();
                its.iter().filter(|i| i.id > last).cloned().collect()
            };
            if let Some(m) = news.iter().map(|i| i.id).max() {
                last = m;
            }
            for it in news {
                let probe = app.collab.probes.write().unwrap().remove(&it.token);
                let Some(pr) = probe else { continue };
                let kind = if it.kind == "dns" { "DNS" } else { "HTTP" };
                app.add_issue(
                    Issue {
                        id: 0,
                        time: chrono::Utc::now(),
                        name: "Interaction hors-bande (SSRF / injection aveugle)".into(),
                        severity: Severity::High,
                        confidence: "Firm".into(),
                        origin: pr.origin,
                        path: pr.path,
                        parameter: Some(pr.vector.clone()),
                        detail: format!(
                            "Une charge contenant l'adresse du Collaborator a été placée dans {}. \
                             Le serveur cible a ensuite déclenché une interaction {kind} sortante vers cette adresse \
                             (depuis {}), ce qui prouve que l'entrée est utilisée pour lancer une requête réseau.",
                            pr.vector, it.source
                        ),
                        evidence: Some(format!("{} — {}", it.kind, it.summary)),
                        background:
                            "Une interaction hors-bande révèle une SSRF ou une injection aveugle : \
                             l'application contacte un hôte fourni par l'attaquant. Cela permet d'atteindre \
                             des services internes, les métadonnées cloud, ou d'exfiltrer des données via DNS."
                                .into(),
                        remediation:
                            "Interdire les requêtes réseau vers des hôtes fournis par l'utilisateur \
                             (liste blanche de domaines/IP), bloquer les plages internes et les adresses \
                             de métadonnées, et désactiver la résolution d'entités externes (XXE)."
                                .into(),
                        kind: "active".into(),
                        entry: None,
                        cwe: Some(918),
                    },
                    None,
                );
            }
        }
    })
}

/// Audits a single request (from the history or the repeater), in the background.
pub fn audit_one(app: Arc<App>, svc: Service, raw: Vec<u8>, tier: Tier) -> u64 {
    let id = app.next_id();
    app.scans.write().unwrap().insert(
        id,
        ScanStatus {
            id,
            target: format!("{}{}", svc.origin(), Msg::new(&raw).path()),
            tier,
            state: "auditing".into(),
            crawled: 0,
            to_audit: 1,
            audited: 0,
            requests: 0,
            started: chrono::Utc::now(),
            message: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        },
    );
    let timeout = Duration::from_secs(app.config.read().unwrap().timeout_secs);
    tokio::spawn(async move {
        let raw = client::to_origin_form(&raw);
        if active::points(&raw, true).is_empty() {
            update(&app, id, |s| {
                s.state = "finished".into();
                s.message = "Aucun point d'injection (paramètre) dans cette requête.".into();
            });
            return;
        }
        let a = active::Auditor {
            app: app.clone(),
            scan_id: Some(id),
            svc,
            timeout,
            depth: tier.limits().2,
        };
        a.audit(&raw, true).await;
        update(&app, id, |s| {
            s.audited = 1;
            s.state = if s.cancel.load(Ordering::Relaxed) {
                "cancelled".into()
            } else {
                "finished".into()
            };
        });
    });
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_links() {
        let l = links(
            "http://a.com/dir/page",
            r##"<a href="x">x</a><img src='/i.png'><a href="#top">t</a><a href=javascript:void(0)>j</a><a href="http://b.com/">b</a>"##,
        );
        assert_eq!(
            l,
            vec!["http://a.com/dir/x", "http://a.com/i.png", "http://b.com/"]
        );
    }

    #[test]
    fn forms_become_requests() {
        let svc = Service::new("a.com", 80, false);
        let form = r#"<form method="post" action="/login"><input name="user"><input type="password" name="pw"><input type=submit value=Go></form>"#;
        let (_, raw) = form_request(&svc, "/", form, &[]).unwrap();
        let m = Msg::new(&raw);
        assert_eq!(m.method(), "POST");
        assert_eq!(m.path(), "/login");
        assert_eq!(m.body(), b"user=test&pw=Test1234%21");
        let form = r#"<form action="search"><input name="q" value="x"></form>"#;
        let (_, raw) = form_request(&svc, "/a/b", form, &[]).unwrap();
        assert_eq!(Msg::new(&raw).path(), "/a/search?q=x");
    }
}
