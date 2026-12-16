//! Shared application state: history, issues, configuration, intercept queue,
//! and the project file.

use crate::ca::CertificateAuthority;
use crate::http::{self, Msg, Service};
use crate::rules::{self, InterceptRule, MatchReplace};
use crate::scope::Scope;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, oneshot};

/// Bytes serialised as base64 in the project file and the API.
pub mod b64 {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
    pub mod opt {
        use super::*;
        pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(b) => super::serialize(b, s),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            let s: Option<String> = Option::deserialize(d)?;
            s.map(|s| {
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(serde::de::Error::custom)
            })
            .transpose()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    pub time: DateTime<Utc>,
    /// proxy | repeater | scanner | crawler
    pub tool: String,
    pub service: Service,
    #[serde(with = "b64")]
    pub request: Vec<u8>,
    #[serde(with = "b64::opt", default)]
    pub response: Option<Vec<u8>>,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub edited: bool,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub highlight: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Application protocol, e.g. "HTTP/2"; absent means HTTP/1.x.
    #[serde(default)]
    pub protocol: Option<String>,
}

/// One row of the history table (no bodies).
#[derive(Serialize)]
pub struct EntrySummary {
    pub id: u64,
    pub time: DateTime<Utc>,
    pub tool: String,
    pub origin: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub params: bool,
    pub status: u16,
    pub length: usize,
    pub mime: String,
    pub ext: String,
    pub title: String,
    pub elapsed_ms: u64,
    pub ip: Option<String>,
    pub edited: bool,
    pub comment: String,
    pub highlight: Option<String>,
    pub in_scope: bool,
    pub error: Option<String>,
    pub protocol: Option<String>,
}

impl Entry {
    pub fn summary(&self, scope: &Scope) -> EntrySummary {
        let req = Msg::new(&self.request);
        let path = req.path();
        let file = path.split('?').next().unwrap_or("");
        let last = file.rsplit('/').next().unwrap_or("");
        let ext = last
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let (status, length, mime, title) = match &self.response {
            Some(r) => {
                let m = Msg::new(r);
                let mime = m.mime();
                let title = if mime.contains("html") {
                    http::page_title(r)
                } else {
                    String::new()
                };
                (m.status(), r.len(), mime, title)
            }
            None => (0, 0, String::new(), String::new()),
        };
        EntrySummary {
            id: self.id,
            time: self.time,
            tool: self.tool.clone(),
            origin: self.service.origin(),
            host: self.service.host.clone(),
            method: req.method(),
            params: !http::params(&self.request)
                .iter()
                .all(|(l, _, _)| l == "cookie"),
            in_scope: scope.in_scope(&self.service, &path),
            path,
            status,
            length,
            mime,
            ext,
            title,
            elapsed_ms: self.elapsed_ms,
            ip: self.remote_ip.clone(),
            edited: self.edited,
            comment: self.comment.clone(),
            highlight: self.highlight.clone(),
            error: self.error.clone(),
            protocol: self.protocol.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Information,
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Issue {
    pub id: u64,
    pub time: DateTime<Utc>,
    pub name: String,
    pub severity: Severity,
    /// Certain | Firm | Tentative
    pub confidence: String,
    pub origin: String,
    pub path: String,
    #[serde(default)]
    pub parameter: Option<String>,
    pub detail: String,
    #[serde(default)]
    pub evidence: Option<String>,
    pub background: String,
    pub remediation: String,
    /// passive | active
    pub kind: String,
    /// History entry holding the request/response that shows it.
    pub entry: Option<u64>,
    #[serde(default)]
    pub cwe: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub scope: Scope,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub request_rules: Vec<InterceptRule>,
    pub response_rules: Vec<InterceptRule>,
    pub match_replace: Vec<MatchReplace>,
    /// Hosts (regex) tunnelled without TLS interception.
    pub tls_passthrough: Vec<String>,
    pub passive_scan: bool,
    /// Drop out-of-scope traffic from the history.
    pub history_in_scope_only: bool,
    pub timeout_secs: u64,
    /// Advertise HTTP/2 (ALPN h2) to the browser and intercept it.
    #[serde(default = "default_true")]
    pub http2: bool,
    /// Speak HTTP/2 to the upstream server when it offers it (ALPN h2).
    /// Off by default: HTTP/1.1 preserves byte-for-byte request fidelity.
    #[serde(default)]
    pub upstream_http2: bool,
    /// Strip `Alt-Svc` from responses so clients can't silently switch to
    /// HTTP/3 (QUIC) behind the proxy and escape interception.
    #[serde(default = "default_true")]
    pub strip_alt_svc: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            scope: Scope::default(),
            intercept_requests: false,
            intercept_responses: false,
            request_rules: rules::default_request_rules(),
            response_rules: rules::default_response_rules(),
            match_replace: rules::default_match_replace(),
            tls_passthrough: vec![],
            passive_scan: true,
            history_in_scope_only: false,
            timeout_secs: 30,
            http2: true,
            upstream_http2: false,
            strip_alt_svc: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterTab {
    pub id: u64,
    pub name: String,
    pub service: Service,
    #[serde(with = "b64")]
    pub request: Vec<u8>,
    #[serde(with = "b64::opt", default)]
    pub response: Option<Vec<u8>>,
    #[serde(default)]
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComparerItem {
    pub id: u64,
    pub label: String,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

/// What the user decided for an intercepted message.
pub enum Decision {
    Forward {
        raw: Vec<u8>,
        edited: bool,
        intercept_response: bool,
    },
    Drop,
}

pub struct Pending {
    pub id: u64,
    /// request | response
    pub kind: &'static str,
    pub service: Service,
    pub raw: Vec<u8>,
    pub request_line: String,
    pub reply: oneshot::Sender<Decision>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Project {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub issues: Vec<Issue>,
    #[serde(default)]
    pub config: Option<Config>,
    #[serde(default)]
    pub repeater: Vec<RepeaterTab>,
    #[serde(default)]
    pub comparer: Vec<ComparerItem>,
    #[serde(default)]
    pub extensions: Vec<crate::extensions::Extension>,
    #[serde(default)]
    pub collab: Option<crate::collaborator::CollabConfig>,
}

pub struct App {
    pub ca: CertificateAuthority,
    pub data_dir: PathBuf,
    pub config: RwLock<Config>,
    pub entries: RwLock<Vec<Entry>>,
    pub issues: RwLock<Vec<Issue>>,
    pub repeater: RwLock<Vec<RepeaterTab>>,
    pub comparer: RwLock<Vec<ComparerItem>>,
    pub pending: Mutex<Vec<Pending>>,
    pub scans: RwLock<HashMap<u64, crate::scanner::ScanStatus>>,
    pub attacks: RwLock<HashMap<u64, crate::intruder::Attack>>,
    pub captures: RwLock<HashMap<u64, crate::sequencer::CaptureStatus>>,
    pub collab: Arc<crate::collaborator::Collaborator>,
    pub extensions: RwLock<Vec<crate::extensions::Extension>>,
    pub events: broadcast::Sender<String>,
    pub api_token: String,
    pub project_path: RwLock<Option<PathBuf>>,
    ids: AtomicU64,
}

impl App {
    pub fn new(ca: CertificateAuthority, data_dir: PathBuf, api_token: String) -> Arc<App> {
        let (tx, _) = broadcast::channel(4096);
        let app = Arc::new(App {
            ca,
            data_dir,
            config: RwLock::new(Config::default()),
            entries: RwLock::new(Vec::new()),
            issues: RwLock::new(Vec::new()),
            repeater: RwLock::new(Vec::new()),
            comparer: RwLock::new(Vec::new()),
            pending: Mutex::new(Vec::new()),
            scans: RwLock::new(HashMap::new()),
            attacks: RwLock::new(HashMap::new()),
            captures: RwLock::new(HashMap::new()),
            collab: Arc::new(crate::collaborator::Collaborator::new()),
            extensions: RwLock::new(Vec::new()),
            events: tx,
            api_token,
            project_path: RwLock::new(None),
            ids: AtomicU64::new(1),
        });
        app.collab.set_events(app.events.clone());
        app
    }

    pub fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends a live event to the UI (`{"type":..., ...}`).
    pub fn emit(&self, kind: &str, data: serde_json::Value) {
        let mut v = data;
        if let serde_json::Value::Object(ref mut m) = v {
            m.insert("type".into(), kind.into());
        }
        let _ = self.events.send(v.to_string());
    }

    /// Records a request/response pair in the history and runs the passive checks.
    pub fn record(self: &Arc<Self>, mut e: Entry) -> u64 {
        e.id = self.next_id();
        let id = e.id;
        let (passive, keep, summary) = {
            let cfg = self.config.read().unwrap();
            let path = Msg::new(&e.request).path();
            let keep = !cfg.history_in_scope_only || cfg.scope.in_scope(&e.service, &path);
            let passive = cfg.passive_scan
                && cfg.scope.in_scope_or_empty(&e.service, &path)
                && e.response.is_some();
            (passive, keep, e.summary(&cfg.scope))
        };
        if !keep {
            return id;
        }
        if passive {
            let found = crate::scanner::passive::check(&e);
            for issue in found {
                self.add_issue(issue, Some(id));
            }
            let exts = self.extensions.read().unwrap().clone();
            if exts.iter().any(|x| x.enabled) {
                for issue in crate::extensions::run_passive(&exts, &e) {
                    self.add_issue(issue, Some(id));
                }
            }
        }
        self.entries.write().unwrap().push(e);
        self.emit("entry", serde_json::to_value(summary).unwrap_or_default());
        id
    }

    /// Adds an issue unless the same one is already known (same name, origin, path, parameter).
    pub fn add_issue(&self, mut issue: Issue, entry: Option<u64>) {
        let mut issues = self.issues.write().unwrap();
        let path_key = issue.path.split('?').next().unwrap_or("").to_string();
        if issues.iter().any(|i| {
            i.name == issue.name
                && i.origin == issue.origin
                && i.parameter == issue.parameter
                && (i.path.split('?').next().unwrap_or("") == path_key
                    || issue.kind == "passive" && is_site_wide(&issue.name))
        }) {
            return;
        }
        issue.id = self.next_id();
        if issue.entry.is_none() {
            issue.entry = entry;
        }
        self.emit("issue", serde_json::to_value(&issue).unwrap_or_default());
        issues.push(issue);
    }

    pub fn entry(&self, id: u64) -> Option<Entry> {
        self.entries
            .read()
            .unwrap()
            .iter()
            .find(|e| e.id == id)
            .cloned()
    }

    // ---- project ----

    pub fn to_project(&self) -> Project {
        Project {
            version: 1,
            entries: self.entries.read().unwrap().clone(),
            issues: self.issues.read().unwrap().clone(),
            config: Some(self.config.read().unwrap().clone()),
            repeater: self.repeater.read().unwrap().clone(),
            comparer: self.comparer.read().unwrap().clone(),
            extensions: self.extensions.read().unwrap().clone(),
            collab: Some(self.collab.config.read().unwrap().clone()),
        }
    }

    pub fn save_project(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let p = self.to_project();
        let tmp = path.with_extension("tmp");
        let f = std::fs::File::create(&tmp)?;
        serde_json::to_writer(std::io::BufWriter::new(f), &p)?;
        std::fs::rename(&tmp, path)?;
        *self.project_path.write().unwrap() = Some(path.to_path_buf());
        Ok(())
    }

    pub fn load_project(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let f = std::fs::File::open(path)?;
        let p: Project = serde_json::from_reader(std::io::BufReader::new(f))?;
        let max = p
            .entries
            .iter()
            .map(|e| e.id)
            .chain(p.issues.iter().map(|i| i.id))
            .chain(p.repeater.iter().map(|r| r.id))
            .chain(p.comparer.iter().map(|c| c.id))
            .max()
            .unwrap_or(0);
        self.ids.fetch_max(max + 1, Ordering::Relaxed);
        *self.entries.write().unwrap() = p.entries;
        *self.issues.write().unwrap() = p.issues;
        if let Some(c) = p.config {
            // never restore an armed intercept: it would hold the browser on start
            *self.config.write().unwrap() = Config {
                intercept_requests: false,
                intercept_responses: false,
                ..c
            };
        }
        *self.repeater.write().unwrap() = p.repeater;
        *self.comparer.write().unwrap() = p.comparer;
        *self.extensions.write().unwrap() = p.extensions;
        if let Some(c) = p.collab {
            // never auto-start the OOB servers on load
            *self.collab.config.write().unwrap() = crate::collaborator::CollabConfig {
                enabled: false,
                ..c
            };
        }
        *self.project_path.write().unwrap() = Some(path.to_path_buf());
        self.emit("reload", serde_json::json!({}));
        Ok(())
    }
}

/// Header-level findings that are reported once per site rather than per path.
fn is_site_wide(name: &str) -> bool {
    name.starts_with("En-tête")
        || name.starts_with("Divulgation de version")
        || name.starts_with("HSTS")
}
