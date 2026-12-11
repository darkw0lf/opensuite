//! The local web interface and its JSON API.
//!
//! Bound to loopback. Every API call needs the per-launch token (header
//! `X-Suite-Token`, or `?token=` for the event stream and downloads), and the
//! Host header must be a loopback name: together these stop other web pages
//! from driving the suite through CSRF or DNS rebinding.

use crate::comparer;
use crate::decoder;
use crate::http::{self, Msg, Service};
use crate::scanner::{self, ScanRequest, Tier};
use crate::state::{App, ComparerItem, Config, Decision, Entry, RepeaterTab};
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use futures::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as _;

const INDEX: &str = include_str!("../ui/index.html");

#[derive(Clone)]
pub struct Ctx {
    pub app: Arc<App>,
    pub proxy_addr: SocketAddr,
}

type ApiResult = Result<Response, ApiError>;

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl<E: std::fmt::Display> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(StatusCode::BAD_REQUEST, e.to_string())
    }
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} introuvable"))
}

fn b64e(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn b64d(s: &str) -> Result<Vec<u8>, ApiError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("base64 : {e}")))
}

pub fn router(ctx: Ctx) -> Router {
    let api = Router::new()
        .route("/state", get(state))
        .route("/config", get(get_config).put(put_config))
        .route("/history", get(history).delete(clear_history))
        .route("/history/:id", get(entry).patch(patch_entry))
        .route("/intercept", get(intercept_list).post(intercept_toggle))
        .route("/intercept/:id", post(intercept_decide))
        .route("/repeater/tabs", get(rep_tabs).post(rep_new))
        .route("/repeater/tabs/:id", delete(rep_delete).put(rep_update))
        .route("/repeater/send", post(rep_send))
        .route("/decoder", post(decoder_op))
        .route(
            "/comparer/items",
            get(cmp_items).post(cmp_add).delete(cmp_clear),
        )
        .route("/comparer/items/:id", delete(cmp_delete))
        .route("/comparer/compare", post(cmp_compare))
        .route("/issues", get(issues).delete(clear_issues))
        .route("/issues/:id", delete(delete_issue))
        .route("/scans", get(scans).post(scan_start))
        .route("/scans/audit", post(scan_audit))
        .route("/scans/:id/cancel", post(scan_cancel))
        .route("/intruder/start", post(intruder_start))
        .route("/intruder/attacks", get(intruder_list))
        .route(
            "/intruder/attacks/:id",
            get(intruder_get).delete(intruder_delete),
        )
        .route("/intruder/attacks/:id/cancel", post(intruder_cancel))
        .route("/intruder/attacks/:id/result/:idx", get(intruder_result))
        .route(
            "/intruder/attacks/:id/result/:idx/send",
            post(intruder_send),
        )
        .route("/sequencer/capture", post(seq_capture))
        .route(
            "/sequencer/captures/:id",
            get(seq_capture_get).delete(seq_capture_delete),
        )
        .route("/sequencer/analyze", post(seq_analyze))
        .route("/collab", get(collab_get))
        .route("/collab/config", put(collab_config))
        .route("/collab/payload", post(collab_payload))
        .route(
            "/collab/interactions",
            get(collab_interactions).delete(collab_clear),
        )
        .route("/race", post(race_run))
        .route("/extensions", get(ext_list).post(ext_add))
        .route("/extensions/:id", put(ext_update).delete(ext_delete))
        .route("/extensions/validate", post(ext_validate))
        .route("/extensions/example", get(ext_example))
        .route("/scope/add", post(scope_add))
        .route("/project/save", post(project_save))
        .route("/project/load", post(project_load))
        .route("/project/export", get(project_export))
        .route("/report.html", get(report_html))
        .route("/ca.pem", get(ca_pem))
        .route("/ca.der", get(ca_der))
        .route("/events", get(events))
        .layer(middleware::from_fn_with_state(ctx.clone(), guard));
    Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .nest("/api", api)
        .layer(middleware::from_fn(host_guard))
        .with_state(ctx)
}

/// Only loopback Host names reach the suite (DNS rebinding).
async fn host_guard(req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    if !matches!(name, "127.0.0.1" | "localhost" | "::1") {
        return (StatusCode::FORBIDDEN, "Hôte refusé").into_response();
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert(
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self' blob:; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    resp
}

async fn guard(State(ctx): State<Ctx>, req: Request, next: Next) -> Response {
    let header_ok = req
        .headers()
        .get("x-suite-token")
        .and_then(|v| v.to_str().ok())
        == Some(ctx.app.api_token.as_str());
    let query_ok = req
        .uri()
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .any(|(k, v)| k == "token" && v == ctx.app.api_token)
        })
        .unwrap_or(false);
    if !(header_ok || query_ok) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "jeton d'API manquant ou invalide"})),
        )
            .into_response();
    }
    next.run(req).await
}

// ---------------------------------------------------------------- state / config

async fn state(State(ctx): State<Ctx>) -> Json<Value> {
    let app = &ctx.app;
    let c = app.config.read().unwrap();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "proxy": ctx.proxy_addr.to_string(),
        "intercept_requests": c.intercept_requests,
        "intercept_responses": c.intercept_responses,
        "entries": app.entries.read().unwrap().len(),
        "issues": app.issues.read().unwrap().len(),
        "pending": app.pending.lock().unwrap().len(),
        "project": app.project_path.read().unwrap().as_ref().map(|p| p.display().to_string()),
        "data_dir": app.data_dir.display().to_string(),
    }))
}

async fn get_config(State(ctx): State<Ctx>) -> Json<Config> {
    Json(ctx.app.config.read().unwrap().clone())
}

async fn put_config(State(ctx): State<Ctx>, Json(c): Json<Config>) -> Json<Value> {
    *ctx.app.config.write().unwrap() = c;
    ctx.app.emit("config", json!({}));
    Json(json!({"ok": true}))
}

// ---------------------------------------------------------------- history

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    since: u64,
}

async fn history(State(ctx): State<Ctx>, Query(q): Query<Since>) -> Json<Value> {
    let scope = ctx.app.config.read().unwrap().scope.clone();
    let rows: Vec<_> = ctx
        .app
        .entries
        .read()
        .unwrap()
        .iter()
        .filter(|e| e.id > q.since)
        .map(|e| e.summary(&scope))
        .collect();
    Json(json!(rows))
}

async fn clear_history(State(ctx): State<Ctx>) -> Json<Value> {
    ctx.app.entries.write().unwrap().clear();
    ctx.app.emit("reload", json!({}));
    Json(json!({"ok": true}))
}

fn entry_json(e: &Entry, scope: &crate::scope::Scope) -> Value {
    json!({
        "summary": e.summary(scope),
        "service": e.service,
        "request": b64e(&e.request),
        "response": e.response.as_ref().map(|r| b64e(r)),
        "response_body_decoded": e.response.as_ref().map(|r| b64e(&http::decoded_body(r))),
    })
}

async fn entry(State(ctx): State<Ctx>, Path(id): Path<u64>) -> ApiResult {
    let e = ctx.app.entry(id).ok_or_else(|| not_found("entrée"))?;
    let scope = ctx.app.config.read().unwrap().scope.clone();
    Ok(Json(entry_json(&e, &scope)).into_response())
}

#[derive(Deserialize)]
struct EntryPatch {
    comment: Option<String>,
    highlight: Option<Option<String>>,
}

async fn patch_entry(
    State(ctx): State<Ctx>,
    Path(id): Path<u64>,
    Json(p): Json<EntryPatch>,
) -> ApiResult {
    let mut entries = ctx.app.entries.write().unwrap();
    let e = entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or_else(|| not_found("entrée"))?;
    if let Some(c) = p.comment {
        e.comment = c;
    }
    if let Some(h) = p.highlight {
        e.highlight = h;
    }
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------------------------------------------------------- intercept

async fn intercept_list(State(ctx): State<Ctx>) -> Json<Value> {
    let v: Vec<Value> = ctx
        .app
        .pending
        .lock()
        .unwrap()
        .iter()
        .map(|p| json!({"id": p.id, "kind": p.kind, "origin": p.service.origin(), "request_line": p.request_line, "raw": b64e(&p.raw)}))
        .collect();
    Json(json!(v))
}

#[derive(Deserialize)]
struct Toggle {
    requests: Option<bool>,
    responses: Option<bool>,
}

async fn intercept_toggle(State(ctx): State<Ctx>, Json(t): Json<Toggle>) -> Json<Value> {
    let release = {
        let mut c = ctx.app.config.write().unwrap();
        if let Some(r) = t.requests {
            c.intercept_requests = r;
        }
        if let Some(r) = t.responses {
            c.intercept_responses = r;
        }
        !c.intercept_requests && !c.intercept_responses
    };
    // turning interception off lets everything held go through unchanged
    if release {
        let held: Vec<_> = ctx.app.pending.lock().unwrap().drain(..).collect();
        for p in held {
            let _ = p.reply.send(Decision::Forward {
                raw: p.raw,
                edited: false,
                intercept_response: false,
            });
        }
    }
    ctx.app.emit("config", json!({}));
    Json(json!({"ok": true}))
}

#[derive(Deserialize)]
struct Decide {
    action: String,
    raw: Option<String>,
    #[serde(default)]
    intercept_response: bool,
}

async fn intercept_decide(
    State(ctx): State<Ctx>,
    Path(id): Path<u64>,
    Json(d): Json<Decide>,
) -> ApiResult {
    let p = {
        let mut pending = ctx.app.pending.lock().unwrap();
        let idx = pending
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| not_found("message intercepté"))?;
        pending.remove(idx)
    };
    let decision = if d.action == "drop" {
        Decision::Drop
    } else {
        let raw = match d.raw {
            Some(r) => b64d(&r)?,
            None => p.raw.clone(),
        };
        let edited = raw != p.raw;
        Decision::Forward {
            raw,
            edited,
            intercept_response: d.intercept_response,
        }
    };
    let _ = p.reply.send(decision);
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------------------------------------------------------- repeater

async fn rep_tabs(State(ctx): State<Ctx>) -> Json<Value> {
    let tabs: Vec<Value> = ctx
        .app
        .repeater
        .read()
        .unwrap()
        .iter()
        .map(tab_json)
        .collect();
    Json(json!(tabs))
}

fn tab_json(t: &RepeaterTab) -> Value {
    json!({"id": t.id, "name": t.name, "service": t.service, "request": b64e(&t.request),
           "response": t.response.as_ref().map(|r| b64e(r)), "elapsed_ms": t.elapsed_ms})
}

#[derive(Deserialize)]
struct NewTab {
    from_entry: Option<u64>,
    url: Option<String>,
    service: Option<Service>,
    request: Option<String>,
}

async fn rep_new(State(ctx): State<Ctx>, Json(n): Json<NewTab>) -> ApiResult {
    let (service, request) = if let Some(id) = n.from_entry {
        let e = ctx.app.entry(id).ok_or_else(|| not_found("entrée"))?;
        (e.service, e.request)
    } else if let (Some(s), Some(r)) = (n.service, n.request) {
        (s, b64d(&r)?)
    } else {
        let url = n.url.unwrap_or_else(|| "https://example.com/".into());
        let (s, p) = Service::from_url(&url)?;
        let default = if s.secure { 443 } else { 80 };
        let host = if s.port == default {
            s.host.clone()
        } else {
            format!("{}:{}", s.host, s.port)
        };
        let p = if p.is_empty() { "/".to_string() } else { p };
        (s, format!("GET {p} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: OpenSuite-rs\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes())
    };
    let mut tabs = ctx.app.repeater.write().unwrap();
    let id = ctx.app.next_id();
    let name = format!("{}", tabs.len() + 1);
    let tab = RepeaterTab {
        id,
        name,
        service,
        request: crate::client::to_origin_form(&request),
        response: None,
        elapsed_ms: 0,
    };
    let v = tab_json(&tab);
    tabs.push(tab);
    ctx.app.emit("repeater", json!({}));
    Ok(Json(v).into_response())
}

async fn rep_delete(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.repeater.write().unwrap().retain(|t| t.id != id);
    Json(json!({"ok": true}))
}

#[derive(Deserialize)]
struct TabUpdate {
    name: Option<String>,
    service: Option<Service>,
    request: Option<String>,
}

async fn rep_update(
    State(ctx): State<Ctx>,
    Path(id): Path<u64>,
    Json(u): Json<TabUpdate>,
) -> ApiResult {
    let mut tabs = ctx.app.repeater.write().unwrap();
    let t = tabs
        .iter_mut()
        .find(|t| t.id == id)
        .ok_or_else(|| not_found("onglet"))?;
    if let Some(n) = u.name {
        t.name = n;
    }
    if let Some(s) = u.service {
        t.service = s;
    }
    if let Some(r) = u.request {
        t.request = b64d(&r)?;
    }
    Ok(Json(json!({"ok": true})).into_response())
}

#[derive(Deserialize)]
struct Send {
    tab: Option<u64>,
    service: Service,
    request: String,
    #[serde(default = "yes")]
    fix_length: bool,
}
fn yes() -> bool {
    true
}

async fn rep_send(State(ctx): State<Ctx>, Json(s): Json<Send>) -> ApiResult {
    let mut raw = http::normalise_head(&b64d(&s.request)?);
    if s.fix_length {
        raw = http::fix_content_length(&raw);
    }
    let timeout = Duration::from_secs(ctx.app.config.read().unwrap().timeout_secs);
    let result = crate::client::send(&s.service, &raw, timeout).await;
    let (resp, elapsed, ip, err) = match result {
        Ok(x) => (Some(x.response), x.elapsed_ms, x.remote_ip, None),
        Err(e) => (None, 0, None, Some(format!("{e:#}"))),
    };
    let entry_id = ctx.app.record(Entry {
        id: 0,
        time: chrono::Utc::now(),
        tool: "repeater".into(),
        service: s.service.clone(),
        request: raw.clone(),
        response: resp.clone(),
        elapsed_ms: elapsed,
        remote_ip: ip,
        edited: false,
        comment: String::new(),
        highlight: None,
        error: err.clone(),
        protocol: None,
    });
    if let Some(id) = s.tab {
        if let Some(t) = ctx
            .app
            .repeater
            .write()
            .unwrap()
            .iter_mut()
            .find(|t| t.id == id)
        {
            t.service = s.service.clone();
            t.request = raw.clone();
            t.response = resp.clone();
            t.elapsed_ms = elapsed;
        }
    }
    Ok(Json(json!({
        "entry": entry_id,
        "response": resp.as_ref().map(|r| b64e(r)),
        "response_body_decoded": resp.as_ref().map(|r| b64e(&http::decoded_body(r))),
        "elapsed_ms": elapsed,
        "error": err,
    }))
    .into_response())
}

// ---------------------------------------------------------------- decoder

#[derive(Deserialize)]
struct DecoderOp {
    op: String,
    #[serde(default)]
    kind: String,
    data: String,
}

async fn decoder_op(Json(d): Json<DecoderOp>) -> ApiResult {
    let data = b64d(&d.data)?;
    let v = match d.op.as_str() {
        "decode" => json!({"data": b64e(&decoder::decode(&d.kind, &data)?)}),
        "encode" => json!({"data": b64e(&decoder::encode(&d.kind, &data)?)}),
        "hash" => json!({"data": b64e(decoder::hash(&d.kind, &data)?.as_bytes())}),
        "smart" => {
            let (steps, out) = decoder::smart_decode(&data);
            json!({"data": b64e(&out), "steps": steps})
        }
        "list" => json!({"encodings": decoder::ENCODINGS, "hashes": decoder::HASHES}),
        o => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                format!("opération inconnue : {o}"),
            ))
        }
    };
    Ok(Json(v).into_response())
}

// ---------------------------------------------------------------- comparer

async fn cmp_items(State(ctx): State<Ctx>) -> Json<Value> {
    let v: Vec<Value> = ctx
        .app
        .comparer
        .read()
        .unwrap()
        .iter()
        .map(|c| json!({"id": c.id, "label": c.label, "length": c.data.len(), "data": b64e(&c.data)}))
        .collect();
    Json(json!(v))
}

#[derive(Deserialize)]
struct CmpAdd {
    from_entry: Option<u64>,
    /// request | response
    which: Option<String>,
    label: Option<String>,
    data: Option<String>,
}

async fn cmp_add(State(ctx): State<Ctx>, Json(a): Json<CmpAdd>) -> ApiResult {
    let (label, data) = if let Some(id) = a.from_entry {
        let e = ctx.app.entry(id).ok_or_else(|| not_found("entrée"))?;
        let resp = a.which.as_deref() == Some("response");
        let data = if resp {
            e.response.clone().unwrap_or_default()
        } else {
            e.request.clone()
        };
        (
            format!(
                "#{id} {} {}{}",
                if resp { "réponse" } else { "requête" },
                e.service.origin(),
                Msg::new(&e.request).path()
            ),
            data,
        )
    } else {
        (
            a.label.unwrap_or_else(|| "collé".into()),
            b64d(&a.data.unwrap_or_default())?,
        )
    };
    let id = ctx.app.next_id();
    ctx.app
        .comparer
        .write()
        .unwrap()
        .push(ComparerItem { id, label, data });
    ctx.app.emit("comparer", json!({}));
    Ok(Json(json!({"id": id})).into_response())
}

async fn cmp_delete(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.comparer.write().unwrap().retain(|c| c.id != id);
    Json(json!({"ok": true}))
}

async fn cmp_clear(State(ctx): State<Ctx>) -> Json<Value> {
    ctx.app.comparer.write().unwrap().clear();
    Json(json!({"ok": true}))
}

#[derive(Deserialize)]
struct CmpReq {
    a: u64,
    b: u64,
    #[serde(default = "yes")]
    words: bool,
}

async fn cmp_compare(State(ctx): State<Ctx>, Json(r): Json<CmpReq>) -> ApiResult {
    let (ta, tb) = {
        let items = ctx.app.comparer.read().unwrap();
        let a = items
            .iter()
            .find(|c| c.id == r.a)
            .ok_or_else(|| not_found("élément A"))?;
        let b = items
            .iter()
            .find(|c| c.id == r.b)
            .ok_or_else(|| not_found("élément B"))?;
        (
            String::from_utf8_lossy(&a.data).to_string(),
            String::from_utf8_lossy(&b.data).to_string(),
        )
    };
    let blocks = tokio::task::spawn_blocking(move || comparer::compare(&ta, &tb, r.words)).await?;
    let diffs = blocks
        .iter()
        .filter(|b| b.kind != comparer::Kind::Same)
        .count();
    Ok(Json(json!({"blocks": blocks, "differences": diffs})).into_response())
}

// ---------------------------------------------------------------- issues / scans

async fn issues(State(ctx): State<Ctx>) -> Json<Value> {
    Json(json!(crate::report::sorted(
        &ctx.app.issues.read().unwrap()
    )))
}

async fn clear_issues(State(ctx): State<Ctx>) -> Json<Value> {
    ctx.app.issues.write().unwrap().clear();
    ctx.app.emit("reload", json!({}));
    Json(json!({"ok": true}))
}

async fn delete_issue(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.issues.write().unwrap().retain(|i| i.id != id);
    Json(json!({"ok": true}))
}

async fn scans(State(ctx): State<Ctx>) -> Json<Value> {
    let mut v: Vec<Value> = ctx
        .app
        .scans
        .read()
        .unwrap()
        .values()
        .map(|s| serde_json::to_value(s).unwrap_or_default())
        .collect();
    v.sort_by_key(|s| std::cmp::Reverse(s["id"].as_u64().unwrap_or(0)));
    Json(json!(v))
}

async fn scan_start(State(ctx): State<Ctx>, Json(r): Json<ScanRequest>) -> ApiResult {
    let id = scanner::start(ctx.app.clone(), r)?;
    Ok(Json(json!({"id": id})).into_response())
}

#[derive(Deserialize)]
struct AuditReq {
    from_entry: Option<u64>,
    service: Option<Service>,
    request: Option<String>,
    #[serde(default = "balanced")]
    tier: Tier,
}
fn balanced() -> Tier {
    Tier::Balanced
}

async fn scan_audit(State(ctx): State<Ctx>, Json(a): Json<AuditReq>) -> ApiResult {
    let (svc, raw) = if let Some(id) = a.from_entry {
        let e = ctx.app.entry(id).ok_or_else(|| not_found("entrée"))?;
        (e.service, e.request)
    } else {
        (
            a.service
                .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "service manquant".into()))?,
            b64d(&a.request.unwrap_or_default())?,
        )
    };
    let id = scanner::audit_one(ctx.app.clone(), svc, raw, a.tier);
    Ok(Json(json!({"id": id})).into_response())
}

async fn scan_cancel(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    if let Some(s) = ctx.app.scans.read().unwrap().get(&id) {
        s.cancel.store(true, Ordering::Relaxed);
    }
    Json(json!({"ok": true}))
}

#[derive(Deserialize)]
struct ScopeAdd {
    url: String,
    #[serde(default)]
    exclude: bool,
    #[serde(default)]
    subdomains: bool,
}

async fn scope_add(State(ctx): State<Ctx>, Json(s): Json<ScopeAdd>) -> ApiResult {
    let rule = crate::scope::Rule::prefix(&s.url, s.subdomains)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "URL invalide".into()))?;
    {
        let mut c = ctx.app.config.write().unwrap();
        let list = if s.exclude {
            &mut c.scope.exclude
        } else {
            &mut c.scope.include
        };
        if !list.iter().any(|r| r.prefix == rule.prefix) {
            list.push(rule);
        }
    }
    ctx.app.emit("config", json!({}));
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------------------------------------------------------- project / exports

#[derive(Deserialize)]
struct ProjectPath {
    path: Option<String>,
}

fn resolve_project(app: &App, p: Option<String>) -> Result<std::path::PathBuf, ApiError> {
    match p.filter(|s| !s.trim().is_empty()) {
        Some(s) => {
            let path = std::path::PathBuf::from(shellexpand(&s));
            Ok(path)
        }
        None => app.project_path.read().unwrap().clone().ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "aucun fichier de projet : indiquez un chemin".into(),
            )
        }),
    }
}

fn shellexpand(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest).display().to_string();
        }
    }
    s.to_string()
}

async fn project_save(State(ctx): State<Ctx>, Json(p): Json<ProjectPath>) -> ApiResult {
    let path = resolve_project(&ctx.app, p.path)?;
    let app = ctx.app.clone();
    let pp = path.clone();
    tokio::task::spawn_blocking(move || app.save_project(&pp)).await??;
    Ok(Json(json!({"ok": true, "path": path.display().to_string()})).into_response())
}

async fn project_load(State(ctx): State<Ctx>, Json(p): Json<ProjectPath>) -> ApiResult {
    let path = resolve_project(&ctx.app, p.path)?;
    let app = ctx.app.clone();
    let pp = path.clone();
    tokio::task::spawn_blocking(move || app.load_project(&pp)).await??;
    Ok(Json(json!({"ok": true, "path": path.display().to_string()})).into_response())
}

fn download(ct: &str, name: &str, body: Vec<u8>) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, ct)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .body(Body::from(body))
        .unwrap()
}

async fn project_export(State(ctx): State<Ctx>) -> ApiResult {
    let p = ctx.app.to_project();
    Ok(download(
        "application/json",
        "projet.opensuite.json",
        serde_json::to_vec(&p)?,
    ))
}

async fn report_html(State(ctx): State<Ctx>, Query(q): Query<HashMap<String, String>>) -> Response {
    let title = q
        .get("title")
        .cloned()
        .unwrap_or_else(|| "Rapport de sécurité".into());
    let html = crate::report::html(&ctx.app, &title);
    if q.contains_key("download") {
        download(
            "text/html; charset=utf-8",
            "rapport-opensuite.html",
            html.into_bytes(),
        )
    } else {
        Html(html).into_response()
    }
}

async fn ca_pem(State(ctx): State<Ctx>) -> Response {
    download(
        "application/x-pem-file",
        "opensuite-ca.pem",
        ctx.app.ca.ca_pem().as_bytes().to_vec(),
    )
}

async fn ca_der(State(ctx): State<Ctx>) -> Response {
    download(
        "application/x-x509-ca-cert",
        "opensuite-ca.der",
        ctx.app.ca.ca_der(),
    )
}

// ---------------------------------------------------------------- live events

async fn events(
    State(ctx): State<Ctx>,
    _h: HeaderMap,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = ctx.app.events.subscribe();
    let stream = BroadcastStream::new(rx).map(|m| {
        Ok(match m {
            Ok(s) => Event::default().data(s),
            // the client fell behind: ask it to reload everything
            Err(_) => Event::default().data(r#"{"type":"reload"}"#),
        })
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

// ---------------------------------------------------------------- intruder

async fn intruder_start(
    State(ctx): State<Ctx>,
    Json(cfg): Json<crate::intruder::AttackConfig>,
) -> ApiResult {
    let id = crate::intruder::start(ctx.app.clone(), cfg)?;
    Ok(Json(json!({ "id": id })).into_response())
}

async fn intruder_list(State(ctx): State<Ctx>) -> Json<Value> {
    let a = ctx.app.attacks.read().unwrap();
    let mut v: Vec<Value> = a
        .values()
        .map(|at| {
            json!({
                "id": at.id, "name": at.name, "attack_type": at.attack_type,
                "created": at.created, "state": at.state, "total": at.total,
                "done": at.done, "origin": at.service.origin(), "message": at.message,
                "results": at.results.len(),
            })
        })
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x["id"].as_u64().unwrap_or(0)));
    Json(json!(v))
}

async fn intruder_get(State(ctx): State<Ctx>, Path(id): Path<u64>) -> ApiResult {
    let a = ctx.app.attacks.read().unwrap();
    let at = a.get(&id).ok_or_else(|| not_found("attaque"))?;
    Ok(Json(serde_json::to_value(at).unwrap_or_default()).into_response())
}

async fn intruder_result(State(ctx): State<Ctx>, Path((id, idx)): Path<(u64, usize)>) -> ApiResult {
    let a = ctx.app.attacks.read().unwrap();
    let at = a.get(&id).ok_or_else(|| not_found("attaque"))?;
    let r = at
        .results
        .iter()
        .find(|r| r.index == idx)
        .ok_or_else(|| not_found("résultat"))?;
    Ok(Json(json!({
        "service": at.service,
        "request": b64e(&r.request),
        "response": if r.response.is_empty() { Value::Null } else { Value::String(b64e(&r.response)) },
        "response_body_decoded": if r.response.is_empty() { Value::Null } else { Value::String(b64e(&http::decoded_body(&r.response))) },
    }))
    .into_response())
}

/// Copies one attack result into the history so it can be sent to the repeater.
async fn intruder_send(State(ctx): State<Ctx>, Path((id, idx)): Path<(u64, usize)>) -> ApiResult {
    let entry = {
        let a = ctx.app.attacks.read().unwrap();
        let at = a.get(&id).ok_or_else(|| not_found("attaque"))?;
        let r = at
            .results
            .iter()
            .find(|r| r.index == idx)
            .ok_or_else(|| not_found("résultat"))?;
        crate::intruder::result_to_entry(at, r)
    };
    let entry_id = ctx.app.record(entry);
    Ok(Json(json!({ "entry": entry_id })).into_response())
}

async fn intruder_cancel(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    if let Some(a) = ctx.app.attacks.read().unwrap().get(&id) {
        a.cancel.store(true, Ordering::Relaxed);
    }
    Json(json!({ "ok": true }))
}

async fn intruder_delete(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.attacks.write().unwrap().remove(&id);
    Json(json!({ "ok": true }))
}

// ---------------------------------------------------------------- sequencer

async fn seq_capture(
    State(ctx): State<Ctx>,
    Json(req): Json<crate::sequencer::CaptureRequest>,
) -> ApiResult {
    let id = crate::sequencer::capture(ctx.app.clone(), req)?;
    Ok(Json(json!({ "id": id })).into_response())
}

async fn seq_capture_get(State(ctx): State<Ctx>, Path(id): Path<u64>) -> ApiResult {
    let c = ctx.app.captures.read().unwrap();
    let s = c.get(&id).ok_or_else(|| not_found("capture"))?;
    Ok(Json(serde_json::to_value(s).unwrap_or_default()).into_response())
}

async fn seq_capture_delete(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.captures.write().unwrap().remove(&id);
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct AnalyzeReq {
    #[serde(default)]
    tokens: Vec<String>,
    capture_id: Option<u64>,
}

async fn seq_analyze(State(ctx): State<Ctx>, Json(a): Json<AnalyzeReq>) -> ApiResult {
    let tokens = if let Some(id) = a.capture_id {
        ctx.app
            .captures
            .read()
            .unwrap()
            .get(&id)
            .map(|c| c.tokens.clone())
            .ok_or_else(|| not_found("capture"))?
    } else {
        a.tokens
    };
    if tokens.len() < 2 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "il faut au moins deux jetons".into(),
        ));
    }
    Ok(
        Json(serde_json::to_value(crate::sequencer::analyze(&tokens)).unwrap_or_default())
            .into_response(),
    )
}

// ---------------------------------------------------------------- collaborator

async fn collab_get(State(ctx): State<Ctx>) -> Json<Value> {
    let c = ctx.app.collab.config.read().unwrap().clone();
    Json(json!({
        "config": c,
        "interactions": ctx.app.collab.interactions.read().unwrap().len(),
    }))
}

async fn collab_config(
    State(ctx): State<Ctx>,
    Json(c): Json<crate::collaborator::CollabConfig>,
) -> ApiResult {
    *ctx.app.collab.config.write().unwrap() = c;
    ctx.app
        .collab
        .restart()
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    ctx.app.emit("collab", json!({ "config": true }));
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn collab_payload(State(ctx): State<Ctx>) -> Json<Value> {
    Json(ctx.app.collab.payload())
}

#[derive(Deserialize)]
struct Since2 {
    #[serde(default)]
    since: u64,
    token: Option<String>,
}

async fn collab_interactions(State(ctx): State<Ctx>, Query(q): Query<Since2>) -> Json<Value> {
    let its = ctx.app.collab.interactions.read().unwrap();
    let v: Vec<_> = its
        .iter()
        .filter(|i| i.id > q.since)
        .filter(|i| {
            q.token
                .as_ref()
                .map(|t| t.is_empty() || &i.token == t)
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    Json(json!(v))
}

async fn collab_clear(State(ctx): State<Ctx>) -> Json<Value> {
    ctx.app.collab.interactions.write().unwrap().clear();
    Json(json!({ "ok": true }))
}

// ---------------------------------------------------------------- race

async fn race_run(State(ctx): State<Ctx>, Json(req): Json<crate::race::RaceRequest>) -> ApiResult {
    let timeout = Duration::from_secs(ctx.app.config.read().unwrap().timeout_secs);
    let results = crate::race::run(req, timeout).await?;
    Ok(Json(json!(results)).into_response())
}

// ---------------------------------------------------------------- extensions

async fn ext_list(State(ctx): State<Ctx>) -> Json<Value> {
    Json(json!(*ctx.app.extensions.read().unwrap()))
}

#[derive(Deserialize)]
struct ExtNew {
    name: String,
    source: String,
    #[serde(default)]
    enabled: bool,
}

async fn ext_add(State(ctx): State<Ctx>, Json(n): Json<ExtNew>) -> ApiResult {
    let hooks = crate::extensions::validate(&n.source).map_err(|e| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("erreur de compilation : {e}"),
        )
    })?;
    let id = ctx.app.next_id();
    let ext = crate::extensions::Extension {
        id,
        name: n.name,
        enabled: n.enabled,
        source: n.source,
    };
    ctx.app.extensions.write().unwrap().push(ext.clone());
    ctx.app.emit("extensions", json!({}));
    Ok(Json(json!({ "extension": ext, "hooks": hooks })).into_response())
}

#[derive(Deserialize)]
struct ExtPatch {
    name: Option<String>,
    source: Option<String>,
    enabled: Option<bool>,
}

async fn ext_update(
    State(ctx): State<Ctx>,
    Path(id): Path<u64>,
    Json(p): Json<ExtPatch>,
) -> ApiResult {
    let mut hooks = Vec::new();
    if let Some(src) = &p.source {
        hooks = crate::extensions::validate(src).map_err(|e| {
            ApiError(
                StatusCode::BAD_REQUEST,
                format!("erreur de compilation : {e}"),
            )
        })?;
    }
    {
        let mut exts = ctx.app.extensions.write().unwrap();
        let e = exts
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| not_found("extension"))?;
        if let Some(n) = p.name {
            e.name = n;
        }
        if let Some(s) = p.source {
            e.source = s;
        }
        if let Some(en) = p.enabled {
            e.enabled = en;
        }
    }
    ctx.app.emit("extensions", json!({}));
    Ok(Json(json!({ "ok": true, "hooks": hooks })).into_response())
}

async fn ext_delete(State(ctx): State<Ctx>, Path(id): Path<u64>) -> Json<Value> {
    ctx.app.extensions.write().unwrap().retain(|e| e.id != id);
    ctx.app.emit("extensions", json!({}));
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct ExtSource {
    source: String,
}

async fn ext_validate(Json(s): Json<ExtSource>) -> ApiResult {
    match crate::extensions::validate(&s.source) {
        Ok(hooks) => Ok(Json(json!({ "ok": true, "hooks": hooks })).into_response()),
        Err(e) => Err(ApiError(StatusCode::BAD_REQUEST, e)),
    }
}

async fn ext_example() -> Json<Value> {
    Json(json!({ "source": crate::extensions::EXAMPLE }))
}
