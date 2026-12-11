//! Extensions: user scripts in the Rhai language.
//!
//! A script may define any of three hooks, all optional:
//!
//! - `process_request(raw)` — returns a modified request before it is sent;
//! - `process_response(raw)` — returns a modified response before it is stored;
//! - `passive_check(req, raw)` — returns an array of issue maps.
//!
//! `raw` is the whole HTTP message as a byte-per-char string. Scripts get a
//! small HTTP/encoding helper library and nothing else: Rhai has no file,
//! network or system access, and each run is capped in operations, time, and
//! memory, so a bad script cannot wedge the proxy.

use crate::http::{self, Msg};
use crate::state::{Entry, Issue, Severity};
use rhai::{Dynamic, Engine, ImmutableString, AST};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Extension {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub source: String,
}

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| {
        let mut e = Engine::new();
        e.set_max_operations(2_000_000);
        e.set_max_call_levels(32);
        e.set_max_string_size(8 * 1024 * 1024);
        e.set_max_array_size(100_000);
        e.set_max_map_size(100_000);
        e.set_max_expr_depths(64, 64);
        register(&mut e);
        e
    })
}

fn register(e: &mut Engine) {
    e.register_fn("http_method", |raw: ImmutableString| -> String {
        Msg::new(&http::from_latin1(&raw)).method()
    });
    e.register_fn("http_path", |raw: ImmutableString| -> String {
        Msg::new(&http::from_latin1(&raw)).path()
    });
    e.register_fn("http_status", |raw: ImmutableString| -> i64 {
        Msg::new(&http::from_latin1(&raw)).status() as i64
    });
    e.register_fn(
        "http_header",
        |raw: ImmutableString, name: ImmutableString| -> String {
            Msg::new(&http::from_latin1(&raw))
                .header(&name)
                .unwrap_or_default()
        },
    );
    e.register_fn(
        "http_set_header",
        |raw: ImmutableString, name: ImmutableString, value: ImmutableString| -> String {
            http::latin1(&http::set_header(
                &http::from_latin1(&raw),
                &name,
                Some(&value),
            ))
        },
    );
    e.register_fn(
        "http_remove_header",
        |raw: ImmutableString, name: ImmutableString| -> String {
            http::latin1(&http::set_header(&http::from_latin1(&raw), &name, None))
        },
    );
    e.register_fn("http_body", |raw: ImmutableString| -> String {
        http::latin1(Msg::new(&http::from_latin1(&raw)).body())
    });
    e.register_fn(
        "http_set_body",
        |raw: ImmutableString, body: ImmutableString| -> String {
            let bytes = http::from_latin1(&raw);
            let (he, sep) = http::head_end(&bytes).unwrap_or((bytes.len(), 0));
            let mut out = bytes[..he].to_vec();
            out.extend_from_slice(if sep == 2 { b"\n\n" } else { b"\r\n\r\n" });
            out.extend_from_slice(&http::from_latin1(&body));
            http::latin1(&http::fix_content_length(&out))
        },
    );
    e.register_fn("http_decoded_body", |raw: ImmutableString| -> String {
        http::latin1(&http::decoded_body(&http::from_latin1(&raw)))
    });
    // encoding helpers
    e.register_fn("url_encode", |s: ImmutableString| -> String {
        crate::decoder::url_encode(s.as_bytes(), false)
    });
    e.register_fn("url_decode", |s: ImmutableString| -> String {
        http::latin1(&crate::decoder::url_decode(s.as_bytes()))
    });
    e.register_fn("base64_encode", |s: ImmutableString| -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    });
    e.register_fn("base64_decode", |s: ImmutableString| -> String {
        crate::decoder::decode("base64", s.as_bytes())
            .map(|b| http::latin1(&b))
            .unwrap_or_default()
    });
    e.register_fn("md5", |s: ImmutableString| -> String {
        crate::decoder::hash("md5", s.as_bytes()).unwrap_or_default()
    });
    e.register_fn("sha256", |s: ImmutableString| -> String {
        crate::decoder::hash("sha256", s.as_bytes()).unwrap_or_default()
    });
    e.register_fn("html_encode", |s: ImmutableString| -> String {
        crate::decoder::html_encode(&s)
    });
    e.register_fn("log", |s: ImmutableString| {
        tracing::info!("[extension] {s}");
    });
}

/// Compiled-AST cache, keyed by a hash of the source.
fn ast_for(source: &str) -> Result<Arc<AST>, String> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Arc<AST>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut h = DefaultHasher::new();
    source.hash(&mut h);
    let key = h.finish();
    if let Some(a) = cache.lock().unwrap().get(&key) {
        return Ok(a.clone());
    }
    let ast = engine().compile(source).map_err(|e| e.to_string())?;
    let ast = Arc::new(ast);
    cache.lock().unwrap().insert(key, ast.clone());
    Ok(ast)
}

/// Compiles a script and reports which hooks it defines (for the UI).
pub fn validate(source: &str) -> Result<Vec<String>, String> {
    let ast = ast_for(source)?;
    let mut hooks = Vec::new();
    for f in ast.iter_functions() {
        if matches!(
            f.name,
            "process_request" | "process_response" | "passive_check"
        ) {
            hooks.push(f.name.to_string());
        }
    }
    Ok(hooks)
}

fn has_fn(ast: &AST, name: &str) -> bool {
    ast.iter_functions().any(|f| f.name == name)
}

fn call_transform(source: &str, hook: &str, raw: Vec<u8>) -> Vec<u8> {
    let ast = match ast_for(source) {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!("extension (compilation) : {e}");
            return raw;
        }
    };
    if !has_fn(&ast, hook) {
        return raw;
    }
    let mut scope = rhai::Scope::new();
    let arg = http::latin1(&raw);
    match engine().call_fn::<Dynamic>(&mut scope, &ast, hook, (arg,)) {
        Ok(v) if v.is_string() => http::from_latin1(&v.into_string().unwrap_or_default()),
        Ok(_) => raw,
        Err(e) => {
            tracing::warn!("extension {hook} : {e}");
            raw
        }
    }
}

/// Runs every enabled `process_request` hook, in order.
pub fn apply_request(exts: &[Extension], mut raw: Vec<u8>) -> Vec<u8> {
    for e in exts.iter().filter(|e| e.enabled) {
        raw = call_transform(&e.source, "process_request", raw);
    }
    raw
}

/// Runs every enabled `process_response` hook, in order.
pub fn apply_response(exts: &[Extension], mut raw: Vec<u8>) -> Vec<u8> {
    for e in exts.iter().filter(|e| e.enabled) {
        raw = call_transform(&e.source, "process_response", raw);
    }
    raw
}

/// Runs every enabled `passive_check` hook and turns the returned maps into issues.
pub fn run_passive(exts: &[Extension], entry: &Entry) -> Vec<Issue> {
    let Some(resp) = &entry.response else {
        return vec![];
    };
    let mut out = Vec::new();
    for e in exts.iter().filter(|e| e.enabled) {
        let ast = match ast_for(&e.source) {
            Ok(a) => a,
            Err(_) => continue,
        };
        if !has_fn(&ast, "passive_check") {
            continue;
        }
        let mut scope = rhai::Scope::new();
        let req = http::latin1(&entry.request);
        let rsp = http::latin1(resp);
        let res = engine().call_fn::<Dynamic>(&mut scope, &ast, "passive_check", (req, rsp));
        match res {
            Ok(v) if v.is_array() => {
                for item in v.into_array().unwrap_or_default() {
                    if let Some(issue) = issue_from(item, entry, &e.name) {
                        out.push(issue);
                    }
                }
            }
            Ok(_) => {}
            Err(err) => tracing::warn!("extension passive_check ({}) : {err}", e.name),
        }
    }
    out
}

fn issue_from(v: Dynamic, entry: &Entry, ext_name: &str) -> Option<Issue> {
    let map = v.try_cast::<rhai::Map>()?;
    let get = |k: &str| map.get(k).and_then(|d| d.clone().into_string().ok());
    let name = get("name").unwrap_or_else(|| format!("Extension : {ext_name}"));
    let severity = match get("severity").unwrap_or_default().to_lowercase().as_str() {
        "high" | "élevée" | "elevee" => Severity::High,
        "medium" | "moyenne" => Severity::Medium,
        "low" | "faible" => Severity::Low,
        _ => Severity::Information,
    };
    Some(Issue {
        id: 0,
        time: chrono::Utc::now(),
        name,
        severity,
        confidence: get("confidence").unwrap_or_else(|| "Tentative".into()),
        origin: entry.service.origin(),
        path: Msg::new(&entry.request).path(),
        parameter: get("parameter"),
        detail: get("detail").unwrap_or_default(),
        evidence: get("evidence"),
        background: get("background").unwrap_or_default(),
        remediation: get("remediation").unwrap_or_default(),
        kind: "extension".into(),
        entry: None,
        cwe: map
            .get("cwe")
            .and_then(|d| d.as_int().ok())
            .map(|i| i as u32),
    })
}

/// The script shown as a starting point in the UI.
pub const EXAMPLE: &str = r#"// Exemple d'extension OpenSuite-rs (langage Rhai).
// Décommentez un hook pour l'activer.

// Ajoute un en-tête à chaque requête sortante :
fn process_request(raw) {
    http_set_header(raw, "X-OpenSuite", "1")
}

// Signale un en-tête Server bavard :
fn passive_check(req, resp) {
    let issues = [];
    let server = http_header(resp, "Server");
    if server != "" && server.contains("/") {
        issues.push(#{
            name: "En-tête Server détaillé (extension)",
            severity: "Low",
            detail: "Le serveur annonce : " + server,
            evidence: server,
            remediation: "Masquer la version du serveur.",
            cwe: 200,
        });
    }
    issues
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Service;

    fn ext(src: &str) -> Vec<Extension> {
        vec![Extension {
            id: 1,
            name: "t".into(),
            enabled: true,
            source: src.into(),
        }]
    }

    #[test]
    fn validate_reports_hooks() {
        let hooks = validate("fn process_request(r){r} fn passive_check(a,b){[]}").unwrap();
        assert!(hooks.contains(&"process_request".to_string()));
        assert!(hooks.contains(&"passive_check".to_string()));
    }

    #[test]
    fn compile_error_surfaces() {
        assert!(validate("fn x( {").is_err());
    }

    #[test]
    fn request_hook_sets_header() {
        let e = ext(r#"fn process_request(raw){ http_set_header(raw, "X-Test", "yes") }"#);
        let out = apply_request(&e, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec());
        assert_eq!(Msg::new(&out).header("X-Test").as_deref(), Some("yes"));
    }

    #[test]
    fn response_hook_rewrites_body() {
        // raw is latin1 (one byte per char), so a script's non-ASCII char maps to one byte.
        let e = ext(r#"fn process_response(raw){ http_set_body(raw, "remplace!") }"#);
        let out = apply_response(
            &e,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec(),
        );
        assert_eq!(Msg::new(&out).body(), b"remplace!");
        assert_eq!(
            Msg::new(&out).header("content-length").as_deref(),
            Some("9")
        );
    }

    #[test]
    fn passive_hook_raises_issue() {
        let e = ext(EXAMPLE);
        let entry = Entry {
            id: 1,
            time: chrono::Utc::now(),
            tool: "proxy".into(),
            service: Service::new("a.com", 80, false),
            request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\n\r\n".to_vec()),
            elapsed_ms: 0,
            remote_ip: None,
            edited: false,
            comment: String::new(),
            highlight: None,
            error: None,
            protocol: None,
        };
        let issues = run_passive(&e, &entry);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Low);
        assert!(issues[0].detail.contains("nginx"));
    }

    #[test]
    fn bad_script_does_not_break_pipeline() {
        let e = ext("fn process_request(raw){ throw \"boom\" }");
        let input = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let out = apply_request(&e, input.clone());
        assert_eq!(out, input); // unchanged, no panic
    }
}
