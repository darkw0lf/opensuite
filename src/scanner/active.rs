//! Active checks: payloads sent into each insertion point of a request.
//! Only ever run on requests the user chose to audit, inside the scope.

use crate::client;
use crate::http::{self, Msg, Service};
use crate::state::{App, Entry, Issue, Severity};
use regex::Regex;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub enum PointKind {
    Url,
    Body,
    Json,
    Cookie,
}

#[derive(Clone, Debug)]
pub struct Point {
    pub kind: PointKind,
    pub name: String,
    pub value: String,
}

impl Point {
    pub fn label(&self) -> String {
        let k = match self.kind {
            PointKind::Url => "URL",
            PointKind::Body => "corps",
            PointKind::Json => "JSON",
            PointKind::Cookie => "cookie",
        };
        format!("{} ({k})", self.name)
    }
}

/// Lists the insertion points of a request.
pub fn points(raw: &[u8], cookies: bool) -> Vec<Point> {
    let m = Msg::new(raw);
    let mut out = Vec::new();
    if let Some((_, q)) = m.path().split_once('?') {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            out.push(Point {
                kind: PointKind::Url,
                name: k.into_owned(),
                value: v.into_owned(),
            });
        }
    }
    let mime = m.mime();
    if mime.contains("x-www-form-urlencoded") {
        for (k, v) in url::form_urlencoded::parse(m.body()) {
            out.push(Point {
                kind: PointKind::Body,
                name: k.into_owned(),
                value: v.into_owned(),
            });
        }
    } else if mime.contains("json") {
        if let Ok(serde_json::Value::Object(o)) =
            serde_json::from_slice::<serde_json::Value>(m.body())
        {
            for (k, v) in o {
                let value = match v {
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                out.push(Point {
                    kind: PointKind::Json,
                    name: k,
                    value,
                });
            }
        }
    }
    if cookies {
        if let Some(c) = m.header("cookie") {
            for part in c.split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    out.push(Point {
                        kind: PointKind::Cookie,
                        name: k.trim().into(),
                        value: v.trim().into(),
                    });
                }
            }
        }
    }
    out
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn rebuild_pairs(pairs: &str, name: &str, new_value_encoded: &str) -> String {
    let mut done = false;
    pairs
        .split('&')
        .map(|p| {
            let (k, _) = p.split_once('=').unwrap_or((p, ""));
            let dk: String = url::form_urlencoded::parse(format!("{k}=").as_bytes())
                .next()
                .map(|(k, _)| k.into_owned())
                .unwrap_or_default();
            if !done && dk == name {
                done = true;
                format!("{k}={new_value_encoded}")
            } else {
                p.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// The request with `payload` placed in the point. `raw_payload` skips URL encoding
/// (for payloads that are already encoded on purpose, like CRLF).
pub fn inject(raw: &[u8], p: &Point, payload: &str, raw_payload: bool) -> Vec<u8> {
    let m = Msg::new(raw);
    let value = if raw_payload {
        payload.to_string()
    } else {
        enc(payload)
    };
    match p.kind {
        PointKind::Url => {
            let first = m.first_line();
            let target = m.target();
            let Some((base, q)) = target.split_once('?') else {
                return raw.to_vec();
            };
            let new_target = format!("{base}?{}", rebuild_pairs(q, &p.name, &value));
            let new_first = first.replacen(&target, &new_target, 1);
            let cut = raw
                .iter()
                .position(|&c| c == b'\r' || c == b'\n')
                .unwrap_or(raw.len());
            let mut out = http::from_latin1(&new_first);
            out.extend_from_slice(&raw[cut..]);
            out
        }
        PointKind::Body => {
            let body = http::latin1(m.body());
            let nb = rebuild_pairs(&body, &p.name, &value);
            replace_body(raw, nb.as_bytes())
        }
        PointKind::Json => {
            let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(m.body()) else {
                return raw.to_vec();
            };
            if let Some(o) = v.as_object_mut() {
                o.insert(
                    p.name.clone(),
                    serde_json::Value::String(payload.to_string()),
                );
            }
            replace_body(raw, &serde_json::to_vec(&v).unwrap_or_default())
        }
        PointKind::Cookie => {
            let c = m.header("cookie").unwrap_or_default();
            let nc = c
                .split(';')
                .map(|part| match part.split_once('=') {
                    Some((k, _)) if k.trim() == p.name => format!("{}={value}", k.trim()),
                    _ => part.trim().to_string(),
                })
                .collect::<Vec<_>>()
                .join("; ");
            http::set_header(raw, "Cookie", Some(&nc))
        }
    }
}

fn replace_body(raw: &[u8], body: &[u8]) -> Vec<u8> {
    let (he, sep) = http::head_end(raw).unwrap_or((raw.len(), 0));
    let mut out = raw[..he].to_vec();
    let _ = sep;
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    http::fix_content_length(&out)
}

pub struct Auditor {
    pub app: Arc<App>,
    pub scan_id: Option<u64>,
    pub svc: Service,
    pub timeout: Duration,
    /// 1 (light) .. 4 (deep): how many payload variants per check.
    pub depth: usize,
}

struct Sent {
    entry: Entry,
    body: String,
    status: u16,
    headers: Vec<(String, String)>,
}

impl Auditor {
    fn cancelled(&self) -> bool {
        self.scan_id
            .and_then(|id| {
                self.app
                    .scans
                    .read()
                    .unwrap()
                    .get(&id)
                    .map(|s| s.cancel.load(Ordering::Relaxed))
            })
            .unwrap_or(false)
    }

    async fn send(&self, raw: Vec<u8>) -> Option<Sent> {
        if self.cancelled() {
            return None;
        }
        if let Some(id) = self.scan_id {
            if let Some(s) = self.app.scans.write().unwrap().get_mut(&id) {
                s.requests += 1;
            }
        }
        let r = client::send(&self.svc, &raw, self.timeout).await.ok()?;
        let body = String::from_utf8_lossy(&http::decoded_body(&r.response)).to_string();
        let m = Msg::new(&r.response);
        let status = m.status();
        let headers = m.headers();
        Some(Sent {
            entry: Entry {
                id: 0,
                time: chrono::Utc::now(),
                tool: "scanner".into(),
                service: self.svc.clone(),
                request: raw,
                response: Some(r.response),
                elapsed_ms: r.elapsed_ms,
                remote_ip: r.remote_ip,
                edited: false,
                comment: String::new(),
                highlight: None,
                error: None,
                protocol: None,
            },
            body,
            status,
            headers,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        original: &[u8],
        s: Sent,
        point: &Point,
        name: &str,
        sev: Severity,
        conf: &str,
        detail: String,
        evidence: String,
        background: &str,
        remediation: &str,
        cwe: u32,
    ) {
        let path = Msg::new(original).path();
        let id = self.app.record(s.entry);
        self.app.add_issue(
            Issue {
                id: 0,
                time: chrono::Utc::now(),
                name: name.into(),
                severity: sev,
                confidence: conf.into(),
                origin: self.svc.origin(),
                path,
                parameter: Some(point.label()),
                detail,
                evidence: Some(evidence),
                background: background.into(),
                remediation: remediation.into(),
                kind: "active".into(),
                entry: Some(id),
                cwe: Some(cwe),
            },
            Some(id),
        );
    }

    /// Runs every check on every insertion point of `raw`.
    pub async fn audit(&self, raw: &[u8], cookies: bool) {
        let pts = points(raw, cookies);
        if pts.is_empty() {
            return;
        }
        let Some(base) = self.send(raw.to_vec()).await else {
            return;
        };
        for p in &pts {
            if self.cancelled() {
                return;
            }
            self.xss(raw, p, &base).await;
            self.sqli_error(raw, p, &base).await;
            if self.depth >= 3 {
                self.sqli_boolean(raw, p, &base).await;
            }
            self.traversal(raw, p, &base).await;
            self.ssti(raw, p, &base).await;
            self.cmd(raw, p, &base).await;
            self.redirect(raw, p).await;
            self.crlf(raw, p).await;
        }
        // out-of-band (SSRF / blind injection) probes, once per request
        if !self.cancelled() {
            self.ssrf_oob(raw, &pts).await;
        }
    }

    async fn xss(&self, raw: &[u8], p: &Point, _base: &Sent) {
        let tag: String = format!("os{}", rand::random::<u32>() % 1_000_000);
        let probes = [
            format!("{tag}<\"'>"),
            format!("{tag}</script><svg/onload=1>"),
        ];
        for (i, probe) in probes.iter().enumerate().take(self.depth.max(1)) {
            let Some(s) = self
                .send(inject(raw, p, &format!("{}{}", p.value, probe), false))
                .await
            else {
                return;
            };
            let html = s
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("html"));
            if s.body.contains(probe.as_str()) {
                let sev = if html { Severity::High } else { Severity::Low };
                let what = if i == 0 {
                    "les caractères < \" ' >"
                } else {
                    "une balise <svg onload>"
                };
                self.report(raw, s, p, "Cross-site scripting (réfléchi)", sev, if html { "Firm" } else { "Tentative" },
                    format!("La valeur du paramètre {} est renvoyée sans encodage : {what} reviennent tels quels dans la réponse{}.",
                        p.label(), if html { " HTML" } else { " (type non HTML)" }),
                    probe.clone(),
                    "Un XSS réfléchi permet d'exécuter du JavaScript dans le navigateur de la victime via un lien piégé.",
                    "Encoder toute donnée selon son contexte de sortie (HTML, attribut, JS) et ajouter une CSP.", 79);
                return;
            }
        }
    }

    async fn sqli_error(&self, raw: &[u8], p: &Point, base: &Sent) {
        let errs = [
            Regex::new(r"(?i)you have an error in your sql syntax|warning: mysql|mysqli_|MariaDB server version").unwrap(),
            Regex::new(r"(?i)pg_query|PSQLException|syntax error at or near|unterminated quoted string").unwrap(),
            Regex::new(r"(?i)ORA-0\d{4}|quoted string not properly terminated").unwrap(),
            Regex::new(r"(?i)Unclosed quotation mark|SqlException|Incorrect syntax near").unwrap(),
            Regex::new(r#"(?i)SQLITE_ERROR|sqlite3?\.OperationalError|unrecognized token: "#).unwrap(),
            Regex::new(r"(?i)SQLSTATE\[|PDOException|JDBC|ODBC.*Driver").unwrap(),
        ];
        for payload in ["'", "\"", "')", "`"].iter().take(self.depth.max(2)) {
            let Some(s) = self
                .send(inject(raw, p, &format!("{}{payload}", p.value), false))
                .await
            else {
                return;
            };
            for re in &errs {
                if let Some(m) = re.find(&s.body) {
                    if !re.is_match(&base.body) {
                        let ev = m.as_str().to_string();
                        self.report(raw, s, p, "Injection SQL (erreur)", Severity::High, "Firm",
                            format!("Ajouter {payload} au paramètre {} provoque une erreur de base de données.", p.label()),
                            ev,
                            "Une injection SQL permet de lire ou modifier la base, voire d'exécuter des commandes.",
                            "Utiliser des requêtes paramétrées partout ; ne jamais concaténer d'entrée utilisateur dans du SQL.", 89);
                        return;
                    }
                }
            }
        }
    }

    async fn sqli_boolean(&self, raw: &[u8], p: &Point, base: &Sent) {
        let numeric = !p.value.is_empty() && p.value.chars().all(|c| c.is_ascii_digit());
        let pairs: Vec<(String, String)> = if numeric {
            vec![(
                format!("{} AND 1=1", p.value),
                format!("{} AND 1=2", p.value),
            )]
        } else {
            vec![
                (
                    format!("{}' AND '1'='1", p.value),
                    format!("{}' AND '1'='2", p.value),
                ),
                (
                    format!("{}' AND '1'='1' -- ", p.value),
                    format!("{}' AND '1'='2' -- ", p.value),
                ),
            ]
        };
        let similar = |a: &str, b: &str| {
            let (la, lb) = (a.len() as f64, b.len() as f64);
            la == lb || (la - lb).abs() / la.max(lb).max(1.0) < 0.02
        };
        for (t, f) in pairs {
            let Some(st) = self.send(inject(raw, p, &t, false)).await else {
                return;
            };
            let Some(sf) = self.send(inject(raw, p, &f, false)).await else {
                return;
            };
            if similar(&st.body, &base.body)
                && st.status == base.status
                && (!similar(&sf.body, &base.body) || sf.status != base.status)
            {
                // confirm once to rule out a flapping page
                let Some(st2) = self.send(inject(raw, p, &t, false)).await else {
                    return;
                };
                let Some(sf2) = self.send(inject(raw, p, &f, false)).await else {
                    return;
                };
                if similar(&st2.body, &st.body)
                    && similar(&sf2.body, &sf.body)
                    && !similar(&st2.body, &sf2.body)
                {
                    let detail = format!(
                        "Le paramètre {} répond différemment à une condition vraie ({} octets) et fausse ({} octets) : la logique de la requête SQL est modifiable.",
                        p.label(), st.body.len(), sf.body.len()
                    );
                    self.report(
                        raw,
                        sf,
                        p,
                        "Injection SQL (booléenne)",
                        Severity::High,
                        "Tentative",
                        detail,
                        format!("vrai : {t}\nfaux : {f}"),
                        "Une injection SQL aveugle permet d'extraire la base bit à bit.",
                        "Utiliser des requêtes paramétrées partout.",
                        89,
                    );
                    return;
                }
            }
        }
    }

    async fn traversal(&self, raw: &[u8], p: &Point, base: &Sent) {
        let payloads = [
            "../../../../../../../../etc/passwd",
            "....//....//....//....//....//etc/passwd",
            "/etc/passwd",
            "..\\..\\..\\..\\..\\..\\windows\\win.ini",
            "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
        ];
        let unix = Regex::new(r"root:[x*!]?:0:0:").unwrap();
        let win = Regex::new(r"(?i)\[fonts\]|\[extensions\]").unwrap();
        for (i, pl) in payloads.iter().enumerate().take(2 + self.depth) {
            let raw_payload = i == 4;
            let Some(s) = self.send(inject(raw, p, pl, raw_payload)).await else {
                return;
            };
            let hit = unix
                .find(&s.body)
                .or_else(|| win.find(&s.body))
                .map(|m| m.as_str().to_string());
            if let Some(ev) = hit {
                if !unix.is_match(&base.body) && !win.is_match(&base.body) {
                    self.report(raw, s, p, "Traversée de répertoires", Severity::High, "Certain",
                        format!("Le paramètre {} permet de lire un fichier système avec « {pl} ».", p.label()), ev,
                        "La lecture de fichiers arbitraires expose la configuration, des secrets et le code source.",
                        "Ne jamais construire de chemin à partir d'une entrée ; utiliser une liste blanche d'identifiants.", 22);
                    return;
                }
            }
        }
    }

    async fn ssti(&self, raw: &[u8], p: &Point, base: &Sent) {
        let (a, b) = (7331u64, 1337u64);
        let product = (a * b).to_string();
        if base.body.contains(&product) {
            return;
        }
        let payloads = [
            format!("{{{{{a}*{b}}}}}"),
            format!("${{{a}*{b}}}"),
            format!("<%= {a}*{b} %>"),
            format!("#{{{a}*{b}}}"),
        ];
        for pl in payloads.iter().take(1 + self.depth) {
            let Some(s) = self.send(inject(raw, p, pl, false)).await else {
                return;
            };
            if s.body.contains(&product) && !s.body.contains(pl.as_str()) {
                self.report(raw, s, p, "Injection de template côté serveur (SSTI)", Severity::High, "Firm",
                    format!("L'expression {pl} injectée dans {} est évaluée par le serveur ({product}).", p.label()),
                    product.clone(),
                    "Une SSTI mène le plus souvent à l'exécution de code sur le serveur.",
                    "Ne jamais compiler un template à partir d'une entrée utilisateur ; passer les données en variables.", 1336);
                return;
            }
        }
    }

    async fn cmd(&self, raw: &[u8], p: &Point, base: &Sent) {
        let marker = format!("os{}", 7331 * 1337);
        if base.body.contains(&marker) {
            return;
        }
        let payloads = [
            format!("{};echo os$((7331*1337))", p.value),
            format!("{}|echo os$((7331*1337))", p.value),
            format!("{}`echo os$((7331*1337))`", p.value),
            format!("{}$(echo os$((7331*1337)))", p.value),
            format!("{}&set /a 7331*1337", p.value),
        ];
        for pl in payloads.iter().take(2 + self.depth) {
            let Some(s) = self.send(inject(raw, p, pl, false)).await else {
                return;
            };
            let win_hit = pl.contains("set /a")
                && s.body.contains("9801547")
                && !base.body.contains("9801547");
            if s.body.contains(&marker) || win_hit {
                self.report(raw, s, p, "Injection de commande système", Severity::High, "Firm",
                    format!("La charge « {pl} » dans {} est exécutée par un shell (le calcul revient évalué).", p.label()),
                    marker.clone(),
                    "L'injection de commande donne l'exécution de code sur le serveur.",
                    "Ne pas appeler de shell ; passer les arguments en tableau à une API d'exécution, avec liste blanche.", 78);
                return;
            }
        }
    }

    async fn redirect(&self, raw: &[u8], p: &Point) {
        static NAMES: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let names = NAMES.get_or_init(|| {
            Regex::new(r"(?i)url|redir|next|return|goto|dest|continue|target|callback").unwrap()
        });
        let looks =
            names.is_match(&p.name) || p.value.starts_with("http") || p.value.starts_with('/');
        if !looks {
            return;
        }
        for pl in [
            "https://opensuite-redirect.example/",
            "//opensuite-redirect.example/",
        ] {
            let Some(s) = self.send(inject(raw, p, pl, false)).await else {
                return;
            };
            let loc = s
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            if (300..400).contains(&s.status)
                && (loc.starts_with("https://opensuite-redirect.example")
                    || loc.starts_with("//opensuite-redirect.example"))
            {
                self.report(raw, s, p, "Redirection ouverte", Severity::Medium, "Firm",
                    format!("Le paramètre {} redirige vers un domaine arbitraire.", p.label()),
                    format!("Location: {loc}"),
                    "Une redirection ouverte sert au phishing et au vol de jetons OAuth.",
                    "Rediriger uniquement vers des chemins relatifs ou une liste blanche de domaines.", 601);
                return;
            }
        }
    }

    async fn crlf(&self, raw: &[u8], p: &Point) {
        if !matches!(p.kind, PointKind::Url | PointKind::Body) {
            return;
        }
        let pl = format!("{}%0d%0aX-OpenSuite-Inject:%201", enc(&p.value));
        let Some(s) = self.send(inject(raw, p, &pl, true)).await else {
            return;
        };
        if s.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-opensuite-inject"))
        {
            self.report(raw, s, p, "Injection d'en-tête HTTP (CRLF)", Severity::Medium, "Certain",
                format!("Un saut de ligne encodé dans {} crée un nouvel en-tête de réponse.", p.label()),
                "X-OpenSuite-Inject: 1".into(),
                "L'injection CRLF permet de poser des cookies, de faire du XSS ou de l'empoisonnement de cache.",
                "Refuser \\r et \\n dans toute valeur reprise dans un en-tête.", 113);
        }
    }

    /// Plants Collaborator payloads in URL-looking parameters and SSRF-prone
    /// headers. The callback, if any, is correlated into an issue by the
    /// out-of-band correlator. No-op unless the Collaborator is enabled.
    async fn ssrf_oob(&self, raw: &[u8], points: &[Point]) {
        if !self.app.collab.config.read().unwrap().enabled {
            return;
        }
        for p in points {
            if ssrf_candidate(&p.name, &p.value) {
                self.plant_oob(raw, Some(p), None).await;
            }
        }
        for (hdr, as_url) in [
            ("Referer", true),
            ("X-Forwarded-Host", false),
            ("X-Forwarded-For", false),
            ("True-Client-IP", false),
            ("X-Real-IP", false),
        ] {
            self.plant_oob(raw, None, Some((hdr, as_url))).await;
        }
    }

    /// Sends one request carrying a Collaborator payload (in a parameter or a
    /// header) and registers a probe keyed on its token.
    async fn plant_oob(&self, raw: &[u8], point: Option<&Point>, header: Option<(&str, bool)>) {
        let pl = self.app.collab.payload();
        let token = pl["token"].as_str().unwrap_or_default().to_string();
        let url = pl["http"].as_str().unwrap_or_default().to_string();
        let host = pl["host"].as_str().unwrap_or_default().to_string();
        if token.is_empty() || url.is_empty() {
            return;
        }
        let (req, vector) = match (point, header) {
            (Some(p), _) => (
                inject(raw, p, &url, false),
                format!("paramètre {}", p.label()),
            ),
            (None, Some((h, as_url))) => {
                let v = if as_url { &url } else { &host };
                (http::set_header(raw, h, Some(v)), format!("en-tête {h}"))
            }
            _ => return,
        };
        self.app.collab.register_probe(
            token,
            crate::collaborator::Probe {
                origin: self.svc.origin(),
                path: Msg::new(raw).path(),
                vector,
            },
        );
        let _ = self.send(req).await;
    }
}

/// Whether a parameter is a plausible SSRF sink (takes a URL or a host).
fn ssrf_candidate(name: &str, value: &str) -> bool {
    if value.starts_with("http://") || value.starts_with("https://") || value.starts_with("//") {
        return true;
    }
    let n = name.to_ascii_lowercase();
    const KEYS: &[&str] = &[
        "url",
        "uri",
        "link",
        "src",
        "source",
        "dest",
        "destination",
        "redirect",
        "redirect_uri",
        "next",
        "return",
        "returnurl",
        "continue",
        "target",
        "callback",
        "webhook",
        "feed",
        "rss",
        "host",
        "domain",
        "site",
        "page",
        "load",
        "fetch",
        "proxy",
        "image",
        "imageurl",
        "avatar",
        "reference",
        "open",
        "path",
        "document",
        "view",
        "window",
        "to",
    ];
    KEYS.iter().any(|k| {
        n == *k || n.ends_with(&format!("_{k}")) || n.ends_with(k) && n.len() <= k.len() + 4
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_injects_points() {
        let raw = b"POST /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=abc; t=1\r\nContent-Length: 7\r\n\r\nq=hello";
        let pts = points(raw, true);
        assert_eq!(pts.len(), 5);
        let out = inject(raw, &pts[1], "<x>", false);
        assert!(http::latin1(&out).starts_with("POST /a?x=1&y=%3Cx%3E HTTP/1.1\r\n"));
        let out = inject(raw, &pts[2], "a b", false);
        let m = Msg::new(&out);
        assert_eq!(m.body(), b"q=a+b");
        assert_eq!(m.header("content-length").as_deref(), Some("5"));
        let out = inject(raw, &pts[3], "zz", false);
        assert_eq!(
            Msg::new(&out).header("cookie").as_deref(),
            Some("s=zz; t=1")
        );
    }

    #[test]
    fn json_points() {
        let raw = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"a\":\"b\",\"n\":3}";
        let pts = points(raw, false);
        assert_eq!(pts.len(), 2);
        let out = inject(raw, &pts[0], "'", false);
        let v: serde_json::Value = serde_json::from_slice(Msg::new(&out).body()).unwrap();
        assert_eq!(v["a"], "'");
    }
}
