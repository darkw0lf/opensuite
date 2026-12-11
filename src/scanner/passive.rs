//! Passive checks: run on every response that reaches the history, without
//! sending anything.

use crate::http::{self, Msg};
use crate::state::{Entry, Issue, Severity};
use regex::Regex;
use std::sync::OnceLock;

#[allow(clippy::too_many_arguments)]
pub(crate) fn issue(
    e: &Entry,
    name: &str,
    severity: Severity,
    confidence: &str,
    parameter: Option<String>,
    detail: String,
    evidence: Option<String>,
    background: &str,
    remediation: &str,
    cwe: Option<u32>,
) -> Issue {
    Issue {
        id: 0,
        time: chrono::Utc::now(),
        name: name.into(),
        severity,
        confidence: confidence.into(),
        origin: e.service.origin(),
        path: Msg::new(&e.request).path(),
        parameter,
        detail,
        evidence,
        background: background.into(),
        remediation: remediation.into(),
        kind: "passive".into(),
        entry: None,
        cwe,
    }
}

struct Patterns {
    errors: Vec<(Regex, &'static str)>,
    private_ip: Regex,
    dir_listing: Regex,
    password_input: Regex,
    form_action: Regex,
    http_script: Regex,
    jwt: Regex,
    session_cookie: Regex,
    secret_param: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        errors: vec![
            (Regex::new(r"(?i)you have an error in your sql syntax|warning: mysql_|mysqli?_fetch|MySqlException").unwrap(), "MySQL"),
            (Regex::new(r"(?i)pg_query\(\)|PSQLException|ERROR:\s+syntax error at or near|unterminated quoted string at or near").unwrap(), "PostgreSQL"),
            (Regex::new(r"(?i)ORA-\d{5}|oracle error|quoted string not properly terminated").unwrap(), "Oracle"),
            (Regex::new(r"(?i)Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|SqlException|System\.Data\.SqlClient").unwrap(), "SQL Server"),
            (Regex::new(r#"(?i)SQLite3?::|sqlite_error|SQLITE_ERROR|near ".*": syntax error"#).unwrap(), "SQLite"),
            (Regex::new(r"(?m)^\s+at [a-zA-Z_$][\w$]*(\.[\w$<>]+)+\([\w]+\.java:\d+\)").unwrap(), "trace Java"),
            (Regex::new(r"Traceback \(most recent call last\):").unwrap(), "trace Python"),
            (Regex::new(r"(?i)<b>(Fatal error|Warning|Parse error)</b>:\s.*? in <b>/").unwrap(), "erreur PHP"),
            (Regex::new(r"(?i)Server Error in '.*' Application|\[HttpException\]|ASP\.NET is configured to show verbose").unwrap(), "erreur ASP.NET"),
            (Regex::new(r"(?i)at .*\(.*\.js:\d+:\d+\)\s*\n\s*at ").unwrap(), "trace Node.js"),
        ],
        private_ip: Regex::new(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b").unwrap(),
        dir_listing: Regex::new(r"(?i)<title>Index of /|<h1>Index of /|\[To Parent Directory\]|Directory Listing For /").unwrap(),
        password_input: Regex::new(r#"(?i)<input[^>]+type\s*=\s*["']?password"#).unwrap(),
        form_action: Regex::new(r#"(?i)<form[^>]+action\s*=\s*["']?(http://[^"' >]+)"#).unwrap(),
        http_script: Regex::new(r#"(?i)<(script|iframe|link)[^>]+(src|href)\s*=\s*["']?http://[^"' >]+"#).unwrap(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap(),
        session_cookie: Regex::new(r"(?i)sess|sid|auth|token|jwt|login|remember").unwrap(),
        secret_param: Regex::new(r"(?i)^(pass(word)?|pwd|passwd|mdp|secret)$").unwrap(),
    })
}

pub fn check(e: &Entry) -> Vec<Issue> {
    let Some(resp_raw) = &e.response else {
        return vec![];
    };
    let mut out = Vec::new();
    let req = Msg::new(&e.request);
    let resp = Msg::new(resp_raw);
    let status = resp.status();
    let mime = resp.mime();
    let is_html = mime.contains("html");
    let body = http::decoded_body(resp_raw);
    let text = String::from_utf8_lossy(&body[..body.len().min(2 * 1024 * 1024)]).to_string();
    let p = patterns();
    let secure = e.service.secure;

    // ---- security headers (HTML documents) ----
    if is_html && (200..300).contains(&status) {
        if secure && resp.header("strict-transport-security").is_none() {
            out.push(issue(e, "HSTS absent", Severity::Low, "Certain", None,
                "La réponse HTTPS n'envoie pas d'en-tête Strict-Transport-Security.".into(), None,
                "Sans HSTS, un attaquant en position d'interception peut ramener l'utilisateur sur HTTP (SSL stripping).",
                "Envoyer `Strict-Transport-Security: max-age=31536000; includeSubDomains` sur toutes les réponses HTTPS.", Some(319)));
        }
        let csp = resp.header("content-security-policy").unwrap_or_default();
        if resp.header("x-frame-options").is_none()
            && !csp.to_ascii_lowercase().contains("frame-ancestors")
        {
            out.push(issue(e, "En-tête anti-clickjacking absent", Severity::Low, "Firm", None,
                "Ni X-Frame-Options ni la directive CSP frame-ancestors ne sont présents : la page peut être encadrée par un site tiers.".into(), None,
                "Une page encadrable permet le clickjacking : l'utilisateur clique à son insu sur des éléments de la page cachée.",
                "Envoyer `Content-Security-Policy: frame-ancestors 'self'` (ou `X-Frame-Options: DENY`).", Some(1021)));
        }
        if csp.is_empty() {
            out.push(issue(e, "En-tête Content-Security-Policy absent", Severity::Information, "Certain", None,
                "La page HTML ne définit pas de politique de sécurité du contenu.".into(), None,
                "Une CSP limite l'impact d'un XSS en restreignant les sources de scripts.",
                "Définir une CSP stricte (script-src avec nonces ou hachages, object-src 'none', base-uri 'none').", Some(693)));
        }
    }
    if status != 304 && !body.is_empty() {
        if resp
            .header("x-content-type-options")
            .map(|v| !v.eq_ignore_ascii_case("nosniff"))
            .unwrap_or(true)
        {
            out.push(issue(e, "En-tête X-Content-Type-Options absent", Severity::Information, "Certain", None,
                "La réponse n'envoie pas `X-Content-Type-Options: nosniff`.".into(), None,
                "Le navigateur peut deviner le type MIME (sniffing) et exécuter un contenu comme script.",
                "Envoyer `X-Content-Type-Options: nosniff` sur toutes les réponses.", Some(693)));
        }
        if resp.header("content-type").is_none() {
            out.push(issue(
                e,
                "Content-Type non spécifié",
                Severity::Information,
                "Certain",
                None,
                "La réponse a un corps mais pas d'en-tête Content-Type.".into(),
                None,
                "Le navigateur devine alors le type du contenu.",
                "Toujours envoyer un Content-Type correct.",
                Some(16),
            ));
        }
    }

    // ---- version disclosure ----
    let mut disclosed = Vec::new();
    for h in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        if let Some(v) = resp.header(h) {
            if h != "server" || v.chars().any(|c| c.is_ascii_digit()) {
                disclosed.push(format!("{h}: {v}"));
            }
        }
    }
    if !disclosed.is_empty() {
        out.push(issue(
            e,
            "Divulgation de version (en-têtes)",
            Severity::Low,
            "Certain",
            None,
            "Les en-têtes de réponse révèlent des logiciels et leurs versions.".into(),
            Some(disclosed.join("\n")),
            "Connaître les versions exactes aide un attaquant à cibler des CVE connues.",
            "Retirer ou généraliser ces en-têtes (server_tokens off, expose_php = Off, etc.).",
            Some(200),
        ));
    }

    // ---- cookies ----
    for sc in resp.header_all("set-cookie") {
        let name = sc.split('=').next().unwrap_or("").trim().to_string();
        let attrs = sc.to_ascii_lowercase();
        let expired = attrs.contains("max-age=0") || attrs.contains("expires=thu, 01 jan 1970");
        if expired {
            continue;
        }
        if secure && !attrs.contains("; secure") && !attrs.ends_with(";secure") {
            out.push(issue(
                e,
                "Cookie sans attribut Secure",
                Severity::Low,
                "Certain",
                Some(name.clone()),
                format!("Le cookie « {name} » est posé en HTTPS sans l'attribut Secure."),
                Some(sc.clone()),
                "Sans Secure, le cookie peut être envoyé sur une connexion HTTP en clair.",
                "Ajouter l'attribut Secure à tous les cookies posés en HTTPS.",
                Some(614),
            ));
        }
        let sessionish = p.session_cookie.is_match(&name);
        if sessionish && !attrs.contains("httponly") {
            out.push(issue(e, "Cookie de session sans HttpOnly", Severity::Low, "Firm", Some(name.clone()),
                format!("Le cookie « {name} » semble être un cookie de session et n'a pas l'attribut HttpOnly."), Some(sc.clone()),
                "Un script injecté (XSS) peut alors lire le cookie et voler la session.",
                "Ajouter l'attribut HttpOnly aux cookies de session.", Some(1004)));
        }
        if sessionish && !attrs.contains("samesite") {
            out.push(issue(
                e,
                "Cookie sans attribut SameSite",
                Severity::Information,
                "Certain",
                Some(name.clone()),
                format!("Le cookie « {name} » ne précise pas SameSite."),
                Some(sc.clone()),
                "SameSite limite l'envoi du cookie dans les requêtes intersites (CSRF).",
                "Ajouter `SameSite=Lax` (ou `Strict`).",
                Some(1275),
            ));
        }
    }

    // ---- CORS ----
    if let Some(acao) = resp.header("access-control-allow-origin") {
        let creds = resp
            .header("access-control-allow-credentials")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let origin = req.header("origin");
        let reflected = origin.as_deref() == Some(acao.as_str()) && origin.is_some();
        if (acao == "*" || reflected || acao == "null") && creds {
            out.push(issue(e, "CORS permissif avec identifiants", Severity::Medium, "Firm", None,
                format!("Access-Control-Allow-Origin vaut « {acao} » avec Access-Control-Allow-Credentials: true."), Some(format!("Access-Control-Allow-Origin: {acao}")),
                "Un site tiers peut lire les réponses authentifiées de l'utilisateur.",
                "N'autoriser qu'une liste fixe d'origines de confiance ; ne jamais refléter l'en-tête Origin.", Some(942)));
        } else if acao == "*" {
            out.push(issue(
                e,
                "CORS ouvert (*)",
                Severity::Information,
                "Certain",
                None,
                "La ressource est lisible depuis n'importe quelle origine.".into(),
                Some("Access-Control-Allow-Origin: *".into()),
                "Acceptable pour du contenu public ; à vérifier pour une API.",
                "Restreindre les origines si la ressource n'est pas publique.",
                Some(942),
            ));
        }
    }

    // ---- errors / stack traces ----
    for (re, what) in &p.errors {
        if let Some(m) = re.find(&text) {
            out.push(issue(e, "Message d'erreur détaillé", Severity::Low, "Firm", None,
                format!("La réponse contient un message d'erreur ou une trace ({what})."), Some(m.as_str().chars().take(300).collect()),
                "Les messages d'erreur détaillés révèlent la technologie, des chemins et parfois des requêtes SQL.",
                "Afficher une page d'erreur générique et journaliser le détail côté serveur.", Some(209)));
            break;
        }
    }

    // ---- directory listing ----
    if is_html {
        if let Some(m) = p.dir_listing.find(&text) {
            out.push(issue(e, "Listage de répertoire", Severity::Low, "Firm", None,
                "Le serveur liste le contenu d'un répertoire.".into(), Some(m.as_str().into()),
                "Le listage expose des fichiers non prévus pour être publiés (sauvegardes, configuration).",
                "Désactiver l'indexation automatique (Options -Indexes, autoindex off).", Some(548)));
        }
    }

    // ---- private IPs ----
    if let Some(m) = p.private_ip.find(&text) {
        let host_is_private = p.private_ip.is_match(&e.service.host);
        if !host_is_private {
            out.push(issue(
                e,
                "Divulgation d'adresse IP privée",
                Severity::Information,
                "Tentative",
                None,
                "La réponse contient une adresse IP interne.".into(),
                Some(m.as_str().into()),
                "Les adresses internes renseignent sur l'architecture réseau.",
                "Retirer les adresses internes des réponses.",
                Some(200),
            ));
        }
    }

    // ---- passwords ----
    if is_html && p.password_input.is_match(&text) {
        if !secure {
            out.push(issue(
                e,
                "Mot de passe transmis en clair",
                Severity::Medium,
                "Firm",
                None,
                "Un formulaire avec un champ mot de passe est servi en HTTP.".into(),
                None,
                "Le mot de passe peut être intercepté sur le réseau.",
                "Servir l'ensemble du site en HTTPS uniquement.",
                Some(319),
            ));
        } else if let Some(c) = p.form_action.captures(&text) {
            out.push(issue(
                e,
                "Mot de passe transmis en clair",
                Severity::Medium,
                "Tentative",
                None,
                "Un formulaire de mot de passe soumet vers une URL HTTP.".into(),
                Some(c[1].to_string()),
                "Le mot de passe peut être intercepté sur le réseau.",
                "Soumettre les formulaires en HTTPS.",
                Some(319),
            ));
        }
    }
    for (loc, k, _) in http::params(&e.request) {
        if loc == "url" && p.secret_param.is_match(&k) {
            out.push(issue(
                e,
                "Mot de passe dans l'URL",
                Severity::Medium,
                "Firm",
                Some(k.clone()),
                format!("Le paramètre « {k} » transporte un secret dans l'URL."),
                None,
                "Les URL finissent dans l'historique, les journaux serveur et l'en-tête Referer.",
                "Envoyer les secrets dans le corps d'une requête POST.",
                Some(598),
            ));
        }
    }
    if !secure {
        if let Some(a) = req.header("authorization") {
            if a.to_ascii_lowercase().starts_with("basic ") {
                out.push(issue(e, "Authentification Basic en clair", Severity::Medium, "Certain", None,
                    "Des identifiants HTTP Basic sont envoyés sans TLS.".into(), None,
                    "Basic n'est qu'un encodage base64 : les identifiants sont lisibles sur le réseau.",
                    "N'utiliser Basic que sur HTTPS.", Some(319)));
            }
        }
    }

    // ---- mixed content ----
    if secure && is_html {
        if let Some(m) = p.http_script.find(&text) {
            out.push(issue(e, "Contenu mixte", Severity::Low, "Firm", None,
                "Une page HTTPS charge une ressource active en HTTP.".into(), Some(m.as_str().chars().take(200).collect()),
                "Un attaquant réseau peut modifier la ressource HTTP et prendre la main sur la page.",
                "Charger toutes les ressources en HTTPS.", Some(311)));
        }
    }

    // ---- JWT ----
    let req_text = http::latin1(&e.request);
    for m in p
        .jwt
        .find_iter(&req_text)
        .chain(p.jwt.find_iter(&text))
        .take(4)
    {
        let tok = m.as_str();
        let head = tok.split('.').next().unwrap_or("");
        if let Ok(h) = crate::decoder::decode("base64url", head.as_bytes()) {
            let h = String::from_utf8_lossy(&h)
                .to_ascii_lowercase()
                .replace(' ', "");
            if h.contains("\"alg\":\"none\"") {
                out.push(issue(
                    e,
                    "JWT non signé (alg: none)",
                    Severity::High,
                    "Firm",
                    None,
                    "Un jeton JWT utilise l'algorithme « none ».".into(),
                    Some(tok.chars().take(120).collect()),
                    "Un jeton non signé peut être forgé librement si le serveur l'accepte.",
                    "Refuser alg=none côté serveur et imposer l'algorithme attendu.",
                    Some(347),
                ));
            }
        }
        if req.path().contains(tok) {
            out.push(issue(
                e,
                "JWT dans l'URL",
                Severity::Low,
                "Certain",
                None,
                "Un jeton JWT est transmis dans l'URL.".into(),
                Some(tok.chars().take(120).collect()),
                "L'URL fuit dans les journaux et l'en-tête Referer.",
                "Transmettre les jetons dans l'en-tête Authorization.",
                Some(598),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Service;

    fn entry(req: &[u8], resp: &[u8], secure: bool) -> Entry {
        Entry {
            id: 1,
            time: chrono::Utc::now(),
            tool: "proxy".into(),
            service: Service::new("a.com", if secure { 443 } else { 80 }, secure),
            request: req.to_vec(),
            response: Some(resp.to_vec()),
            elapsed_ms: 0,
            remote_ip: None,
            edited: false,
            comment: String::new(),
            highlight: None,
            error: None,
            protocol: None,
        }
    }

    #[test]
    fn finds_header_and_cookie_issues() {
        let e = entry(
            b"GET /?password=x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.1\r\nSet-Cookie: PHPSESSID=1; path=/\r\n\r\n<html><title>x</title><form><input type=password></form>",
            true,
        );
        let names: Vec<String> = check(&e).into_iter().map(|i| i.name).collect();
        for want in [
            "HSTS absent",
            "En-tête anti-clickjacking absent",
            "Divulgation de version (en-têtes)",
            "Cookie sans attribut Secure",
            "Cookie de session sans HttpOnly",
            "Mot de passe dans l'URL",
        ] {
            assert!(
                names.iter().any(|n| n == want),
                "{want} manquant dans {names:?}"
            );
        }
    }

    #[test]
    fn finds_sql_error() {
        let e = entry(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 500 X\r\nContent-Type: text/html\r\nX-Content-Type-Options: nosniff\r\n\r\nYou have an error in your SQL syntax; check", false);
        assert!(check(&e)
            .iter()
            .any(|i| i.name == "Message d'erreur détaillé"));
    }

    #[test]
    fn quiet_on_clean_response() {
        let e = entry(
            b"GET / HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nStrict-Transport-Security: max-age=1\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nServer: nginx\r\n\r\n<html>ok</html>",
            true,
        );
        assert!(
            check(&e).is_empty(),
            "{:?}",
            check(&e).iter().map(|i| &i.name).collect::<Vec<_>>()
        );
    }
}
