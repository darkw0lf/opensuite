//! Issue report (HTML and JSON).

use crate::decoder::html_encode as h;
use crate::state::{App, Issue, Severity};

pub fn severity_fr(s: Severity) -> &'static str {
    match s {
        Severity::High => "Élevée",
        Severity::Medium => "Moyenne",
        Severity::Low => "Faible",
        Severity::Information => "Information",
    }
}

fn colour(s: Severity) -> &'static str {
    match s {
        Severity::High => "#c62828",
        Severity::Medium => "#ef6c00",
        Severity::Low => "#f9a825",
        Severity::Information => "#1565c0",
    }
}

pub fn sorted(issues: &[Issue]) -> Vec<Issue> {
    let mut v = issues.to_vec();
    v.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.name.cmp(&b.name))
            .then(a.origin.cmp(&b.origin))
            .then(a.path.cmp(&b.path))
    });
    v
}

pub fn html(app: &App, title: &str) -> String {
    let issues = sorted(&app.issues.read().unwrap());
    let count = |s: Severity| issues.iter().filter(|i| i.severity == s).count();
    let mut out = String::new();
    out.push_str(&format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>{t}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1000px;margin:2em auto;color:#222;line-height:1.45}}
h1{{margin-bottom:.2em}}.sev{{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:.85em}}
table{{border-collapse:collapse;width:100%;margin:1em 0}}td,th{{border:1px solid #ddd;padding:6px 8px;text-align:left}}
.issue{{border:1px solid #ddd;border-radius:6px;padding:1em 1.2em;margin:1.2em 0}}pre{{background:#f6f6f6;padding:.8em;overflow:auto;white-space:pre-wrap;word-break:break-all;max-height:320px}}
.muted{{color:#666}}</style></head><body>
<h1>{t}</h1><p class="muted">Généré par OpenSuite-rs le {d}</p>
<table><tr><th>Élevée</th><th>Moyenne</th><th>Faible</th><th>Information</th></tr><tr><td>{hi}</td><td>{me}</td><td>{lo}</td><td>{inf}</td></tr></table>
<h2>Synthèse</h2><table><tr><th>Sévérité</th><th>Problème</th><th>URL</th><th>Paramètre</th></tr>"#,
        t = h(title),
        d = chrono::Local::now().format("%d/%m/%Y %H:%M"),
        hi = count(Severity::High),
        me = count(Severity::Medium),
        lo = count(Severity::Low),
        inf = count(Severity::Information),
    ));
    for (n, i) in issues.iter().enumerate() {
        out.push_str(&format!(
            "<tr><td><span class=sev style=\"background:{}\">{}</span></td><td><a href=\"#i{n}\">{}</a></td><td>{}{}</td><td>{}</td></tr>",
            colour(i.severity),
            severity_fr(i.severity),
            h(&i.name),
            h(&i.origin),
            h(&i.path),
            h(i.parameter.as_deref().unwrap_or(""))
        ));
    }
    out.push_str("</table><h2>Détail</h2>");
    for (n, i) in issues.iter().enumerate() {
        out.push_str(&format!(
            "<div class=issue id=\"i{n}\"><h3>{}</h3><p><span class=sev style=\"background:{}\">{}</span> &nbsp;Confiance : {} &nbsp;{}</p><p><b>URL :</b> {}{}</p>",
            h(&i.name),
            colour(i.severity),
            severity_fr(i.severity),
            h(&i.confidence),
            i.cwe.map(|c| format!("<a href=\"https://cwe.mitre.org/data/definitions/{c}.html\">CWE-{c}</a>")).unwrap_or_default(),
            h(&i.origin),
            h(&i.path)
        ));
        if let Some(p) = &i.parameter {
            out.push_str(&format!("<p><b>Paramètre :</b> {}</p>", h(p)));
        }
        out.push_str(&format!("<p>{}</p>", h(&i.detail)));
        if let Some(ev) = &i.evidence {
            out.push_str(&format!("<p><b>Preuve :</b></p><pre>{}</pre>", h(ev)));
        }
        out.push_str(&format!(
            "<p><b>Contexte :</b> {}</p><p><b>Correction :</b> {}</p>",
            h(&i.background),
            h(&i.remediation)
        ));
        if let Some(e) = i.entry.and_then(|id| app.entry(id)) {
            let req = crate::http::latin1(&e.request);
            out.push_str(&format!(
                "<details><summary>Requête</summary><pre>{}</pre></details>",
                h(&req.chars().take(6000).collect::<String>())
            ));
            if let Some(r) = &e.response {
                let text = crate::http::latin1(r);
                out.push_str(&format!(
                    "<details><summary>Réponse</summary><pre>{}</pre></details>",
                    h(&text.chars().take(6000).collect::<String>())
                ));
            }
        }
        out.push_str("</div>");
    }
    out.push_str("</body></html>");
    out
}
