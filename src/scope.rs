//! Target scope: include and exclude rules, as URL prefixes or as
//! protocol / host / port / file regular expressions (the "advanced" form).

use crate::http::Service;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// URL prefix such as `https://app.example.com/api`. When set, the
    /// advanced fields are ignored.
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub subdomains: bool,
    /// any | http | https
    #[serde(default = "any")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub file: String,
}

fn yes() -> bool {
    true
}
fn any() -> String {
    "any".into()
}

/// A regex that does not compile falls back to a case-insensitive substring
/// test, so a half-typed pattern does not take everything out of scope.
pub fn loose_match(pattern: &str, value: &str) -> bool {
    if pattern.trim().is_empty() {
        return true;
    }
    match regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
    {
        Ok(re) => re.is_match(value),
        Err(_) => value.to_lowercase().contains(&pattern.to_lowercase()),
    }
}

/// Normalises what a user typed into a prefix: adds nothing, strips the
/// fragment, lower-cases scheme and host. None when it is not a URL.
pub fn normalise_prefix(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let has_scheme = t.contains("://");
    let u = url::Url::parse(&if has_scheme {
        t.to_string()
    } else {
        format!("http://{t}")
    })
    .ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    let mut s = String::new();
    if has_scheme {
        s.push_str(u.scheme());
        s.push_str("://");
    }
    s.push_str(&host);
    if let Some(p) = u.port() {
        s.push_str(&format!(":{p}"));
    }
    let path = u.path();
    if path != "/" || t.ends_with('/') {
        s.push_str(path);
    }
    Some(s)
}

impl Rule {
    pub fn prefix(p: &str, subdomains: bool) -> Option<Rule> {
        Some(Rule {
            enabled: true,
            prefix: Some(normalise_prefix(p)?),
            subdomains,
            protocol: any(),
            ..Default::default()
        })
    }

    pub fn matches(&self, svc: &Service, path: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(prefix) = &self.prefix {
            return self.matches_prefix(prefix, svc, path);
        }
        match self.protocol.to_ascii_lowercase().as_str() {
            "http" if svc.secure => return false,
            "https" if !svc.secure => return false,
            _ => {}
        }
        let file = path.split('?').next().unwrap_or("");
        loose_match(&self.host, &svc.host)
            && loose_match(&self.port, &svc.port.to_string())
            && loose_match(&self.file, file)
    }

    fn matches_prefix(&self, prefix: &str, svc: &Service, path: &str) -> bool {
        let has_scheme = prefix.contains("://");
        let Ok(u) = url::Url::parse(&if has_scheme {
            prefix.to_string()
        } else {
            format!("http://{prefix}")
        }) else {
            return false;
        };
        let Some(host) = u.host_str() else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        if has_scheme && svc.secure != (u.scheme() == "https") {
            return false;
        }
        if svc.host != host && !(self.subdomains && svc.host.ends_with(&format!(".{host}"))) {
            return false;
        }
        let port = if has_scheme {
            u.port_or_known_default()
        } else {
            u.port()
        };
        if let Some(p) = port {
            if svc.port != p {
                return false;
            }
        }
        let pp = u.path();
        if pp.is_empty() || pp == "/" {
            return true;
        }
        let path = if path.is_empty() { "/" } else { path };
        path.starts_with(pp)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default)]
    pub include: Vec<Rule>,
    #[serde(default)]
    pub exclude: Vec<Rule>,
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        !self.include.iter().any(|r| r.enabled)
    }
    pub fn in_scope(&self, svc: &Service, path: &str) -> bool {
        self.include.iter().any(|r| r.matches(svc, path))
            && !self.exclude.iter().any(|r| r.matches(svc, path))
    }
    /// With an empty scope everything counts (the original's "no scope set" behaviour for passive checks).
    pub fn in_scope_or_empty(&self, svc: &Service, path: &str) -> bool {
        self.is_empty() || self.in_scope(svc, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_rules() {
        let mut s = Scope::default();
        s.include
            .push(Rule::prefix("https://example.com/app", true).unwrap());
        s.exclude
            .push(Rule::prefix("https://example.com/app/logout", false).unwrap());
        let svc = Service::new("example.com", 443, true);
        assert!(s.in_scope(&svc, "/app/x"));
        assert!(!s.in_scope(&svc, "/other"));
        assert!(!s.in_scope(&svc, "/app/logout"));
        assert!(s.in_scope(&Service::new("api.example.com", 443, true), "/app"));
        assert!(!s.in_scope(&Service::new("example.com", 80, false), "/app"));
        assert!(!s.in_scope(&Service::new("evilexample.com", 443, true), "/app"));
    }

    #[test]
    fn advanced_rules() {
        let r = Rule {
            enabled: true,
            protocol: "https".into(),
            host: r"^.*\.test$".into(),
            ..Default::default()
        };
        assert!(r.matches(&Service::new("a.test", 443, true), "/"));
        assert!(!r.matches(&Service::new("a.test", 80, false), "/"));
        // bad regex falls back to substring
        let r = Rule {
            enabled: true,
            protocol: "any".into(),
            host: "exa(".into(),
            ..Default::default()
        };
        assert!(r.matches(&Service::new("exa(mple", 80, false), "/"));
    }

    #[test]
    fn host_only_prefix() {
        let r = Rule::prefix("example.com", false).unwrap();
        assert!(r.matches(&Service::new("example.com", 8080, false), "/x"));
    }
}
