//! Proxy rules: interception conditions and match-and-replace.

use crate::http::{self, Msg, Service};
use crate::scope::{loose_match, Scope};
use serde::{Deserialize, Serialize};

/// One row of an interception rule chain (same vocabulary as the original).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterceptRule {
    pub enabled: bool,
    /// and | or — how this row combines with the rows above it.
    pub op: String,
    /// domain name, ip address, protocol, HTTP method, URL, file extension,
    /// cookie, any header, body, param name, param value,
    /// response code, content type, page title
    pub item: String,
    /// matches | does not match | is http | is https | is in target scope |
    /// is not in target scope
    pub relationship: String,
    #[serde(default)]
    pub condition: String,
}

impl InterceptRule {
    pub fn new(op: &str, item: &str, rel: &str, cond: &str) -> Self {
        InterceptRule {
            enabled: true,
            op: op.into(),
            item: item.into(),
            relationship: rel.into(),
            condition: cond.into(),
        }
    }

    fn test(&self, ctx: &RuleCtx) -> bool {
        let rel = self.relationship.as_str();
        let negate = rel.contains("does not") || rel.starts_with("is not") || rel.contains(" not ");
        let c = &self.condition;
        let req = Msg::new(ctx.request);
        let resp = ctx.response.map(Msg::new);
        let result = match self.item.as_str() {
            "domain name" => loose_match(c, &ctx.svc.host),
            "ip address" => ctx.remote_ip.map(|ip| loose_match(c, ip)).unwrap_or(false),
            "protocol" => (rel == "is https") == ctx.svc.secure,
            "HTTP method" => loose_match(c, &req.method()),
            "URL" => {
                if rel.contains("scope") {
                    ctx.scope.in_scope(ctx.svc, &req.path())
                } else {
                    loose_match(c, &format!("{}{}", ctx.svc.origin(), req.path()))
                }
            }
            "file extension" => {
                let p = req.path();
                let file = p.split('?').next().unwrap_or("");
                let last = file.rsplit('/').next().unwrap_or("");
                let ext = last.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
                // an empty extension never matches a pattern
                !ext.is_empty() && loose_match(c, ext)
            }
            "cookie" => {
                let in_resp = rel.contains("response");
                let vals = if in_resp {
                    resp.map(|r| r.header_all("set-cookie")).unwrap_or_default()
                } else {
                    req.header_all("cookie")
                };
                vals.iter().any(|v| loose_match(c, v))
            }
            "any header" => {
                let m = if rel.contains("response") {
                    resp.as_ref()
                } else {
                    Some(&req)
                };
                m.map(|m| {
                    m.headers()
                        .iter()
                        .any(|(k, v)| loose_match(c, &format!("{k}: {v}")))
                })
                .unwrap_or(false)
            }
            "body" => {
                let raw = if rel.contains("response") {
                    ctx.response
                } else {
                    Some(ctx.request)
                };
                raw.map(|r| loose_match(c, &String::from_utf8_lossy(&http::decoded_body(r))))
                    .unwrap_or(false)
            }
            "param name" => http::params(ctx.request)
                .iter()
                .any(|(_, k, _)| loose_match(c, k)),
            "param value" => http::params(ctx.request)
                .iter()
                .any(|(_, _, v)| loose_match(c, v)),
            "response code" => resp
                .map(|r| loose_match(c, &r.status().to_string()))
                .unwrap_or(false),
            "content type" => resp
                .map(|r| loose_match(c, &r.header("content-type").unwrap_or_default()))
                .unwrap_or(false),
            "page title" => ctx
                .response
                .map(|r| loose_match(c, &http::page_title(r)))
                .unwrap_or(false),
            "request" => {
                if rel.contains("parameters") {
                    !http::params(ctx.request).is_empty()
                } else if rel.contains("intercepted") {
                    ctx.intercepted
                } else {
                    ctx.modified
                }
            }
            _ => false,
        };
        // protocol and scope relationships carry their own sense
        if self.item == "protocol" {
            return result;
        }
        negate != result
    }
}

pub struct RuleCtx<'a> {
    pub svc: &'a Service,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
    pub remote_ip: Option<&'a str>,
    pub scope: &'a Scope,
    pub intercepted: bool,
    pub modified: bool,
}

/// Evaluates a chain left to right. An empty (or all-disabled) chain matches.
pub fn chain_matches(rules: &[InterceptRule], ctx: &RuleCtx) -> bool {
    let mut acc: Option<bool> = None;
    for r in rules.iter().filter(|r| r.enabled) {
        let v = r.test(ctx);
        acc = Some(match acc {
            None => v,
            Some(a) if r.op.eq_ignore_ascii_case("and") => a && v,
            Some(a) => a || v,
        });
    }
    acc.unwrap_or(true)
}

pub fn default_request_rules() -> Vec<InterceptRule> {
    vec![
        InterceptRule::new(
            "and",
            "file extension",
            "does not match",
            r"^(gif|jpg|jpeg|png|css|js|ico|svg|eot|woff|woff2|ttf|webp|map)$",
        ),
        InterceptRule {
            enabled: false,
            ..InterceptRule::new("and", "URL", "is in target scope", "")
        },
    ]
}

pub fn default_response_rules() -> Vec<InterceptRule> {
    vec![
        InterceptRule::new("or", "content type", "matches", "text"),
        InterceptRule {
            enabled: false,
            ..InterceptRule::new("or", "request", "was modified", "")
        },
        InterceptRule {
            enabled: false,
            ..InterceptRule::new("and", "URL", "is in target scope", "")
        },
    ]
}

// ---------------------------------------------------------------------------
// Match and replace
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchReplace {
    pub enabled: bool,
    /// request header | request body | response header | response body | request first line
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub matching: String,
    #[serde(default)]
    pub replace: String,
    #[serde(default)]
    pub literal: bool,
    #[serde(default)]
    pub comment: String,
}

impl MatchReplace {
    fn pattern(&self) -> String {
        if self.literal {
            regex::escape(&self.matching)
        } else {
            self.matching.clone()
        }
    }
    fn regex(&self) -> Option<regex::Regex> {
        regex::Regex::new(&format!("(?m){}", self.pattern())).ok()
    }
    pub fn applies_to_request(&self) -> bool {
        self.kind.starts_with("request")
    }

    pub fn apply(&self, raw: &[u8]) -> Vec<u8> {
        let (he, sep) = http::head_end(raw).unwrap_or((raw.len(), 0));
        let head = http::latin1(&raw[..he]);
        let body = if sep > 0 { &raw[he + sep..] } else { &[][..] };
        match self.kind.as_str() {
            "request first line" => {
                let Some(re) = self.regex() else {
                    return raw.to_vec();
                };
                let (first, rest) = head
                    .split_once('\n')
                    .map(|(a, b)| (a.to_string(), format!("\n{b}")))
                    .unwrap_or((head.clone(), String::new()));
                let first = first.trim_end_matches('\r').to_string();
                let cr = if head.contains("\r\n") { "\r" } else { "" };
                let new_first = re.replace_all(&first, self.replace.as_str()).into_owned();
                let mut out = http::from_latin1(&format!("{new_first}{cr}{rest}"));
                out.extend_from_slice(&raw[he..]);
                out
            }
            k if k.ends_with("header") => {
                let mut lines: Vec<String> = head
                    .split('\n')
                    .map(|l| l.trim_end_matches('\r').to_string())
                    .collect();
                if self.matching.is_empty() {
                    // empty match adds the replacement as a new header
                    if !self.replace.is_empty() {
                        lines.push(self.replace.clone());
                    }
                } else if let Some(re) = self.regex() {
                    let first = lines.remove(0);
                    let mut kept = vec![first];
                    for l in lines {
                        let n = re.replace_all(&l, self.replace.as_str()).into_owned();
                        if !n.trim().is_empty() {
                            kept.push(n);
                        }
                    }
                    lines = kept;
                }
                let mut out = http::from_latin1(&lines.join("\r\n"));
                out.extend_from_slice(b"\r\n\r\n");
                out.extend_from_slice(body);
                out
            }
            _ => {
                let Some(re) = self.regex() else {
                    return raw.to_vec();
                };
                if self.matching.is_empty() {
                    return raw.to_vec();
                }
                let text = http::latin1(body);
                let new_body = re.replace_all(&text, self.replace.as_str()).into_owned();
                if new_body == text {
                    return raw.to_vec();
                }
                let mut out = raw[..he + sep].to_vec();
                out.extend_from_slice(&http::from_latin1(&new_body));
                http::fix_content_length(&out)
            }
        }
    }
}

pub fn apply_all(rules: &[MatchReplace], raw: &[u8], request: bool) -> Vec<u8> {
    let mut cur = raw.to_vec();
    for r in rules
        .iter()
        .filter(|r| r.enabled && r.applies_to_request() == request)
    {
        cur = r.apply(&cur);
    }
    cur
}

pub fn default_match_replace() -> Vec<MatchReplace> {
    let mk = |kind: &str, m: &str, r: &str, c: &str| MatchReplace {
        enabled: false,
        kind: kind.into(),
        matching: m.into(),
        replace: r.into(),
        literal: false,
        comment: c.into(),
    };
    vec![
        mk(
            "request header",
            r"^User-Agent.*$",
            "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
            "Émuler un iPhone",
        ),
        mk(
            "request header",
            r"^If-Modified-Since.*$",
            "",
            "Pas de cache (If-Modified-Since)",
        ),
        mk(
            "request header",
            r"^If-None-Match.*$",
            "",
            "Pas de cache (If-None-Match)",
        ),
        mk(
            "response header",
            r"^Content-Security-Policy.*$",
            "",
            "Retirer la CSP",
        ),
        mk(
            "response header",
            r"^Strict-Transport-Security.*$",
            "",
            "Retirer HSTS",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(svc: &'a Service, req: &'a [u8], scope: &'a Scope) -> RuleCtx<'a> {
        RuleCtx {
            svc,
            request: req,
            response: None,
            remote_ip: None,
            scope,
            intercepted: false,
            modified: false,
        }
    }

    #[test]
    fn default_rules_skip_static_files() {
        let svc = Service::new("a.com", 80, false);
        let scope = Scope::default();
        let rules = default_request_rules();
        assert!(chain_matches(
            &rules,
            &ctx(&svc, b"GET /x.php HTTP/1.1\r\n\r\n", &scope)
        ));
        assert!(chain_matches(
            &rules,
            &ctx(&svc, b"GET / HTTP/1.1\r\n\r\n", &scope)
        ));
        assert!(!chain_matches(
            &rules,
            &ctx(&svc, b"GET /a.png?x=1 HTTP/1.1\r\n\r\n", &scope)
        ));
    }

    #[test]
    fn header_rule_replaces_and_removes() {
        let raw = b"GET / HTTP/1.1\r\nUser-Agent: curl\r\nX-A: 1\r\n\r\n";
        let r = MatchReplace {
            enabled: true,
            kind: "request header".into(),
            matching: "^X-A.*$".into(),
            replace: "".into(),
            literal: false,
            comment: "".into(),
        };
        assert_eq!(r.apply(raw), b"GET / HTTP/1.1\r\nUser-Agent: curl\r\n\r\n");
        let add = MatchReplace {
            matching: "".into(),
            replace: "X-B: 2".into(),
            ..r.clone()
        };
        assert_eq!(
            add.apply(raw),
            b"GET / HTTP/1.1\r\nUser-Agent: curl\r\nX-A: 1\r\nX-B: 2\r\n\r\n"
        );
    }

    #[test]
    fn body_rule_fixes_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let r = MatchReplace {
            enabled: true,
            kind: "response body".into(),
            matching: "hello".into(),
            replace: "bonjour".into(),
            literal: true,
            comment: "".into(),
        };
        let out = r.apply(raw);
        assert_eq!(Msg::new(&out).body(), b"bonjour");
        assert_eq!(
            Msg::new(&out).header("content-length").as_deref(),
            Some("7")
        );
    }
}
