//! Intruder: automated payload-based request fuzzing.
//!
//! A template is a raw request with insertion points marked by the `§` sign in
//! pairs — the text between a pair is that point's baseline value. The four
//! classic attack types decide how payload sets fill those points:
//!
//! - **Sniper** — one set, one point at a time (others keep their baseline).
//! - **Battering ram** — one set, the same payload in every point at once.
//! - **Pitchfork** — one set per point, advanced in lockstep.
//! - **Cluster bomb** — one set per point, every combination (cartesian product).

use crate::client;
use crate::decoder;
use crate::http::{self, Msg, Service};
use crate::state::{App, Entry};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const MARKER: char = '§';

/// A template split into literal runs and insertion points.
pub struct Template {
    segments: Vec<Seg>,
    pub points: usize,
}

enum Seg {
    Literal(Vec<u8>),
    Point(String),
}

impl Template {
    /// Parses `§value§` pairs out of a raw request.
    pub fn parse(raw: &[u8]) -> anyhow::Result<Template> {
        let marker = {
            let mut b = [0u8; 4];
            MARKER.encode_utf8(&mut b).as_bytes().to_vec()
        };
        let mut segments = Vec::new();
        let mut points = 0;
        let mut i = 0;
        let mut lit = Vec::new();
        let mut positions: Vec<usize> = Vec::new();
        while i < raw.len() {
            if raw[i..].starts_with(&marker) {
                positions.push(i);
                if positions.len() % 2 == 0 {
                    // closing marker: the run since the opening one is a point
                    segments.push(Seg::Literal(std::mem::take(&mut lit)));
                    let open = positions[positions.len() - 2] + marker.len();
                    let close = i;
                    segments.push(Seg::Point(http::latin1(&raw[open..close])));
                    points += 1;
                }
                i += marker.len();
                continue;
            }
            // only accumulate into `lit` when outside a point
            if positions.len() % 2 == 0 {
                lit.push(raw[i]);
            }
            i += 1;
        }
        if positions.len() % 2 != 0 {
            anyhow::bail!("marqueur § non fermé : il en faut un nombre pair");
        }
        segments.push(Seg::Literal(lit));
        Ok(Template { segments, points })
    }

    /// The default values of each point, in order.
    pub fn defaults(&self) -> Vec<String> {
        self.segments
            .iter()
            .filter_map(|s| match s {
                Seg::Point(d) => Some(d.clone()),
                _ => None,
            })
            .collect()
    }

    /// Builds a concrete request, one payload per point.
    pub fn build(&self, payloads: &[String]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut p = 0;
        for seg in &self.segments {
            match seg {
                Seg::Literal(b) => out.extend_from_slice(b),
                Seg::Point(def) => {
                    let v = payloads.get(p).map(|s| s.as_str()).unwrap_or(def.as_str());
                    out.extend_from_slice(&http::from_latin1(v));
                    p += 1;
                }
            }
        }
        out
    }

    /// The template with markers removed (the baseline request).
    #[allow(dead_code)]
    pub fn baseline(&self) -> Vec<u8> {
        self.build(&self.defaults())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttackType {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

/// How a payload set is generated.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum PayloadSpec {
    List {
        items: Vec<String>,
    },
    Numbers {
        from: i64,
        to: i64,
        #[serde(default = "one")]
        step: i64,
    },
    /// Every string of length min..=max over `charset`.
    Brute {
        charset: String,
        min: usize,
        max: usize,
    },
}
fn one() -> i64 {
    1
}

const EXPAND_CAP: usize = 200_000;

impl PayloadSpec {
    fn expand(&self) -> Vec<String> {
        match self {
            PayloadSpec::List { items } => items.clone(),
            PayloadSpec::Numbers { from, to, step } => {
                let step = if *step == 0 { 1 } else { *step };
                let mut out = Vec::new();
                let mut n = *from;
                while (step > 0 && n <= *to) || (step < 0 && n >= *to) {
                    out.push(n.to_string());
                    if out.len() >= EXPAND_CAP {
                        break;
                    }
                    n += step;
                }
                out
            }
            PayloadSpec::Brute { charset, min, max } => {
                let chars: Vec<char> = charset.chars().collect();
                let mut out = Vec::new();
                if chars.is_empty() {
                    return out;
                }
                for len in *min..=*max {
                    if len == 0 {
                        out.push(String::new());
                        continue;
                    }
                    let mut idx = vec![0usize; len];
                    loop {
                        out.push(idx.iter().map(|&i| chars[i]).collect());
                        if out.len() >= EXPAND_CAP {
                            return out;
                        }
                        let mut k = len;
                        loop {
                            if k == 0 {
                                break;
                            }
                            k -= 1;
                            idx[k] += 1;
                            if idx[k] < chars.len() {
                                break;
                            }
                            idx[k] = 0;
                            if k == 0 {
                                // overflowed the most significant digit
                                k = usize::MAX;
                                break;
                            }
                        }
                        if k == usize::MAX {
                            break;
                        }
                    }
                }
                out
            }
        }
    }
}

/// One transformation applied to a payload before it is placed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Rule {
    Prefix {
        value: String,
    },
    Suffix {
        value: String,
    },
    /// Encode with a decoder transform name (url, base64, html…).
    Encode {
        kind: String,
    },
    Hash {
        kind: String,
    },
    Case {
        upper: bool,
    },
    Replace {
        regex: String,
        with: String,
    },
}

impl Rule {
    fn apply(&self, s: String) -> String {
        match self {
            Rule::Prefix { value } => format!("{value}{s}"),
            Rule::Suffix { value } => format!("{s}{value}"),
            Rule::Encode { kind } => decoder::encode(kind, s.as_bytes())
                .map(|b| http::latin1(&b))
                .unwrap_or(s),
            Rule::Hash { kind } => decoder::hash(kind, s.as_bytes()).unwrap_or(s),
            Rule::Case { upper } => {
                if *upper {
                    s.to_uppercase()
                } else {
                    s.to_lowercase()
                }
            }
            Rule::Replace { regex, with } => regex::Regex::new(regex)
                .map(|re| re.replace_all(&s, with.as_str()).into_owned())
                .unwrap_or(s),
        }
    }
}

fn process(mut s: String, rules: &[Rule]) -> String {
    for r in rules {
        s = r.apply(s);
    }
    s
}

#[derive(Clone, Debug, Deserialize)]
pub struct AttackConfig {
    pub service: Service,
    /// Raw request with `§` markers, base64.
    pub template: String,
    pub attack_type: AttackType,
    pub payload_sets: Vec<PayloadSpec>,
    #[serde(default)]
    pub processing: Vec<Rule>,
    #[serde(default)]
    pub grep_match: Vec<String>,
    #[serde(default)]
    pub grep_extract: Vec<String>,
    #[serde(default = "concurrency")]
    pub concurrency: usize,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default = "yes")]
    pub fix_content_length: bool,
    #[serde(default = "max_requests")]
    pub max_requests: usize,
    #[serde(default)]
    pub name: Option<String>,
}
fn concurrency() -> usize {
    10
}
fn yes() -> bool {
    true
}
fn max_requests() -> usize {
    5000
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttackResult {
    pub index: usize,
    pub payloads: Vec<String>,
    pub status: u16,
    pub length: usize,
    pub words: usize,
    pub elapsed_ms: u64,
    pub grep: Vec<bool>,
    pub extract: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(skip)]
    pub request: Vec<u8>,
    #[serde(skip)]
    pub response: Vec<u8>,
}

#[derive(Serialize)]
pub struct Attack {
    pub id: u64,
    pub name: String,
    pub service: Service,
    pub attack_type: AttackType,
    pub created: chrono::DateTime<chrono::Utc>,
    /// running | finished | cancelled | failed
    pub state: String,
    pub total: usize,
    pub done: usize,
    pub grep_match: Vec<String>,
    pub grep_extract: Vec<String>,
    pub message: String,
    pub results: Vec<AttackResult>,
    #[serde(skip)]
    pub cancel: Arc<AtomicBool>,
}

/// Expands an attack's payload sets into the list of per-point payload tuples.
#[allow(clippy::needless_range_loop)]
fn combinations(cfg: &AttackConfig, points: usize) -> anyhow::Result<Vec<Vec<String>>> {
    if points == 0 {
        anyhow::bail!("aucune position : entourez une valeur de deux « § »");
    }
    if cfg.payload_sets.is_empty() {
        anyhow::bail!("aucun jeu de payloads");
    }
    let sets: Vec<Vec<String>> = cfg.payload_sets.iter().map(|s| s.expand()).collect();
    let cap = cfg.max_requests.max(1);
    let mut out: Vec<Vec<String>> = Vec::new();
    match cfg.attack_type {
        AttackType::Sniper => {
            let set = &sets[0];
            for point in 0..points {
                for pl in set {
                    let mut combo = vec![String::new(); points];
                    // other points keep their default (empty here = use default in build)
                    for (j, c) in combo.iter_mut().enumerate() {
                        if j == point {
                            *c = process(pl.clone(), &cfg.processing);
                        } else {
                            // sentinel: reuse default — represented by the template default
                            *c = SENTINEL.to_string();
                        }
                    }
                    out.push(combo);
                    if out.len() >= cap {
                        return Ok(out);
                    }
                }
            }
        }
        AttackType::BatteringRam => {
            for pl in &sets[0] {
                let v = process(pl.clone(), &cfg.processing);
                out.push(vec![v; points]);
                if out.len() >= cap {
                    break;
                }
            }
        }
        AttackType::Pitchfork => {
            if sets.len() < points {
                anyhow::bail!("Pitchfork : il faut un jeu de payloads par position ({points})");
            }
            let len = sets.iter().take(points).map(|s| s.len()).min().unwrap_or(0);
            for i in 0..len {
                let combo: Vec<String> = (0..points)
                    .map(|p| process(sets[p][i].clone(), &cfg.processing))
                    .collect();
                out.push(combo);
                if out.len() >= cap {
                    break;
                }
            }
        }
        AttackType::ClusterBomb => {
            if sets.len() < points {
                anyhow::bail!("Cluster bomb : il faut un jeu de payloads par position ({points})");
            }
            let mut idx = vec![0usize; points];
            let lens: Vec<usize> = sets.iter().take(points).map(|s| s.len()).collect();
            if lens.contains(&0) {
                return Ok(out);
            }
            loop {
                let combo: Vec<String> = (0..points)
                    .map(|p| process(sets[p][idx[p]].clone(), &cfg.processing))
                    .collect();
                out.push(combo);
                if out.len() >= cap {
                    break;
                }
                let mut k = points;
                loop {
                    if k == 0 {
                        return Ok(out);
                    }
                    k -= 1;
                    idx[k] += 1;
                    if idx[k] < lens[k] {
                        break;
                    }
                    idx[k] = 0;
                    if k == 0 {
                        return Ok(out);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Marks "keep the point's default value" in a sniper combo.
const SENTINEL: &str = "\u{0}\u{0}OPENSUITE_DEFAULT\u{0}\u{0}";

fn resolve<'a>(combo: &'a [String], defaults: &'a [String]) -> Vec<String> {
    combo
        .iter()
        .enumerate()
        .map(|(i, v)| {
            if v == SENTINEL {
                defaults.get(i).cloned().unwrap_or_default()
            } else {
                v.clone()
            }
        })
        .collect()
}

/// The payload values shown to the user for a result (sentinels hidden).
fn display_payloads(combo: &[String], defaults: &[String], attack: AttackType) -> Vec<String> {
    match attack {
        AttackType::Sniper => {
            // the single changed point
            combo
                .iter()
                .enumerate()
                .find(|(_, v)| *v != SENTINEL)
                .map(|(i, v)| vec![format!("#{}: {}", i + 1, v)])
                .unwrap_or_else(|| vec![defaults.join(", ")])
        }
        _ => combo.to_vec(),
    }
}

pub fn start(app: Arc<App>, cfg: AttackConfig) -> anyhow::Result<u64> {
    let raw = base64_decode(&cfg.template)?;
    let template = Template::parse(&raw)?;
    let defaults = template.defaults();
    let combos = combinations(&cfg, template.points)?;
    let total = combos.len();
    let id = app.next_id();
    let name = cfg.name.clone().unwrap_or_else(|| format!("Attaque {id}"));
    let cancel = Arc::new(AtomicBool::new(false));
    app.attacks.write().unwrap().insert(
        id,
        Attack {
            id,
            name,
            service: cfg.service.clone(),
            attack_type: cfg.attack_type,
            created: chrono::Utc::now(),
            state: "running".into(),
            total,
            done: 0,
            grep_match: cfg.grep_match.clone(),
            grep_extract: cfg.grep_extract.clone(),
            message: String::new(),
            results: Vec::new(),
            cancel: cancel.clone(),
        },
    );
    app.emit("intruder", serde_json::json!({ "id": id }));

    tokio::spawn(async move {
        let extract_res: Vec<regex::Regex> = cfg
            .grep_extract
            .iter()
            .filter_map(|r| regex::Regex::new(r).ok())
            .collect();
        let timeout = Duration::from_secs(app.config.read().unwrap().timeout_secs);
        let done = Arc::new(AtomicUsize::new(0));
        let concurrency = cfg.concurrency.clamp(1, 64);
        use futures::stream::StreamExt;
        let template = Arc::new(template);
        let defaults = Arc::new(defaults);
        let cfg = Arc::new(cfg);

        let stream = futures::stream::iter(combos.into_iter().enumerate().map(|(index, combo)| {
            let app = app.clone();
            let cfg = cfg.clone();
            let template = template.clone();
            let defaults = defaults.clone();
            let extract_res = extract_res.clone();
            let done = done.clone();
            let cancel = cancel.clone();
            async move {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                if cfg.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(cfg.delay_ms)).await;
                }
                let resolved = resolve(&combo, &defaults);
                let mut req = template.build(&resolved);
                if cfg.fix_content_length {
                    req = http::fix_content_length(&req);
                }
                let (status, length, words, elapsed, grep, extract, resp, error) =
                    match client::send(&cfg.service, &req, timeout).await {
                        Ok(x) => {
                            let m = Msg::new(&x.response);
                            let body = http::decoded_body(&x.response);
                            let text = String::from_utf8_lossy(&body);
                            let hay = String::from_utf8_lossy(&x.response);
                            let grep: Vec<bool> = cfg
                                .grep_match
                                .iter()
                                .map(|g| hay.contains(g.as_str()))
                                .collect();
                            let extract: Vec<String> = extract_res
                                .iter()
                                .map(|re| {
                                    re.captures(&text)
                                        .and_then(|c| c.get(1).or_else(|| c.get(0)))
                                        .map(|m| m.as_str().chars().take(120).collect())
                                        .unwrap_or_default()
                                })
                                .collect();
                            let words = text.split_whitespace().count();
                            (
                                m.status(),
                                x.response.len(),
                                words,
                                x.elapsed_ms,
                                grep,
                                extract,
                                x.response,
                                None,
                            )
                        }
                        Err(e) => (
                            0,
                            0,
                            0,
                            0,
                            vec![false; cfg.grep_match.len()],
                            vec![String::new(); extract_res.len()],
                            Vec::new(),
                            Some(format!("{e:#}")),
                        ),
                    };
                let result = AttackResult {
                    index,
                    payloads: display_payloads(&combo, &defaults, cfg.attack_type),
                    status,
                    length,
                    words,
                    elapsed_ms: elapsed,
                    grep,
                    extract,
                    error,
                    request: req,
                    response: resp,
                };
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(a) = app.attacks.write().unwrap().get_mut(&id) {
                    a.done = n;
                    a.results.push(result);
                }
                if n % 20 == 0 || n == total {
                    app.emit("intruder", serde_json::json!({ "id": id, "done": n }));
                }
            }
        }));
        stream
            .buffer_unordered(concurrency)
            .collect::<Vec<_>>()
            .await;

        if let Some(a) = app.attacks.write().unwrap().get_mut(&id) {
            a.results.sort_by_key(|r| r.index);
            a.state = if a.cancel.load(Ordering::Relaxed) {
                "cancelled".into()
            } else {
                "finished".into()
            };
        }
        app.emit(
            "intruder",
            serde_json::json!({ "id": id, "state": "finished" }),
        );
    });
    Ok(id)
}

/// Copies one attack result into the history so it can go to the repeater.
pub fn result_to_entry(a: &Attack, r: &AttackResult) -> Entry {
    Entry {
        id: 0,
        time: chrono::Utc::now(),
        tool: "intruder".into(),
        service: a.service.clone(),
        request: r.request.clone(),
        response: if r.response.is_empty() {
            None
        } else {
            Some(r.response.clone())
        },
        elapsed_ms: r.elapsed_ms,
        remote_ip: None,
        edited: false,
        comment: format!("Intruder : {}", r.payloads.join(" / ")),
        highlight: None,
        error: r.error.clone(),
        protocol: None,
    }
}

fn base64_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| anyhow::anyhow!("base64 : {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_positions() {
        let t = Template::parse(b"GET /?a=\xc2\xa7x\xc2\xa7&b=\xc2\xa7y\xc2\xa7 HTTP/1.1\r\n\r\n")
            .unwrap();
        assert_eq!(t.points, 2);
        assert_eq!(t.defaults(), vec!["x", "y"]);
        assert_eq!(t.baseline(), b"GET /?a=x&b=y HTTP/1.1\r\n\r\n");
        assert_eq!(
            t.build(&["1".into(), "2".into()]),
            b"GET /?a=1&b=2 HTTP/1.1\r\n\r\n"
        );
    }

    #[test]
    fn unbalanced_markers_error() {
        assert!(Template::parse("GET /?a=§x HTTP/1.1".as_bytes()).is_err());
    }

    fn cfg(attack: AttackType, sets: Vec<PayloadSpec>) -> AttackConfig {
        AttackConfig {
            service: Service::new("h", 80, false),
            template: String::new(),
            attack_type: attack,
            payload_sets: sets,
            processing: vec![],
            grep_match: vec![],
            grep_extract: vec![],
            concurrency: 1,
            delay_ms: 0,
            fix_content_length: false,
            max_requests: 100000,
            name: None,
        }
    }

    #[test]
    fn sniper_counts() {
        let c = cfg(
            AttackType::Sniper,
            vec![PayloadSpec::List {
                items: vec!["a".into(), "b".into()],
            }],
        );
        // 2 points × 2 payloads = 4
        let combos = combinations(&c, 2).unwrap();
        assert_eq!(combos.len(), 4);
        // each combo changes exactly one point
        for combo in &combos {
            assert_eq!(combo.iter().filter(|v| *v != SENTINEL).count(), 1);
        }
    }

    #[test]
    fn clusterbomb_product() {
        let c = cfg(
            AttackType::ClusterBomb,
            vec![
                PayloadSpec::List {
                    items: vec!["1".into(), "2".into()],
                },
                PayloadSpec::Numbers {
                    from: 1,
                    to: 3,
                    step: 1,
                },
            ],
        );
        let combos = combinations(&c, 2).unwrap();
        assert_eq!(combos.len(), 6); // 2 × 3
        assert_eq!(combos[0], vec!["1", "1"]);
        assert_eq!(combos[5], vec!["2", "3"]);
    }

    #[test]
    fn pitchfork_lockstep() {
        let c = cfg(
            AttackType::Pitchfork,
            vec![
                PayloadSpec::List {
                    items: vec!["a".into(), "b".into(), "c".into()],
                },
                PayloadSpec::List {
                    items: vec!["1".into(), "2".into()],
                },
            ],
        );
        let combos = combinations(&c, 2).unwrap();
        assert_eq!(combos.len(), 2); // min(3,2)
        assert_eq!(combos[1], vec!["b", "2"]);
    }

    #[test]
    fn brute_force_expands() {
        let s = PayloadSpec::Brute {
            charset: "ab".into(),
            min: 1,
            max: 2,
        };
        let v = s.expand();
        assert_eq!(v, vec!["a", "b", "aa", "ab", "ba", "bb"]);
    }

    #[test]
    fn processing_chain() {
        let rules = vec![
            Rule::Prefix { value: "<".into() },
            Rule::Suffix { value: ">".into() },
            Rule::Encode { kind: "url".into() },
        ];
        assert_eq!(process("a b".into(), &rules), "%3ca%20b%3e");
    }
}
