//! Sequencer: randomness analysis of session tokens.
//!
//! Tokens are either pasted in or captured live by repeating one request and
//! extracting a value (a cookie, a response header, or a regex group). The
//! analysis reports per-character-position Shannon entropy and a conservative
//! estimate of the effective bits, plus length and duplicate statistics — it
//! does not claim a single "quality score", which would overstate certainty.

use crate::client;
use crate::http::{self, Msg, Service};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Where to find the token in a response.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Location {
    Cookie {
        name: String,
    },
    Header {
        name: String,
    },
    /// First capture group of a regex run over the whole raw response.
    Regex {
        pattern: String,
    },
}

impl Location {
    pub fn extract(&self, response: &[u8]) -> Option<String> {
        let m = Msg::new(response);
        match self {
            Location::Cookie { name } => {
                for sc in m.header_all("set-cookie") {
                    let (k, rest) = sc.split_once('=')?;
                    if k.trim().eq_ignore_ascii_case(name) {
                        return Some(rest.split(';').next().unwrap_or("").trim().to_string());
                    }
                }
                None
            }
            Location::Header { name } => m.header(name),
            Location::Regex { pattern } => {
                let re = regex::Regex::new(pattern).ok()?;
                let text = http::latin1(response);
                re.captures(&text)
                    .and_then(|c| c.get(1).or_else(|| c.get(0)))
                    .map(|x| x.as_str().to_string())
            }
        }
    }
}

#[derive(Serialize)]
pub struct Analysis {
    pub count: usize,
    pub unique: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub charset_size: usize,
    pub charset: String,
    /// Shannon entropy (bits) at each character position, for the common length.
    pub position_entropy: Vec<f64>,
    /// Sum of per-position entropy: an estimate of effective bits.
    pub effective_bits: f64,
    /// Bits if every character were uniform over the charset (upper bound).
    pub max_bits: f64,
    pub common_length: usize,
    pub notes: Vec<String>,
}

pub fn analyze(tokens: &[String]) -> Analysis {
    let count = tokens.len();
    let unique = tokens.iter().collect::<HashSet<_>>().len();
    let lens: Vec<usize> = tokens.iter().map(|t| t.chars().count()).collect();
    let min_len = lens.iter().copied().min().unwrap_or(0);
    let max_len = lens.iter().copied().max().unwrap_or(0);
    let mut charset: HashSet<char> = HashSet::new();
    for t in tokens {
        charset.extend(t.chars());
    }
    let charset_size = charset.len();

    // analyse at the most common token length
    let mut len_counts: HashMap<usize, usize> = HashMap::new();
    for &l in &lens {
        *len_counts.entry(l).or_default() += 1;
    }
    let common_length = len_counts
        .iter()
        .max_by_key(|(_, &c)| c)
        .map(|(&l, _)| l)
        .unwrap_or(0);

    let same_len: Vec<&String> = tokens
        .iter()
        .filter(|t| t.chars().count() == common_length)
        .collect();

    let mut position_entropy = Vec::new();
    for pos in 0..common_length {
        let mut freq: HashMap<char, usize> = HashMap::new();
        for t in &same_len {
            if let Some(c) = t.chars().nth(pos) {
                *freq.entry(c).or_default() += 1;
            }
        }
        let n = same_len.len() as f64;
        let h: f64 = freq
            .values()
            .map(|&c| {
                let p = c as f64 / n;
                -p * p.log2()
            })
            .sum();
        position_entropy.push(h);
    }
    let effective_bits: f64 = position_entropy.iter().sum();
    let max_bits = common_length as f64 * (charset_size.max(1) as f64).log2();

    let mut notes = Vec::new();
    if count < 100 {
        notes.push(format!(
            "Échantillon faible ({count}) : collectez au moins quelques centaines de jetons pour une estimation fiable."
        ));
    }
    if unique < count {
        notes.push(format!(
            "{} jeton(s) en double sur {count} : des collisions sont un signe de faiblesse.",
            count - unique
        ));
    }
    if min_len != max_len {
        notes.push(format!(
            "Longueur variable ({min_len} à {max_len}) : l'analyse par position porte sur les jetons de longueur {common_length}."
        ));
    }
    if common_length > 0 && effective_bits < max_bits * 0.6 {
        notes.push(
            "L'entropie effective est nettement inférieure au maximum : certaines positions sont prévisibles (préfixe fixe, horodatage, compteur ?)."
                .into(),
        );
    }
    notes.push(
        "L'entropie par position est une borne supérieure de l'aléa réel : elle ne détecte pas les corrélations entre positions.".into(),
    );

    Analysis {
        count,
        unique,
        min_len,
        max_len,
        charset_size,
        charset: {
            let mut v: Vec<char> = charset.into_iter().collect();
            v.sort_unstable();
            v.into_iter().collect()
        },
        position_entropy,
        effective_bits,
        max_bits,
        common_length,
        notes,
    }
}

#[derive(Serialize, Default)]
pub struct CaptureStatus {
    pub id: u64,
    pub target: usize,
    pub collected: usize,
    /// running | finished | failed
    pub state: String,
    pub message: String,
    pub tokens: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CaptureRequest {
    pub service: Service,
    /// Base request (base64) repeated to harvest tokens.
    pub request: String,
    pub location: Location,
    pub count: usize,
    #[serde(default = "concurrency")]
    pub concurrency: usize,
}
fn concurrency() -> usize {
    4
}

/// Harvests `count` tokens by repeating a request, in the background.
pub fn capture(app: Arc<crate::state::App>, req: CaptureRequest) -> anyhow::Result<u64> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(&req.request)?;
    let id = app.next_id();
    app.captures.write().unwrap().insert(
        id,
        CaptureStatus {
            id,
            target: req.count,
            collected: 0,
            state: "running".into(),
            message: String::new(),
            tokens: Vec::new(),
        },
    );
    app.emit("sequencer", serde_json::json!({ "id": id }));
    tokio::spawn(async move {
        let timeout = Duration::from_secs(app.config.read().unwrap().timeout_secs);
        let loc = Arc::new(req.location);
        let raw = Arc::new(raw);
        let svc = Arc::new(req.service);
        let got = Arc::new(AtomicUsize::new(0));
        use futures::stream::StreamExt;
        let conc = req.concurrency.clamp(1, 16);
        futures::stream::iter(0..req.count)
            .map(|_| {
                let app = app.clone();
                let loc = loc.clone();
                let raw = raw.clone();
                let svc = svc.clone();
                let got = got.clone();
                async move {
                    if let Ok(x) = client::send(&svc, &raw, timeout).await {
                        if let Some(tok) = loc.extract(&x.response) {
                            let n = got.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(s) = app.captures.write().unwrap().get_mut(&id) {
                                s.tokens.push(tok);
                                s.collected = s.tokens.len();
                            }
                            if n % 25 == 0 {
                                app.emit(
                                    "sequencer",
                                    serde_json::json!({ "id": id, "collected": n }),
                                );
                            }
                        }
                    }
                }
            })
            .buffer_unordered(conc)
            .collect::<Vec<_>>()
            .await;
        if let Some(s) = app.captures.write().unwrap().get_mut(&id) {
            s.state = "finished".into();
            if s.tokens.is_empty() {
                s.message =
                    "Aucun jeton extrait : vérifiez l'emplacement (cookie/en-tête/regex).".into();
                s.state = "failed".into();
            }
        }
        app.emit(
            "sequencer",
            serde_json::json!({ "id": id, "state": "finished" }),
        );
    });
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cookie() {
        let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: SID=abc123; Path=/; HttpOnly\r\n\r\n";
        let loc = Location::Cookie { name: "SID".into() };
        assert_eq!(loc.extract(resp).as_deref(), Some("abc123"));
    }

    #[test]
    fn entropy_of_constant_is_zero() {
        let toks = vec!["AAAA".to_string(); 50];
        let a = analyze(&toks);
        assert_eq!(a.effective_bits, 0.0);
        assert_eq!(a.unique, 1);
    }

    #[test]
    fn entropy_of_random_positions() {
        // position 0 fixed 'x', positions 1-2 alternate — nonzero but < max
        let toks: Vec<String> = (0..100)
            .map(|i| format!("x{}{}", i % 2, (i / 2) % 2))
            .collect();
        let a = analyze(&toks);
        assert_eq!(a.common_length, 3);
        assert!(a.position_entropy[0].abs() < 1e-9); // fixed
        assert!(a.position_entropy[1] > 0.9 && a.position_entropy[1] <= 1.0);
        assert!(a.effective_bits < a.max_bits);
    }
}
