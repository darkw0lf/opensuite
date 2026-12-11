//! Comparer: a token diff over words or bytes. Modest inputs get a real LCS;
//! past the budget the tokens become lines, and past that a prefix/suffix
//! split, so two large responses can never hang the tool.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Same,
    Deleted,
    Added,
    Modified,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Block {
    pub kind: Kind,
    pub left: String,
    pub right: String,
}

const MAX_TOKENS: usize = 20_000;
const CELL_BUDGET: usize = 4_000_000;

fn words(s: &str) -> Vec<&str> {
    // split keeping separators: runs of alphanumerics, runs of whitespace, single punctuation
    let mut out = Vec::new();
    let mut start = 0;
    let mut prev: Option<u8> = None;
    let class = |c: char| -> u8 {
        if c.is_alphanumeric() || c == '_' {
            0
        } else if c.is_whitespace() {
            1
        } else {
            2
        }
    };
    for (i, c) in s.char_indices() {
        let k = class(c);
        if let Some(p) = prev {
            if p != k || k == 2 {
                out.push(&s[start..i]);
                start = i;
            }
        }
        prev = Some(k);
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn chars(s: &str) -> Vec<&str> {
    s.char_indices()
        .map(|(i, c)| &s[i..i + c.len_utf8()])
        .collect()
}

fn lines(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

/// Compares two texts. `by_words` false compares character by character.
pub fn compare(a: &str, b: &str, by_words: bool) -> Vec<Block> {
    let mut ta = if by_words { words(a) } else { chars(a) };
    let mut tb = if by_words { words(b) } else { chars(b) };
    if ta.len() > MAX_TOKENS
        || tb.len() > MAX_TOKENS
        || ta.len().saturating_mul(tb.len()) > CELL_BUDGET
    {
        ta = lines(a);
        tb = lines(b);
    }
    // trim common prefix and suffix first: cheap and shrinks the table
    let mut pre = 0;
    while pre < ta.len() && pre < tb.len() && ta[pre] == tb[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < ta.len() - pre
        && suf < tb.len() - pre
        && ta[ta.len() - 1 - suf] == tb[tb.len() - 1 - suf]
    {
        suf += 1;
    }
    let mid_a = &ta[pre..ta.len() - suf];
    let mid_b = &tb[pre..tb.len() - suf];

    let mut ops: Vec<(Kind, &str)> = Vec::new(); // Same / Deleted / Added per token
    for t in &ta[..pre] {
        ops.push((Kind::Same, t));
    }
    if (mid_a.len() + 1).saturating_mul(mid_b.len() + 1) <= CELL_BUDGET {
        lcs_ops(mid_a, mid_b, &mut ops);
    } else {
        for t in mid_a {
            ops.push((Kind::Deleted, t));
        }
        for t in mid_b {
            ops.push((Kind::Added, t));
        }
    }
    for t in &ta[ta.len() - suf..] {
        ops.push((Kind::Same, t));
    }
    merge(ops)
}

fn lcs_ops<'a>(a: &[&'a str], b: &[&'a str], out: &mut Vec<(Kind, &'a str)>) {
    let (n, m) = (a.len(), b.len());
    let w = m + 1;
    let mut t = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * w + j] = if a[i] == b[j] {
                t[(i + 1) * w + j + 1] + 1
            } else {
                t[(i + 1) * w + j].max(t[i * w + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push((Kind::Same, a[i]));
            i += 1;
            j += 1;
        } else if t[(i + 1) * w + j] >= t[i * w + j + 1] {
            out.push((Kind::Deleted, a[i]));
            i += 1;
        } else {
            out.push((Kind::Added, b[j]));
            j += 1;
        }
    }
    for x in &a[i..] {
        out.push((Kind::Deleted, x));
    }
    for x in &b[j..] {
        out.push((Kind::Added, x));
    }
}

/// Groups token ops into aligned blocks; a deletion next to an addition is a modification.
fn merge(ops: Vec<(Kind, &str)>) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut i = 0;
    while i < ops.len() {
        if ops[i].0 == Kind::Same {
            let mut s = String::new();
            while i < ops.len() && ops[i].0 == Kind::Same {
                s.push_str(ops[i].1);
                i += 1;
            }
            blocks.push(Block {
                kind: Kind::Same,
                left: s.clone(),
                right: s,
            });
        } else {
            let (mut l, mut r) = (String::new(), String::new());
            while i < ops.len() && ops[i].0 != Kind::Same {
                match ops[i].0 {
                    Kind::Deleted => l.push_str(ops[i].1),
                    _ => r.push_str(ops[i].1),
                }
                i += 1;
            }
            let kind = match (l.is_empty(), r.is_empty()) {
                (false, false) => Kind::Modified,
                (false, true) => Kind::Deleted,
                _ => Kind::Added,
            };
            blocks.push(Block {
                kind,
                left: l,
                right: r,
            });
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_diff() {
        let b = compare("Hello big world", "Hello small world!", true);
        assert_eq!(
            b[0],
            Block {
                kind: Kind::Same,
                left: "Hello ".into(),
                right: "Hello ".into()
            }
        );
        assert_eq!(b[1].kind, Kind::Modified);
        assert_eq!(b[1].left, "big");
        assert_eq!(b[1].right, "small");
        assert_eq!(b.last().unwrap().kind, Kind::Added);
    }

    #[test]
    fn identical_and_empty() {
        assert_eq!(compare("abc", "abc", false).len(), 1);
        assert_eq!(
            compare("", "x", false),
            vec![Block {
                kind: Kind::Added,
                left: "".into(),
                right: "x".into()
            }]
        );
    }

    #[test]
    fn large_inputs_stay_fast() {
        let a: String = (0..200_000)
            .map(|i| if i % 7 == 0 { '\n' } else { 'a' })
            .collect();
        let b = a.replace("aaaaaa\n", "aaaaab\n");
        let t = std::time::Instant::now();
        let _ = compare(&a, &b, false);
        assert!(t.elapsed().as_secs() < 10);
    }
}
