//! Decoder: the encode / decode / hash transforms of the original Decoder tool,
//! plus "smart decode" which guesses the encoding.

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use std::io::{Read, Write};

pub const ENCODINGS: &[&str] = &[
    "url",
    "url (all)",
    "html",
    "base64",
    "base64url",
    "ascii hex",
    "hex",
    "octal",
    "binary",
    "gzip",
    "deflate",
    "brotli",
];
pub const HASHES: &[&str] = &["md5", "sha1", "sha256", "sha384", "sha512"];

pub fn decode(kind: &str, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match kind {
        "url" | "url (all)" => url_decode(data),
        "html" => html_decode(&String::from_utf8_lossy(data)).into_bytes(),
        "base64" => base64_decode(data, false)?,
        "base64url" => base64_decode(data, true)?,
        "ascii hex" | "hex" => from_base(&String::from_utf8_lossy(data), 16, 2)?,
        "octal" => from_base(&String::from_utf8_lossy(data), 8, 3)?,
        "binary" => from_base(&String::from_utf8_lossy(data), 2, 8)?,
        "gzip" => gunzip(data)?,
        "deflate" => inflate(data)?,
        "brotli" => unbrotli(data)?,
        other => bail!("décodage inconnu : {other}"),
    })
}

pub fn encode(kind: &str, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match kind {
        "url" => url_encode(data, false).into_bytes(),
        "url (all)" => url_encode(data, true).into_bytes(),
        "html" => html_encode(&String::from_utf8_lossy(data)).into_bytes(),
        "base64" => base64::engine::general_purpose::STANDARD
            .encode(data)
            .into_bytes(),
        "base64url" => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(data)
            .into_bytes(),
        "ascii hex" => to_base(data, 16, 2, "").into_bytes(),
        "hex" => to_base(data, 16, 2, " ").into_bytes(),
        "octal" => to_base(data, 8, 3, " ").into_bytes(),
        "binary" => to_base(data, 2, 8, " ").into_bytes(),
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data)?;
            e.finish()?
        }
        "deflate" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data)?;
            e.finish()?
        }
        "brotli" => {
            let mut out = Vec::new();
            {
                let mut w = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
                w.write_all(data)?;
            }
            out
        }
        other => bail!("encodage inconnu : {other}"),
    })
}

pub fn hash(kind: &str, data: &[u8]) -> Result<String> {
    use sha2::Digest;
    let bytes: Vec<u8> = match kind {
        "md5" => md5::Md5::digest(data).to_vec(),
        "sha1" => sha1::Sha1::digest(data).to_vec(),
        "sha256" => sha2::Sha256::digest(data).to_vec(),
        "sha384" => sha2::Sha384::digest(data).to_vec(),
        "sha512" => sha2::Sha512::digest(data).to_vec(),
        other => bail!("hachage inconnu : {other}"),
    };
    Ok(to_base(&bytes, 16, 2, ""))
}

/// Guesses one layer of encoding. Returns the name of the transform that changed the data.
pub fn guess(data: &[u8]) -> Option<&'static str> {
    if data.is_empty() {
        return None;
    }
    let changed = |name: &'static str| -> Option<&'static str> {
        match decode(name, data) {
            Ok(out) if out != data && !out.is_empty() => Some(name),
            _ => None,
        }
    };
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        if let Some(h) = changed("gzip") {
            return Some(h);
        }
    }
    let s = String::from_utf8_lossy(data);
    let st = s.trim();
    if regex_is(r"%[0-9A-Fa-f]{2}", st) || st.contains('+') && !looks_base64(st) {
        if let Some(h) = changed("url") {
            return Some(h);
        }
    }
    if regex_is(r"&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);", st) {
        if let Some(h) = changed("html") {
            return Some(h);
        }
    }
    if looks_ascii_hex(st) {
        if let Some(h) = changed("ascii hex") {
            return Some(h);
        }
    }
    if looks_base64(st) {
        let decoded = decode("base64", st.as_bytes()).ok()?;
        if printable_ratio(&decoded) > 0.85 || decoded.starts_with(&[0x1f, 0x8b]) {
            return Some("base64");
        }
    }
    if looks_base64url(st) {
        let decoded = decode("base64url", st.as_bytes()).ok()?;
        if printable_ratio(&decoded) > 0.85 {
            return Some("base64url");
        }
    }
    None
}

/// Applies `guess` repeatedly (up to 10 layers). Returns the steps and the final value.
pub fn smart_decode(data: &[u8]) -> (Vec<&'static str>, Vec<u8>) {
    let mut cur = data.to_vec();
    let mut steps = Vec::new();
    for _ in 0..10 {
        match guess(&cur) {
            Some(k) => {
                if let Ok(out) = decode(k, &cur) {
                    cur = out;
                    steps.push(k);
                } else {
                    break;
                }
            }
            None => break,
        }
    }
    (steps, cur)
}

fn regex_is(re: &str, s: &str) -> bool {
    regex::Regex::new(re)
        .map(|r| r.is_match(s))
        .unwrap_or(false)
}

fn printable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let s = String::from_utf8_lossy(b);
    let total = s.chars().count().max(1);
    let ok = s
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .filter(|&c| c != '\u{FFFD}')
        .count();
    ok as f64 / total as f64
}

fn looks_base64(s: &str) -> bool {
    s.len() >= 4
        && s.len() % 4 == 0
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
        && !s.trim_end_matches('=').contains('=')
}

fn looks_base64url(s: &str) -> bool {
    s.len() >= 4
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && (s.contains('-') || s.contains('_') || s.len() % 4 != 0)
}

fn looks_ascii_hex(s: &str) -> bool {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    t.len() >= 4 && t.len() % 2 == 0 && t.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn url_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        if c == b'%' && i + 2 < data.len() {
            let h = std::str::from_utf8(&data[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(b) = h {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if c == b'+' { b' ' } else { c });
        i += 1;
    }
    out
}

pub fn url_encode(data: &[u8], all: bool) -> String {
    let mut s = String::with_capacity(data.len() * 3);
    for &b in data {
        if !all && (b.is_ascii_alphanumeric() || b"-_.~".contains(&b)) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02x}"));
        }
    }
    s
}

pub fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn html_decode(s: &str) -> String {
    let re = regex::Regex::new(r"&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);").unwrap();
    re.replace_all(s, |c: &regex::Captures| {
        let e = &c[1];
        let ch = if let Some(hex) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = e.strip_prefix('#') {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match e {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                "copy" => Some('©'),
                "reg" => Some('®'),
                "eacute" => Some('é'),
                "egrave" => Some('è'),
                "agrave" => Some('à'),
                "ccedil" => Some('ç'),
                "euro" => Some('€'),
                _ => None,
            }
        };
        ch.map(|c| c.to_string())
            .unwrap_or_else(|| c[0].to_string())
    })
    .into_owned()
}

fn base64_decode(data: &[u8], urlsafe: bool) -> Result<Vec<u8>> {
    let s: String = String::from_utf8_lossy(data)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let s = s.trim_end_matches('=');
    let eng = if urlsafe || s.contains('-') || s.contains('_') {
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
    } else {
        &base64::engine::general_purpose::STANDARD_NO_PAD
    };
    eng.decode(s).map_err(|e| anyhow!("base64 invalide : {e}"))
}

fn to_base(data: &[u8], radix: u32, width: usize, sep: &str) -> String {
    data.iter()
        .map(|&b| match radix {
            16 => format!("{b:0width$x}"),
            8 => format!("{b:0width$o}"),
            2 => format!("{b:0width$b}"),
            _ => unreachable!(),
        })
        .collect::<Vec<_>>()
        .join(sep)
}

fn from_base(s: &str, radix: u32, width: usize) -> Result<Vec<u8>> {
    let mut digits: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if radix == 16 {
        digits = digits.trim_start_matches("0x").replace("\\x", "");
    }
    if s.split_whitespace().count() > 1 {
        return s
            .split_whitespace()
            .map(|t| {
                u8::from_str_radix(t.trim_start_matches("0x"), radix).map_err(|e| anyhow!("{e}"))
            })
            .collect();
    }
    if digits.len() % width != 0 {
        bail!("longueur invalide pour la base {radix}");
    }
    (0..digits.len())
        .step_by(width)
        .map(|i| u8::from_str_radix(&digits[i..i + width], radix).map_err(|e| anyhow!("{e}")))
        .collect()
}

pub fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(data)
        .take(crate::http::MAX_BODY as u64)
        .read_to_end(&mut out)?;
    Ok(out)
}

pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if flate2::read::ZlibDecoder::new(data)
        .take(crate::http::MAX_BODY as u64)
        .read_to_end(&mut out)
        .is_ok()
    {
        return Ok(out);
    }
    out.clear();
    flate2::read::DeflateDecoder::new(data)
        .take(crate::http::MAX_BODY as u64)
        .read_to_end(&mut out)?;
    Ok(out)
}

pub fn unbrotli(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    brotli::Decompressor::new(data, 4096)
        .take(crate::http::MAX_BODY as u64)
        .read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let d = b"Hello <world> & 'you' \x00\xff";
        for k in ENCODINGS {
            // html works on text, so it gets valid UTF-8
            let d: &[u8] = if *k == "html" {
                "Hé <a> & 'b'".as_bytes()
            } else {
                d
            };
            let e = encode(k, d).unwrap();
            assert_eq!(decode(k, &e).unwrap(), d, "{k}");
        }
    }

    #[test]
    fn hashes() {
        assert_eq!(
            hash("md5", b"abc").unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash("sha256", b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn smart_decodes_layers() {
        // base64("%3Cscript%3E")
        let (steps, out) = smart_decode(b"JTNDc2NyaXB0JTNF");
        assert_eq!(steps, vec!["base64", "url"]);
        assert_eq!(out, b"<script>");
        let (_, out) = smart_decode(b"&lt;b&gt;&#x41;");
        assert_eq!(out, b"<b>A");
    }
}
