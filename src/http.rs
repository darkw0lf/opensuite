//! Raw HTTP/1.x messages.
//!
//! Like the Java original, a message is kept as the exact bytes that went over
//! the wire (head + body). Helpers parse what the tools need out of those bytes,
//! so the repeater and the intercept editor can send anything, even malformed
//! requests.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Largest head we accept (request line + headers).
const MAX_HEAD: usize = 256 * 1024;
/// Largest body we buffer.
pub const MAX_BODY: usize = 128 * 1024 * 1024;

/// Where a request goes: host, port and whether it is TLS.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Service {
    pub host: String,
    pub port: u16,
    pub secure: bool,
}

impl Service {
    pub fn new(host: impl Into<String>, port: u16, secure: bool) -> Self {
        Service {
            host: host.into().to_ascii_lowercase(),
            port,
            secure,
        }
    }
    pub fn scheme(&self) -> &'static str {
        if self.secure {
            "https"
        } else {
            "http"
        }
    }
    /// `https://host` or `http://host:8080`: the port is shown only when it is not the default.
    pub fn origin(&self) -> String {
        let default = if self.secure { 443 } else { 80 };
        if self.port == default {
            format!("{}://{}", self.scheme(), self.host)
        } else {
            format!("{}://{}:{}", self.scheme(), self.host, self.port)
        }
    }
    /// Parses `https://host:port/...` (path ignored).
    pub fn from_url(u: &str) -> Result<(Service, String)> {
        let url = url::Url::parse(u).map_err(|e| anyhow!("URL invalide : {e}"))?;
        let secure = match url.scheme() {
            "https" => true,
            "http" => false,
            s => bail!("schéma non pris en charge : {s}"),
        };
        let host = url.host_str().ok_or_else(|| anyhow!("URL sans hôte"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = url
            .port_or_known_default()
            .unwrap_or(if secure { 443 } else { 80 });
        let mut path = url.path().to_string();
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        Ok((Service::new(host, port, secure), path))
    }
}

/// Index of the blank line ending the head, and the length of that separator.
pub fn head_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(i) = find(raw, b"\r\n\r\n") {
        return Some((i, 4));
    }
    find(raw, b"\n\n").map(|i| (i, 2))
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The head as text (ISO-8859-1, one char per byte).
pub fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

pub fn from_latin1(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| if (c as u32) < 256 { c as u8 } else { b'?' })
        .collect()
}

/// Read-only view over a raw message.
pub struct Msg<'a> {
    pub raw: &'a [u8],
}

impl<'a> Msg<'a> {
    pub fn new(raw: &'a [u8]) -> Self {
        Msg { raw }
    }
    pub fn head(&self) -> &'a [u8] {
        match head_end(self.raw) {
            Some((i, _)) => &self.raw[..i],
            None => self.raw,
        }
    }
    pub fn body(&self) -> &'a [u8] {
        match head_end(self.raw) {
            Some((i, n)) => &self.raw[i + n..],
            None => &[],
        }
    }
    pub fn first_line(&self) -> String {
        let h = self.head();
        let end = h.iter().position(|&c| c == b'\n').unwrap_or(h.len());
        latin1(&h[..end]).trim_end_matches('\r').to_string()
    }
    pub fn headers(&self) -> Vec<(String, String)> {
        let text = latin1(self.head());
        text.split('\n')
            .skip(1)
            .filter_map(|l| {
                let l = l.trim_end_matches('\r');
                let (k, v) = l.split_once(':')?;
                Some((k.trim().to_string(), v.trim().to_string()))
            })
            .collect()
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers()
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }
    pub fn header_all(&self, name: &str) -> Vec<String> {
        self.headers()
            .into_iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
            .collect()
    }
    // ---- request side ----
    pub fn method(&self) -> String {
        self.first_line()
            .split(' ')
            .next()
            .unwrap_or("")
            .to_string()
    }
    /// The request target as written (`/path?q`, or an absolute URL from a proxy client).
    pub fn target(&self) -> String {
        self.first_line()
            .split(' ')
            .nth(1)
            .unwrap_or("")
            .to_string()
    }
    /// Path + query, whether the target was absolute or origin-form.
    pub fn path(&self) -> String {
        let t = self.target();
        if t.starts_with("http://") || t.starts_with("https://") {
            if let Ok(u) = url::Url::parse(&t) {
                let mut p = u.path().to_string();
                if let Some(q) = u.query() {
                    p.push('?');
                    p.push_str(q);
                }
                return p;
            }
        }
        t
    }
    // ---- response side ----
    pub fn status(&self) -> u16 {
        self.first_line()
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
    pub fn mime(&self) -> String {
        self.header("content-type")
            .map(|c| {
                c.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default()
    }
}

/// Replaces (or adds) a header, keeping the line endings the message already uses.
pub fn set_header(raw: &[u8], name: &str, value: Option<&str>) -> Vec<u8> {
    let (he, sep) = head_end(raw).unwrap_or((raw.len(), 0));
    let head = latin1(&raw[..he]);
    let body = if sep > 0 { &raw[he + sep..] } else { &[][..] };
    let eol = if head.contains("\r\n") || sep == 4 || sep == 0 {
        "\r\n"
    } else {
        "\n"
    };
    let mut lines: Vec<String> = head
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    let mut found = false;
    let mut out_lines = Vec::with_capacity(lines.len() + 1);
    for (i, l) in lines.drain(..).enumerate() {
        if i > 0 {
            if let Some((k, _)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name) {
                    if !found {
                        if let Some(v) = value {
                            out_lines.push(format!("{name}: {v}"));
                        }
                        found = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(l);
    }
    if !found {
        if let Some(v) = value {
            out_lines.push(format!("{name}: {v}"));
        }
    }
    let mut out = from_latin1(&out_lines.join(eol));
    out.extend_from_slice(eol.as_bytes());
    out.extend_from_slice(eol.as_bytes());
    out.extend_from_slice(body);
    out
}

/// Makes Content-Length agree with the body (the repeater's "Update Content-Length").
/// A request with no body and no Content-Length is left alone.
pub fn fix_content_length(raw: &[u8]) -> Vec<u8> {
    let m = Msg::new(raw);
    let body_len = m.body().len();
    if m.header("transfer-encoding")
        .map(|t| t.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        return raw.to_vec();
    }
    if body_len == 0 && m.header("content-length").is_none() {
        // still normalise a head that lacks its terminating blank line
        if head_end(raw).is_none() {
            let mut v = raw.to_vec();
            while v.ends_with(b"\n") || v.ends_with(b"\r") {
                v.pop();
            }
            v.extend_from_slice(b"\r\n\r\n");
            return v;
        }
        return raw.to_vec();
    }
    set_header(raw, "Content-Length", Some(&body_len.to_string()))
}

/// Normalises bare `\n` line endings in the head to `\r\n` (text pasted into an editor).
pub fn normalise_head(raw: &[u8]) -> Vec<u8> {
    let (he, sep) = match head_end(raw) {
        Some(x) => x,
        None => (raw.len(), 0),
    };
    let head = latin1(&raw[..he]);
    let lines: Vec<&str> = head.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut out = from_latin1(&lines.join("\r\n"));
    out.extend_from_slice(b"\r\n\r\n");
    if sep > 0 {
        out.extend_from_slice(&raw[he + sep..]);
    }
    out
}

/// Reads one head (up to and including the blank line). `Ok(None)` on clean EOF.
async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::with_capacity(1024);
    loop {
        let mut line = Vec::new();
        let n = r.read_until(b'\n', &mut line).await?;
        if n == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            bail!("connexion fermée au milieu des en-têtes");
        }
        // tolerate stray blank lines before a request line
        if head.is_empty() && (line == b"\r\n" || line == b"\n") {
            continue;
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEAD {
            bail!("en-têtes trop longs");
        }
        if line == b"\r\n" || line == b"\n" {
            return Ok(Some(head));
        }
    }
}

async fn read_chunked<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        if r.read_until(b'\n', &mut line).await? == 0 {
            bail!("fin de flux dans un corps chunked");
        }
        let text = latin1(&line);
        let size_txt = text
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let size = usize::from_str_radix(&size_txt, 16)
            .map_err(|_| anyhow!("taille de chunk invalide : {size_txt:?}"))?;
        if size == 0 {
            // trailers until blank line
            loop {
                let mut t = Vec::new();
                if r.read_until(b'\n', &mut t).await? == 0 || t == b"\r\n" || t == b"\n" {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len() + size > MAX_BODY {
            bail!("corps trop volumineux");
        }
        let start = body.len();
        body.resize(start + size, 0);
        r.read_exact(&mut body[start..]).await?;
        let mut crlf = Vec::new();
        r.read_until(b'\n', &mut crlf).await?;
    }
}

/// Reads one complete message. Chunked bodies are de-chunked and given a
/// Content-Length, so what is stored and forwarded is self-delimiting.
///
/// `request_method` is set when reading a response (HEAD responses have no body).
/// Returns `Ok(None)` on a clean EOF before any byte.
pub async fn read_message<R: AsyncBufRead + Unpin>(
    r: &mut R,
    request_method: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    let head = match read_head(r).await? {
        Some(h) => h,
        None => return Ok(None),
    };
    let m = Msg::new(&head);
    let is_response = request_method.is_some();
    let chunked = m
        .header("transfer-encoding")
        .map(|t| t.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let clen: Option<usize> = m
        .header("content-length")
        .and_then(|v| v.trim().parse().ok());

    if is_response {
        let status = m.status();
        let no_body = request_method
            .map(|x| x.eq_ignore_ascii_case("HEAD"))
            .unwrap_or(false)
            || (100..200).contains(&status)
            || status == 204
            || status == 304;
        if no_body {
            return Ok(Some(head));
        }
    }

    if chunked {
        let body = read_chunked(r).await?;
        let mut raw = set_header(&head, "Transfer-Encoding", None);
        raw = set_header(&raw, "Content-Length", Some(&body.len().to_string()));
        raw.extend_from_slice(&body);
        return Ok(Some(raw));
    }
    if let Some(n) = clen {
        if n > MAX_BODY {
            bail!("corps trop volumineux ({n} octets)");
        }
        let mut raw = head;
        let start = raw.len();
        raw.resize(start + n, 0);
        r.read_exact(&mut raw[start..]).await?;
        return Ok(Some(raw));
    }
    if is_response {
        // close-delimited body
        let mut body = Vec::new();
        r.take(MAX_BODY as u64).read_to_end(&mut body).await?;
        let mut raw = set_header(&head, "Content-Length", Some(&body.len().to_string()));
        raw.extend_from_slice(&body);
        return Ok(Some(raw));
    }
    Ok(Some(head))
}

/// Decodes the body according to Content-Encoding (gzip, deflate, br), for display and checks.
pub fn decoded_body(raw: &[u8]) -> Vec<u8> {
    let m = Msg::new(raw);
    let body = m.body();
    match m.header("content-encoding").map(|s| s.to_ascii_lowercase()) {
        Some(enc) if enc.contains("gzip") => {
            crate::decoder::gunzip(body).unwrap_or_else(|_| body.to_vec())
        }
        Some(enc) if enc.contains("deflate") => {
            crate::decoder::inflate(body).unwrap_or_else(|_| body.to_vec())
        }
        Some(enc) if enc.contains("br") => {
            crate::decoder::unbrotli(body).unwrap_or_else(|_| body.to_vec())
        }
        _ => body.to_vec(),
    }
}

/// The page title of an HTML response, if any.
pub fn page_title(raw: &[u8]) -> String {
    let body = decoded_body(raw);
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).to_string();
    let lower = text.to_ascii_lowercase();
    if let Some(s) = lower.find("<title") {
        if let Some(gt) = lower[s..].find('>') {
            let start = s + gt + 1;
            if let Some(e) = lower[start..].find("</title") {
                return text[start..start + e].trim().chars().take(200).collect();
            }
        }
    }
    String::new()
}

/// Query and form parameters of a request: (location, name, value).
pub fn params(raw: &[u8]) -> Vec<(String, String, String)> {
    let m = Msg::new(raw);
    let mut out = Vec::new();
    let path = m.path();
    if let Some((_, q)) = path.split_once('?') {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            out.push(("url".into(), k.into_owned(), v.into_owned()));
        }
    }
    if m.mime().contains("x-www-form-urlencoded") {
        for (k, v) in url::form_urlencoded::parse(m.body()) {
            out.push(("body".into(), k.into_owned(), v.into_owned()));
        }
    }
    if let Some(c) = m.header("cookie") {
        for part in c.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                out.push(("cookie".into(), k.trim().into(), v.trim().into()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[test]
    fn parses_request() {
        let raw = b"GET http://ex.com/a?b=1 HTTP/1.1\r\nHost: ex.com\r\nCookie: s=2\r\n\r\n";
        let m = Msg::new(raw);
        assert_eq!(m.method(), "GET");
        assert_eq!(m.path(), "/a?b=1");
        assert_eq!(m.header("HOST").as_deref(), Some("ex.com"));
        let p = params(raw);
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn content_length_fixed() {
        let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nhello";
        let out = fix_content_length(raw);
        assert_eq!(
            Msg::new(&out).header("content-length").as_deref(),
            Some("5")
        );
        assert!(out.ends_with(b"\r\n\r\nhello"));
    }

    #[test]
    fn bare_newlines_normalised() {
        let out = normalise_head(b"GET / HTTP/1.1\nHost: a\n\nbody");
        assert_eq!(out, b"GET / HTTP/1.1\r\nHost: a\r\n\r\nbody");
    }

    #[tokio::test]
    async fn reads_chunked_response() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut r = BufReader::new(&wire[..]);
        let raw = read_message(&mut r, Some("GET")).await.unwrap().unwrap();
        let m = Msg::new(&raw);
        assert_eq!(m.body(), b"hello world");
        assert_eq!(m.header("content-length").as_deref(), Some("11"));
        assert!(m.header("transfer-encoding").is_none());
    }

    #[tokio::test]
    async fn reads_close_delimited_and_head() {
        let wire = b"HTTP/1.0 200 OK\r\n\r\nabc";
        let mut r = BufReader::new(&wire[..]);
        let raw = read_message(&mut r, Some("GET")).await.unwrap().unwrap();
        assert_eq!(Msg::new(&raw).body(), b"abc");
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut r = BufReader::new(&wire[..]);
        let raw = read_message(&mut r, Some("HEAD")).await.unwrap().unwrap();
        assert!(Msg::new(&raw).body().is_empty());
    }

    #[test]
    fn service_from_url() {
        let (s, p) = Service::from_url("https://Example.com:8443/x?y=1").unwrap();
        assert_eq!(s, Service::new("example.com", 8443, true));
        assert_eq!(p, "/x?y=1");
        assert_eq!(s.origin(), "https://example.com:8443");
    }
}
