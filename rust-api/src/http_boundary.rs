//! Requests and replies, without a server: the replay and axum both use these. Mirrors api/src/http-boundary.ts.
use crate::{js, util::{ApiError, Category, Error, Object, Res, invalid}};
use serde_json::Value;
use std::sync::LazyLock;

pub const PUBLIC_BODY_LIMIT: usize = 64 * 1024;
pub const INTERNAL_BODY_LIMIT: usize = 512 * 1024;

/// A request as it arrives.
#[derive(Default)]
pub struct RawRequest {
    pub method: String,
    /// The path as sent, still percent-encoded, and the query without its "?".
    pub path: String,
    pub query: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    /// The server may stop reading after INTERNAL_BODY_LIMIT + 1 bytes: every limit is at or below that.
    pub body: Vec<u8>,
    /// True when the HTTP server already enforced this route's unauthenticated IP rate limit before body read / permit wait.
    pub pre_admitted: bool,
}

/// Joins repeated headers as Fetch `Headers.get` does.
pub fn header_joined(headers: &[(String, String)], name: &str) -> Option<String> {
    let all: Vec<&str> = headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect();
    (!all.is_empty()).then(|| all.join(if name == "cookie" { "; " } else { ", " }))
}

/// Request metadata shared by the rate limiter, cache and authenticated handlers.
pub struct TaskRequest {
    pub raw: RawRequest,
    /// The decoded path: for cache and idempotency keys, never for routing.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub request_id: String,
    /// Path parameters, decoded, in the order of the pattern.
    pub params: Vec<(&'static str, String)>,
}

impl TaskRequest {
    /// `c.headers[name]`; repeated headers are joined as `Headers.get` does.
    pub fn header(&self, name: &str) -> Option<String> {
        header_joined(&self.raw.headers, name)
    }
    /// `c.query.get(name)`: the first value.
    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    /// `c.query.getAll(name)`.
    pub fn query_all(&self, name: &str) -> impl Iterator<Item = &str> {
        self.query.iter().filter(move |(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    /// A path parameter. Its absence is a mistake in the route table.
    pub fn param(&self, name: &str) -> &str {
        self.params.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str()).expect("path parameter")
    }
    /// `rawPathWithQuery`, which the HMAC of internal calls covers.
    pub fn raw_path_with_query(&self) -> String {
        if self.raw.query.is_empty() { self.raw.path.clone() } else { format!("{}?{}", self.raw.path, self.raw.query) }
    }
}

#[derive(Clone)]
pub struct Reply {
    pub status: u16,
    /// Names in lower case. `set-cookie` may repeat.
    pub headers: Vec<(String, String)>,
    pub body: std::sync::Arc<[u8]>,
    /// Encoded by the TypeScript framework rather than by our code: such a body is sent with Content-Length, and the
    /// 15 s cache stores it. `json` makes these, `json_reply` does not.
    pub encoded: bool,
}

impl Reply {
    pub fn new(status: u16, content_type: &str, body: impl js::Utf8) -> Reply {
        let r = Reply { status, headers: vec![], body: body.into_utf8().into(), encoded: false };
        if content_type.is_empty() { r } else { r.header("content-type", content_type) }
    }
    /// `jsonReply(body)`: no implicit Content-Length or charset. Never stored by the 15 s cache.
    pub fn json_reply(body: &Value) -> Reply {
        Reply::new(200, "application/json", js::stringify(body))
    }
    /// `HttpServerResponse.jsonUnsafe(body)`, `publicProjectionJson(endpoint, body)` and values an HttpApi handler
    /// returns or fails with. Use this one for the cached public reads.
    pub fn json(status: u16, body: &Value) -> Reply {
        Reply { encoded: true, ..Reply::new(status, "application/json", js::stringify(body)) }
    }
    /// Sets a header, replacing any earlier value.
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Reply {
        self.headers.retain(|(k, _)| k != name);
        self.headers.push((name.to_owned(), value.into()));
        self
    }
    pub fn append(mut self, name: &'static str, value: impl Into<String>) -> Reply {
        self.headers.push((name.to_owned(), value.into()));
        self
    }
}

pub fn error_response(e: &ApiError) -> Reply {
    let r = Reply::new(e.status, "application/json", js::stringify(&e.to_json()));
    match e.retry_after { Some(s) => r.header("retry-after", js::number_text(s)), None => r }
}

/// Fixed, identifier-only classification for unexpected errors so stderr never logs stored data or request/response text.
fn safe_error_tag(text: &str) -> &'static str {
    if text.starts_with("sqlite") || text.contains("SQLITE_") || text.contains("database") {
        "sqlite"
    } else if text.starts_with("export:") || text.starts_with("gzip:") {
        "io"
    } else if text.contains("decode") || text.contains("JSON") {
        "decode"
    } else {
        "internal"
    }
}

/// What the client sees of a failure. An unexpected one is logged without its request or raw message text: those can hold stored data.
pub fn failure(e: Error, c: &TaskRequest) -> Reply {
    match e {
        Error::Api(e) => error_response(&e),
        Error::Internal(text) => {
            eprintln!("http.unexpected_failure {} {} {}", c.request_id, c.raw.method, safe_error_tag(&text));
            error_response(&internal())
        }
        Error::NotPorted(what) => Reply::new(501, "application/json", js::stringify(&serde_json::json!({ "error": "not-ported", "reason": what }))).header("x-not-ported", what),
    }
}

fn internal() -> ApiError {
    ApiError::new(Category::Unavailable, "internal-error")
}

thread_local! {
    /// This thread answers a request that starts over on the writer when it tries to write (`Lane::Try`): that failure is none.
    static TRYING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub struct Trying;
impl Trying {
    pub fn new() -> Trying {
        TRYING.set(true);
        Trying
    }
}
impl Drop for Trying {
    fn drop(&mut self) {
        TRYING.set(false);
    }
}

/// `attemptSync`: inside it, an unexpected error has already become `unavailable: internal-error`. Use it where the
/// TypeScript looks at the `ApiError` of a step (the mutation runner, MCP).
pub fn attempt<T>(r: Res<T>) -> Res<T> {
    r.map_err(|e| match e {
        Error::Internal(text) => {
            if !(TRYING.get() && text.contains("attempt to write a readonly database")) {
                eprintln!("http.unexpected_failure {}", safe_error_tag(&text));
            }
            internal().into()
        }
        e => e,
    })
}

/// The exact text for HMAC and idempotency, including whitespace and key order.
pub fn read_body(c: &TaskRequest, limit: usize) -> Res<String> {
    let too_large = || ApiError::new(Category::InvalidInput, format!("body larger than {limit} bytes")).status(413);
    if js::to_number(&c.header("content-length").unwrap_or_default()) > limit as f64 || c.raw.body.len() > limit {
        return Err(too_large().into());
    }
    let text = String::from_utf8_lossy(&c.raw.body);
    // TextDecoder drops a byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    // Invalid UTF-8 can expand to three-byte replacement characters.
    if text.len() > limit { Err(too_large().into()) } else { Ok(js::from_utf8(text.as_bytes()).into_owned()) }
}

/// Blank bodies mean {}; preserve unknown keys for alias conflicts and domain diagnostics.
pub fn parse_json_object(text: &str) -> Res<Object> {
    if js::trim(text).is_empty() {
        return Ok(Object::new());
    }
    match js::parse(text) { Some(Value::Object(o)) => Ok(o), _ => invalid("body must be a JSON object") }
}

/// True for the public single-lease detail path (`GET /api/v1/leases/:id`), which bypasses the snapshot cache.
pub fn is_lease_detail_path(path: &str) -> bool {
    path.strip_prefix("/api/v1/leases/").is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Headers of every reply, by path.
pub fn response_headers(c: &TaskRequest, reply: Reply) -> Reply {
    let path = c.path.as_str();
    let private = ["/api/v1/auth", "/auth", "/internal", "/api/v1/missions/graveyard"].iter().any(|p| path.starts_with(p))
        || (path == "/api/v1/leases" && c.query("include_grace") == Some("1"))
        || (c.raw.method == "GET" && is_lease_detail_path(path));
    let mut r = reply.header("x-request-id", c.request_id.as_str()).header("x-content-type-options", "nosniff");
    if private || path.starts_with("/api/v1/me") || path.starts_with("/api/v1/admin") {
        r = r.header("cache-control", "no-store").header("x-frame-options", "DENY").header("referrer-policy", "no-referrer");
    }
    if c.raw.method != "GET" || private {
        r = r.header("x-robots-tag", "noindex, nofollow"); // REQ-605
    }
    r
}

/// Runs of `%XX`, or a lone `%`, with what lies between them: `(is_escape, text)`.
fn runs(path: &str) -> impl Iterator<Item = (bool, &str)> {
    static RUN: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:%[0-9A-Fa-f]{2})+|%").unwrap());
    let mut last = 0;
    let mut out = vec![];
    for m in RUN.find_iter(path) {
        out.push((false, &path[last..m.start()]));
        out.push((true, m.as_str()));
        last = m.end();
    }
    out.push((false, &path[last..]));
    out.into_iter().filter(|(_, s)| !s.is_empty())
}

/// Preserve literal malformed escapes in parameter values instead of rejecting the whole route.
pub fn routing_path(path: &str) -> String {
    if js::decode_uri(path).is_some() {
        return path.to_owned();
    }
    runs(path).map(|(esc, s)| if esc && js::decode_uri(s).is_none() { s.replace('%', "%25") } else { s.to_owned() }).collect()
}

/// Keep encoded separators and percent signs intact in cache and idempotency keys.
pub fn request_path(path: &str) -> String {
    if !path.contains('%') {
        return path.to_owned();
    }
    let mut parts: Vec<String> = vec![];
    let mut bare: Vec<(usize, usize)> = vec![];
    let mut length = 0;
    for (esc, s) in runs(path) {
        let text = if s == "%" {
            bare.push((parts.len(), length));
            s.to_owned()
        } else if esc {
            js::decode_uri(&s.replace("%25", "%2525")).unwrap_or_else(|| s.replace('%', "%25"))
        } else {
            s.to_owned()
        };
        length += text.len();
        parts.push(text);
    }
    // Escape any bare '%' that synthesizes a %XX escape with adjacent decoded text without re-merging runs.
    let decoded = parts.concat();
    for (index, offset) in bare {
        if decoded.as_bytes().get(offset + 1..offset + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
            parts[index] = "%25".to_owned();
        }
    }
    parts.concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(request_path("/%61uth/a%2Fb%25"), "/auth/a%2Fb%25");
        assert_eq!(request_path("/Q%%32%331"), "/Q%25231");
        assert_eq!(request_path("/Q%c0x"), "/Q%25c0x");
        assert_eq!(routing_path("/a%41/%ZZ"), "/a%41/%25ZZ");
        assert_eq!(routing_path("/a%41"), "/a%41");
    }
}
