//! What the clients of GitHub and AWS share: base URLs, the proxy, redirects, deadlines and the names of failures.
//! TypeScript uses `fetch` for this.
//!
//! **Nothing here has a default address.** A base URL comes from the configuration, and one that is not on 127.0.0.1 is
//! refused unless the host allows real clients (`ALLOW_REAL_CLIENTS=1`), so a test or comparison cannot reach GitHub or AWS.
use crate::js;
use futures_util::StreamExt;
use reqwest::{Method, RequestBuilder, Response, redirect};
use serde_json::Value;
use std::{collections::HashMap, error::Error as StdError, net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::watch;
use url::Url;

/// The address of one outside service: scheme, host and port.
#[derive(Clone, Debug, PartialEq)]
pub struct Base(Url);

fn is_loopback(u: &Url) -> bool {
    // A name such as `localhost` is looked up, so only a literal address counts.
    u.host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok()).is_some_and(|ip| ip.is_loopback())
}

/// Link-local / EC2 IMDS addresses (169.254.0.0/16, fd00:ec2::254) must never be sent through an egress proxy.
fn is_link_local_imds(u: &Url) -> bool {
    u.host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok()).is_some_and(|ip| match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) || (v6.segments()[0] & 0xffc0) == 0xfe80,
    })
}

impl Base {
    /// `name` is the environment variable, for the error. `plain`: http is allowed outside 127.0.0.1 too (the metadata service).
    pub fn parse(name: &str, value: &str, allow_real: bool, plain: bool) -> Result<Base, String> {
        let u = Url::parse(value).ok().filter(|u| {
            matches!(u.scheme(), "http" | "https") && u.host_str().is_some() && u.path() == "/" && u.query().is_none() && u.fragment().is_none() && u.username().is_empty() && u.password().is_none()
        }).ok_or(format!("invalid environment variable {name}"))?;
        if !is_loopback(&u) {
            if !allow_real {
                return Err(format!("{name} is not on 127.0.0.1: set ALLOW_REAL_CLIENTS=1 to allow that"));
            }
            if u.scheme() != "https" && !plain {
                return Err(format!("{name} must use https"));
            }
        }
        Ok(Base(u))
    }
    /// `path` begins with "/" and is already encoded.
    pub fn at(&self, path: &str) -> String {
        format!("{}{path}", self.0.as_str().trim_end_matches('/'))
    }
    pub fn host(&self) -> String {
        let host = self.0.host_str().unwrap_or("");
        self.0.port().map_or(host.to_owned(), |p| format!("{host}:{p}"))
    }
    pub fn is_loopback(&self) -> bool {
        is_loopback(&self.0)
    }
    fn same_origin(&self, u: &Url) -> bool {
        self.0.origin() == u.origin()
    }
}

/// Proxy for `url` from HTTPS_PROXY / https_proxy, unless NO_PROXY / no_proxy matches the host (exact, `.suffix` or `suffix`
/// domain match, `*` for all). Only applies to `https` URLs (never plain HTTP / IMDS). The API host has no direct egress
/// (ADR 0034): every outbound HTTPS call must name the proxy. None is a direct connection.
pub fn proxy_for(url: &Url, env: &HashMap<String, String>) -> Option<String> {
    if url.scheme() != "https" || is_loopback(url) || is_link_local_imds(url) {
        return None;
    }
    let set = |names: [&str; 2]| names.iter().find_map(|n| env.get(*n).filter(|v| !v.is_empty())).cloned();
    let proxy = set(["HTTPS_PROXY", "https_proxy"])?;
    let host = url.host_str()?.to_lowercase();
    for e in set(["NO_PROXY", "no_proxy"]).unwrap_or_default().split(',') {
        let e = js::trim(e).to_lowercase();
        let e = e.rsplit_once(':').filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).map_or(e.as_str(), |(h, _)| h);
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return None;
        }
        let d = e.strip_prefix("*.").or(e.strip_prefix('.')).unwrap_or(e);
        if host == d || host.ends_with(&format!(".{d}")) {
            return None;
        }
    }
    Some(proxy)
}

/// Set once, when the server begins to shut down.
#[derive(Clone)]
pub struct Stop(Arc<watch::Sender<bool>>);
impl Default for Stop {
    fn default() -> Stop {
        Stop(Arc::new(watch::channel(false).0))
    }
}
impl Stop {
    pub fn stop(&self) {
        self.0.send_replace(true);
    }
    pub fn stopped(&self) -> bool {
        *self.0.borrow()
    }
    pub async fn wait(&self) {
        // The sender lives as long as `self`.
        let _ = self.0.subscribe().wait_for(|s| *s).await;
    }
}

/// Why no usable answer came. Carries nothing of the request or the answer: both can hold credentials.
#[derive(Clone, Debug, PartialEq)]
pub enum Fault {
    Timeout,
    /// No answer. The code as Bun names it ("ECONNREFUSED"), or "" when nothing is known.
    Transport(&'static str),
    /// The headers came, the body did not come whole.
    Body,
    /// A redirect to a host that is not configured.
    Redirect,
}

fn transport_code(e: &reqwest::Error) -> &'static str {
    let mut cause: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable, TimedOut, UnexpectedEof};
            match io.kind() {
                ConnectionRefused => return "ECONNREFUSED",
                ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof => return "ECONNRESET",
                TimedOut => return "ETIMEDOUT",
                HostUnreachable => return "EHOSTUNREACH",
                NetworkUnreachable => return "ENETUNREACH",
                _ => {}
            }
        }
        let text = c.to_string();
        let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
        if has(&["failed to lookup address information"]) {
            return if has(&["Temporary failure"]) { "EAI_AGAIN" } else { "ENOTFOUND" };
        }
        if has(&["certificate"]) {
            return if has(&["xpired"]) { "CERT_HAS_EXPIRED" } else if has(&["not valid for"]) { "ERR_TLS_CERT_ALTNAME_INVALID" }
                else if has(&["UnknownIssuer"]) { "UNABLE_TO_VERIFY_LEAF_SIGNATURE" } else { "EPROTO" };
        }
        if has(&["corrupt message", "HandshakeFailure", "handshake", "InvalidContentType"]) {
            return "EPROTO";
        }
        // A connection that closes or sends something else than HTTP before the answer.
        if has(&["connection closed before message completed", "invalid HTTP", "connection error"]) {
            return "ECONNRESET";
        }
        cause = c.source();
    }
    ""
}

/// The HTTP client of the process.
#[derive(Clone)]
pub struct Http(reqwest::Client);

impl Http {
    /// `redirects`: the only places a redirect may lead to. `fetch` would follow any.
    pub fn new(redirects: Vec<Base>, proxy_env: HashMap<String, String>) -> Result<Http, String> {
        let follow = redirect::Policy::custom(move |a| {
            if a.previous().len() > 5 {
                return a.error("too many redirects");
            }
            if redirects.iter().any(|b| b.same_origin(a.url())) { a.follow() } else { a.error("redirect to a host that is not configured") }
        });
        let proxy = reqwest::Proxy::custom(move |u| if is_loopback(u) || is_link_local_imds(u) { None } else { proxy_for(u, &proxy_env) });
        reqwest::Client::builder().no_proxy().proxy(proxy).redirect(follow).user_agent("shrincs-review-api").pool_idle_timeout(Duration::from_secs(30)).build()
            .map(Http).map_err(|_| "cannot create the HTTP client".into())
    }
    pub fn request(&self, method: Method, url: &str) -> RequestBuilder {
        self.0.request(method, url)
    }
}

pub async fn send(request: RequestBuilder) -> Result<Response, Fault> {
    request.send().await.map_err(|e| if e.is_redirect() { Fault::Redirect } else if e.is_timeout() { Fault::Timeout } else { Fault::Transport(transport_code(&e)) })
}

/// No answer of these services is longer, but the tarball, which goes to a file.
const MAX_ANSWER: usize = 64 << 20;

pub async fn read(response: Response) -> Result<Vec<u8>, Fault> {
    let (mut out, mut body) = (vec![], response.bytes_stream());
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk.map_err(|_| Fault::Body)?);
        if out.len() > MAX_ANSWER {
            return Err(Fault::Body);
        }
    }
    Ok(out)
}

/// A body that is no JSON is a `Fault::Body`.
pub async fn read_json(response: Response) -> Result<Value, Fault> {
    js::parse(&js::from_utf8(&read(response).await?)).ok_or(Fault::Body)
}

/// One deadline for credential, headers and body. Dropping the future closes the connection.
pub async fn within<T>(limit: Duration, work: impl Future<Output = Result<T, Fault>>) -> Result<T, Fault> {
    tokio::time::timeout(limit, work).await.unwrap_or(Err(Fault::Timeout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bases() {
        let ok = |v: &str, real| Base::parse("X", v, real, false).is_ok();
        assert!(ok("http://127.0.0.1:81", false) && ok("http://[::1]:81/", false));
        // Each of these could leave the machine.
        for v in ["https://api.github.com", "http://localhost:81", "http://127.0.0.1.example.com", "https://10.0.0.1", "http://0.0.0.0:81"] {
            assert!(!ok(v, false), "{v}");
        }
        assert!(ok("https://api.github.com", true) && !ok("http://api.github.com", true));
        for v in ["", "api.github.com", "ftp://127.0.0.1", "http://127.0.0.1/x", "http://u:p@127.0.0.1", "http://127.0.0.1?a"] {
            assert_eq!(Base::parse("X", v, true, true).unwrap_err(), "invalid environment variable X", "{v}");
        }
    }

    /// api/test/issuefiler.test.ts: picks the proxy from HTTPS_PROXY unless NO_PROXY matches.
    #[test]
    fn proxies() {
        let lambda = Url::parse("https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/f/invocations").unwrap();
        let p = "http://10.42.0.10:3128";
        let get = |env: &[(&str, &str)]| proxy_for(&lambda, &env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        assert_eq!(get(&[]), None);
        assert_eq!(get(&[("HTTPS_PROXY", p)]).as_deref(), Some(p));
        assert_eq!(get(&[("https_proxy", p)]).as_deref(), Some(p));
        for no in ["169.254.169.254,.amazonaws.com", "lambda.us-east-1.amazonaws.com:443", "*"] {
            assert_eq!(get(&[("HTTPS_PROXY", p), ("NO_PROXY", no)]), None, "{no}");
        }
        for no in ["s3.amazonaws.com,localhost", "east-1.amazonaws.co"] {
            assert_eq!(get(&[("HTTPS_PROXY", p), ("NO_PROXY", no)]).as_deref(), Some(p), "{no}");
        }
        // IMDSv2 / link-local plain HTTP never uses HTTPS_PROXY, even with empty NO_PROXY.
        let imds = Url::parse("http://169.254.169.254/latest/api/token").unwrap();
        let env: HashMap<String, String> = [("HTTPS_PROXY".into(), p.into())].into_iter().collect();
        assert_eq!(proxy_for(&imds, &env), None);
    }
}
