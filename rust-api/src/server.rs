//! The server: startup, the clients behind `Outbound`, the HTTP listener, the jobs of the workers and the shutdown. Mirrors
//! api/src/server.ts and api/src/server-runtime.ts.
//!
//! # Threads and limits
//!
//! Handlers are synchronous and run on blocking threads. What waits there waits on a thread, so each kind of request has a limit
//! of its own, and above it requests wait without a thread and without a connection to the database:
//!
//! | What | Limit | Above it |
//! |---|---|---|
//! | Open connections | `MAX_CONNECTIONS` (800) | wait in the listen queue |
//! | Reads | one per reader connection | wait |
//! | Writes that wait for the writer | by class, in all 3 of 4 connections (turns.rs) | 503 with `Retry-After` |
//! | Writes of the class that can call GitHub, with a thread | `WRITES` (128) | wait in that queue |
//! | Request body | 512 KiB on `/internal`, the mission and MCP, else 64 KiB; each handler has its own | 413 |
//! | Headers | 16 KiB, 30 s | 431, or the connection closes |
//! | A connection on which nothing moves | 30 s | it closes, and a request that still waits is dropped |
//!
//! A write that waits for an import or for GitHub can never keep a read from a thread, and all of them together leave a quarter of
//! the connections to the reads. A read that turns out to write (`Lane::Try`) takes its turn among the writes. `/healthz` has a
//! connection of its own.
use crate::{
    api_config::Settings, api_workers::{Fault, Hooks, Job, Jobs, Listener, Syncing, Work, start_api_workers}, app::{self, Lane}, auth, autoreview, aws::{Lambda, system_now},
    checker::{internal_hmac::{HEADER_DELIVERY, HEADER_SIGNATURE, HEADER_SIGNATURE_V2, HEADER_TIMESTAMP, HmacHeaders, RequestBinding, verify_internal}, loader},
    contentsync::{ContentSync, ContentSyncOptions, GitHubContentFetcher, LoadRepo, Log}, context::{App, CallError, Content, Ctx, DiskLoader, Flags, Host, Outbound}, db::{Db, Shared, open_db, open_reader},
    github::{GITHUB_TIMEOUT, HttpGitHubClient}, http_boundary::{self as http, INTERNAL_BODY_LIMIT, PUBLIC_BODY_LIMIT, RawRequest, Reply, TaskRequest}, http_client::{Http, Stop}, http_mcp,
    issuefiler::{Broker, BrokerIssueFiler, ISSUE_FILER_TIMEOUT, ReadCredential}, js, leases::{apply_worker_outage_grace, sweep}, links, people::record_throughput_changes, pr_reconcile::{self, CheckedAt, GitHubPullReader, reconcile_prs},
    snapshot::export_data, snapshot_service::{self, SnapshotService}, tasks::import_repo, prepared, turns::{self, Class, Turns, class_of}, util::{ApiError, Category, Error, Res, not_found},
};
use bytes::Bytes;
use futures_util::{FutureExt, future::BoxFuture};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, header::HeaderMap, server::conn::http1, service::service_fn};
use hyper_util::{rt::{TokioIo, TokioTimer}, server::graceful::GracefulShutdown};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::HashMap, convert::Infallible, io, net::SocketAddr, path::PathBuf, pin::Pin, sync::{Arc, OnceLock, Weak, atomic::{AtomicUsize, Ordering}}, task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf}, net::{TcpListener, TcpStream}, runtime::Handle, sync::{Notify, Semaphore, watch}, task::{JoinHandle, spawn_blocking}, time::{Sleep, sleep, timeout},
};

// ---- the clock and the random source ------------------------------------------------------------------------------------------------

pub struct System {
    pub fixed_now: Option<js::Ms>,
}
impl Host for System {
    fn now(&self) -> js::Ms {
        self.fixed_now.unwrap_or_else(system_now)
    }
    fn random(&self) -> f64 {
        (u64::from_le_bytes(self.random_bytes(8).try_into().unwrap()) >> 11) as f64 / (1u64 << 53) as f64
    }
    fn random_bytes(&self, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        getrandom::fill(&mut b).expect("random source");
        b
    }
}

// ---- the clients ----------------------------------------------------------------------------------------------------------------------

/// Everything outside the process. A handler waits here on its own thread, with the writer released (`Ctx::try_call`).
pub struct Clients {
    runtime: Handle,
    stop: Stop,
    log: Log,
    hooks: Hooks,
    github: Option<HttpGitHubClient>,
    issue_filer: Option<BrokerIssueFiler>,
    pull_reader: Option<GitHubPullReader>,
    reviewer: Option<Arc<Lambda>>,
    /// Set once the app exists. Weak: it holds the app, which holds this.
    content_sync: OnceLock<Weak<ContentSync>>,
}

/// How long the API waits for the invoke of one automatic review.
const INVOKE_TIMEOUT: Duration = Duration::from_secs(10);

impl Clients {
    /// Waits for an answer, but not beyond the begin of a shutdown: an answer that comes then is not used either.
    fn until_stop(&self, work: impl Future<Output = Result<Value, CallError>>, stopped: impl Fn() -> CallError) -> Result<Value, CallError> {
        if self.stop.stopped() {
            return Err(stopped());
        }
        let out = self.runtime.block_on(async { tokio::select! { biased; () = self.stop.wait() => Err(stopped()), out = work => out } });
        if self.stop.stopped() { Err(stopped()) } else { out }
    }

    fn run(&self, dep: &str, function: &str, args: &[Value], deadline: Option<Instant>) -> Result<Value, CallError> {
        const NONE: CallError = CallError::NotPorted("no client is configured");
        match (dep, function) {
            // The hooks and the log return at once: their callers hold the writer.
            ("autoReview", "log") => (self.log)(args.first().and_then(Value::as_str).unwrap_or("")),
            ("autoReview", "onResult") => self.hooks.on_result(),
            ("autoReview", "scheduleResettle") => self.hooks.schedule_resettle(args.first().and_then(Value::as_str).unwrap_or("")),
            ("autoReview", "invoke") => {
                let (Some(reviewer), [function, payload]) = (&self.reviewer, args) else { return Err(NONE) };
                // Not cut by a shutdown: the shutdown waits for the pass, and a cut could not say whether the event was taken.
                let call = timeout(INVOKE_TIMEOUT, async { reviewer.queue(function.as_str().unwrap_or(""), payload).await });
                return self.runtime.block_on(call).map_or(Err(CallError::Pending), |out| out.map(|()| Value::Null).map_err(CallError::Other));
            }
            ("contentSync", "trigger") => {
                let sha = args.first().and_then(Value::as_str).map(str::to_owned);
                let Some(sync) = self.content_sync.get().and_then(Weak::upgrade) else { return Ok(json!({ "scheduled": true, "sha": sha })) };
                let _runtime = self.runtime.enter();
                return Ok(sync.trigger(sha));
            }
            ("github", _) => {
                let Some(client) = &self.github else { return Err(NONE) };
                return self.until_stop(client.call(function, args), || CallError::Api(ApiError::new(Category::Unavailable, "request-aborted")));
            }
            ("issueFiler", _) => {
                let Some(client) = &self.issue_filer else { return Err(NONE) };
                // A report that cannot be filed now is kept, and says so. Also at shutdown.
                return self.until_stop(client.call(function, args, deadline), || CallError::Pending);
            }
            ("pullReader", _) => {
                let Some(client) = &self.pull_reader else { return Err(NONE) };
                return self.until_stop(client.call(function, args), || CallError::Pending);
            }
            _ => return Err(NONE),
        }
        Ok(Value::Null)
    }
}
impl Outbound for Clients {
    fn call(&self, dep: &str, function: &str, args: &[Value]) -> Result<Value, CallError> {
        self.run(dep, function, args, None)
    }
    fn call_until(&self, dep: &str, function: &str, args: &[Value], deadline: Instant) -> Result<Value, CallError> {
        self.run(dep, function, args, Some(deadline))
    }
}

// ---- requests -------------------------------------------------------------------------------------------------------------------------

/// Writes of `Class::Other` that may have begun at once. Each can wait for an outbound call of up to 10 s, on its thread. Of the
/// other classes only the one whose turn it is has a thread.
const WRITES: usize = 128;
/// Threads for handlers and jobs. More than the sum of the limits, so that none of them waits for a thread.
pub const BLOCKING_THREADS: usize = 320;
/// Bun's `idleTimeout` in server.ts. Above two GitHub calls in a row, so that their 503 still reaches the client.
const IDLE: Duration = Duration::from_secs(30);
const BODY_TIME: Duration = Duration::from_secs(60);

/// Counts the handlers, also those whose client is gone.
struct Active(Arc<watch::Sender<usize>>);
impl Active {
    fn enter(count: &Arc<watch::Sender<usize>>) -> Active {
        count.send_modify(|n| *n += 1);
        Active(count.clone())
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

struct CacheFlight {
    active: bool,
    users: usize,
    notify: Arc<Notify>,
}

#[derive(Default)]
struct CacheFlights(Mutex<HashMap<String, CacheFlight>>);

struct CacheLeaderGuard {
    flights: Arc<CacheFlights>,
    key: String,
}
impl Drop for CacheLeaderGuard {
    fn drop(&mut self) {
        let notify = {
            let mut map = self.flights.0.lock();
            if let Some(f) = map.get_mut(&self.key) {
                f.active = false;
                f.users -= 1;
                let n = f.notify.clone();
                if f.users == 0 {
                    map.remove(&self.key);
                }
                Some(n)
            } else {
                None
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }
}

struct CacheFollowerGuard {
    flights: Arc<CacheFlights>,
    key: String,
}
impl Drop for CacheFollowerGuard {
    fn drop(&mut self) {
        let mut map = self.flights.0.lock();
        if let Some(f) = map.get_mut(&self.key) {
            f.users -= 1;
            if f.users == 0 {
                map.remove(&self.key);
            }
        }
    }
}

enum CacheRole {
    Leader(CacheLeaderGuard),
    Follower(Arc<Notify>, CacheFollowerGuard),
}

impl CacheFlights {
    fn enter(self: &Arc<Self>, key: &str) -> CacheRole {
        let mut map = self.0.lock();
        let entry = map.entry(key.to_owned()).or_insert_with(|| CacheFlight { active: false, users: 0, notify: Arc::new(Notify::new()) });
        entry.users += 1;
        if !entry.active {
            entry.active = true;
            CacheRole::Leader(CacheLeaderGuard { flights: self.clone(), key: key.to_owned() })
        } else {
            CacheRole::Follower(entry.notify.clone(), CacheFollowerGuard { flights: self.clone(), key: key.to_owned() })
        }
    }
    fn is_active(&self, key: &str) -> bool {
        self.0.lock().get(key).is_some_and(|f| f.active)
    }
}

pub struct Server {
    pub app: Arc<App>,
    pub writer: Shared,
    readers: Vec<Shared>,
    health: Shared,
    next: AtomicUsize,
    reads: Semaphore,
    writes: Semaphore,
    /// Single admission budget for `Class::Other` across both permit wait and turn wait (leaves a quarter of connections for reads).
    other_budget: Semaphore,
    /// Async single-flight table for cached public reads so waiting callers hold neither a reader permit nor a blocking thread.
    cache_flights: Arc<CacheFlights>,
    pub turns: Arc<Turns>,
    /// One at a time prepares what assignments need.
    preparing: tokio::sync::Mutex<()>,
    active: Arc<watch::Sender<usize>>,
    stop: Stop,
}

struct Body(Arc<[u8]>);
impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

type Answer = Response<Full<Bytes>>;

/// The body is shared, never copied: 150 clients that asked for the 131 MB snapshot at once took 20 GB in TypeScript
/// (2026-12-15).
fn respond(reply: Reply) -> Answer {
    let mut r = Response::builder().status(reply.status);
    for (k, v) in &reply.headers {
        r = r.header(k, v);
    }
    r.body(Full::new(Bytes::from_owner(Body(reply.body)))).unwrap_or_else(|_| bare(503))
}
fn failed() -> Reply {
    Reply::new(503, "application/json", "{\"error\":\"unavailable\",\"reason\":\"internal-error\"}").header("cache-control", "no-store")
}
fn bare(status: u16) -> Answer {
    let mut r = Response::new(Full::default());
    *r.status_mut() = status.try_into().expect("a status");
    r
}

fn headers(h: &HeaderMap) -> Vec<(String, String)> {
    // Header bytes are Latin-1 to `Headers`.
    h.iter().map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().iter().map(|b| char::from(*b)).collect())).collect()
}

/// The largest body a path takes. Each handler checks its own limit too.
fn body_limit(path: &str) -> usize {
    let path = http::request_path(path);
    let large = ["/internal", "/api/v1/missions/", "/api/v1/mcp"].iter().any(|p| path.starts_with(p));
    if large { INTERNAL_BODY_LIMIT } else { PUBLIC_BODY_LIMIT }
}

impl Server {
    pub fn new(app: Arc<App>, writer: Shared, readers: Vec<Shared>, health: Shared, stop: Stop, connections: usize) -> Server {
        let reads = Semaphore::new(readers.len());
        let turns = Turns::new(connections);
        let other_budget = Semaphore::new(turns.bound(Class::Other));
        Server {
            app, writer, readers, health, next: AtomicUsize::new(0), reads, writes: Semaphore::new(WRITES), other_budget,
            cache_flights: Arc::default(), turns, preparing: Default::default(), active: Arc::new(watch::channel(0).0), stop,
        }
    }

    /// A free reader. There is one for whoever holds a permit of `reads`.
    fn reader(&self) -> Db {
        let (n, turn) = (self.readers.len(), self.next.fetch_add(1, Ordering::Relaxed));
        let free = (0..n).map(|i| &self.readers[(turn + i) % n]).find(|r| !r.is_locked());
        Db::hold_reader(free.unwrap_or(&self.readers[turn % n]))
    }

    fn healthz_reply(method: &str, status: u16, body: &str) -> Reply {
        Reply::new(status, "application/json", if method == "HEAD" { "" } else { body })
            .header("cache-control", "no-store").header("x-content-type-options", "nosniff").header("content-length", body.len().to_string())
    }

    /// A request that gets no further.
    fn unanswered(&self, raw: RawRequest) -> TaskRequest {
        let (path, query) = (http::request_path(&raw.path), js::search_params(&raw.query));
        TaskRequest { raw, path, query, request_id: format!("req_{}", crate::util::base64url(&self.app.host.random_bytes(9))), params: vec![] }
    }

    /// Wraps an early reply with standard response headers and HEAD handling.
    fn early_reply(&self, raw: RawRequest, reply: Reply, head: bool) -> Answer {
        let c = self.unanswered(raw);
        let mut r = http::response_headers(&c, reply);
        if r.encoded {
            let n = r.body.len().to_string();
            r = r.header("content-length", n);
        }
        if head {
            r.body = [].into();
            if !r.headers.iter().any(|h| h.0 == "content-length") {
                r = r.header("content-length", "0");
            }
        }
        respond(r)
    }

    /// The 503 of a request that the shutdown found before it could write anything. Preserves the MCP JSON-RPC envelope on `/api/v1/mcp`.
    fn aborted(&self, raw: RawRequest, reason: &str) -> Reply {
        let c = self.unanswered(raw);
        let err = if c.path == "/api/v1/mcp" {
            http_mcp::rpc_error(503, -32000, &format!("unavailable: {reason}"), None)
        } else {
            http::error_response(&ApiError::new(Category::Unavailable, reason))
        };
        http::response_headers(&c, err)
    }

    /// The answer to a write that cannot wait any longer.
    fn busy(&self, work: Waiting) -> Reply {
        let c = match work { Waiting::New(_, raw) => self.unanswered(raw), Waiting::Again(again) => again.c };
        let err = if c.path == "/api/v1/mcp" {
            let e = turns::busy();
            http_mcp::rpc_error(e.status, -32000, &e.message(), e.retry_after)
        } else {
            http::error_response(&turns::busy())
        };
        http::response_headers(&c, err)
    }

    /// Answers a request on the writer when its turn comes.
    async fn write(self: &Arc<Self>, class: Class, mut work: Waiting, mut active: Active) -> Reply {
        // Content that comes in while it waits has to be prepared again. After the last round the request does that itself.
        for round in 0.. {
            let waited = timeout(turns::PATIENCE, async {
                // Single `Other` admission budget across both permit wait and turn wait.
                let permit = if class == Class::Other { Some(WritePermit::get(self).await?) } else { None };
                Some((self.turns.enter(class)?.turn().await?, permit))
            });
            // While it waits here, a request whose client goes away is dropped. The stop comes first, also when the turn arrives with
            // it: nothing has begun. A turn that was sent meanwhile goes on to the next one when `waited` is dropped, and in
            // `timeout` the turn comes before the end of the time.
            let waited = tokio::select! {
                biased;
                () = self.stop.wait() => return match work { Waiting::New(_, raw) => self.aborted(raw, "request-aborted"), _ => self.busy(work) },
                w = waited => w,
            };
            let Ok(Some((turn, permit))) = waited else { return self.busy(work) };
            let this = self.clone();
            let out = spawn_blocking(move || {
                // From here on it runs to its end, whatever the client does, and the shutdown waits for it.
                let _permit = permit;
                let mut db = Db::hold_in_turn(&this.writer, &this.turns, turn);
                if class == Class::Assign && round < 3 {
                    let ctx = this.app.ctx(db);
                    let ready = prepared::ready(&ctx);
                    match ctx.into_db() { Some(d) if ready => db = d, _ => return Err((work, active)) }
                }
                let reply = match work { Waiting::New(matched, raw) => this.app.run(matched, raw, db), Waiting::Again(again) => this.app.run_again(again, db) };
                drop(active);
                Ok(reply)
            });
            match out.await {
                Ok(Ok(reply)) => return reply,
                Ok(Err(unprepared)) => (work, active) = unprepared,
                Err(_) => return failed(),
            }
            self.prepare().await;
        }
        unreachable!()
    }

    /// `prepare` beside everything else, unless the server stops. The shutdown waits for it.
    fn prepare_soon(self: Arc<Self>, runtime: &Handle) {
        let active = Active::enter(&self.active);
        if !self.stop.stopped() {
            runtime.spawn(async move { self.prepare().await; drop(self); drop(active) });
        }
    }

    /// Builds on a reader what assignments and the sweep would build on the writer. A failure shows there.
    async fn prepare(self: &Arc<Self>) {
        let _one = self.preparing.lock().await;
        let Ok(permit) = self.reads.acquire().await.map(|p| p.forget()).map(|()| Permit(self.clone())) else { return };
        let this = self.clone();
        let _ = spawn_blocking(move || {
            let _held = permit;
            let _ = prepared::prepare(&this.app.ctx(this.reader()));
        }).await;
    }

    pub async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Answer {
        if self.stop.stopped() {
            return bare(503);
        }
        let active = Active::enter(&self.active);
        let (parts, body) = req.into_parts();
        // Bun refuses these. It also refuses a length given in two ways, as two servers in a row could read it differently; hyper
        // goes by the chunks and closes the connection after the answer.
        if (parts.version == hyper::Version::HTTP_11 && !parts.headers.contains_key("host")) || !parts.uri.path().starts_with('/') {
            let mut r = bare(400);
            r.headers_mut().insert("connection", hyper::header::HeaderValue::from_static("close"));
            return r;
        }
        let has_body = parts.method != hyper::Method::GET && parts.method != hyper::Method::HEAD;
        let head = parts.method == hyper::Method::HEAD;
        let mut raw = RawRequest {
            method: parts.method.as_str().to_owned(), path: parts.uri.path().to_owned(), query: parts.uri.query().unwrap_or("").to_owned(), headers: headers(&parts.headers), body: vec![],
            pre_admitted: false,
        };
        if raw.path == "/healthz" && !has_body {
            // Check rate limit before acquiring the dedicated health reader lock (and before spawning a blocking thread).
            let xff = http::header_joined(&raw.headers, "x-forwarded-for");
            if !app::healthz_allowed_app(&self.app, xff.as_deref()) {
                return respond(Self::healthz_reply(&raw.method, 429, "{\"error\":\"rate-limited\"}\n").header("retry-after", "5"));
            }
            let this = self.clone();
            return respond(spawn_blocking(move || {
                let ctx = this.app.ctx(Db::hold_reader(&this.health));
                match ctx.db.exists("SELECT 1", []) {
                    Ok(true) => Self::healthz_reply(&raw.method, 200, "{\"ok\":true}\n"),
                    _ => Self::healthz_reply(&raw.method, 503, "{\"ok\":false}\n"),
                }
            }).await.unwrap_or_else(|_| failed()));
        }

        let matched = self.app.route(&raw.method, &raw.path);
        let norm_path = http::request_path(&raw.path);
        let xff = http::header_joined(&raw.headers, "x-forwarded-for");
        let is_internal = norm_path == "/internal" || norm_path.starts_with("/internal/");
        let limit = body_limit(&raw.path);
        let declared_len = parts.headers.get("content-length").and_then(|l| l.to_str().ok()?.parse::<u64>().ok());
        let declared_too_large = declared_len.is_some_and(|l| l > limit as u64);

        // Pre-body-read & pre-Turns admission checks so unauthenticated/rate-limited traffic neither buffers 512 KiB nor starves Class::Quick / SQLite.
        if is_internal {
            if let Err(Error::Api(e)) = app::unauth_call_app(&self.app, xff.as_deref(), "internal") {
                return self.early_reply(raw, http::error_response(&e), head);
            }
            raw.pre_admitted = true;
            if matched.is_none() {
                let c = self.unanswered(raw);
                let mut r = http::response_headers(&c, http::failure(not_found("route"), &c));
                if head && !r.headers.iter().any(|h| h.0 == "content-length") {
                    r.body = [].into();
                    r = r.header("content-length", "0");
                }
                return respond(r);
            }
            if !declared_too_large {
                let has_hdr = |n: &str| http::header_joined(&raw.headers, n).is_some_and(|v| !v.is_empty());
                if !has_hdr(HEADER_TIMESTAMP) || !has_hdr(HEADER_DELIVERY) || !has_hdr(HEADER_SIGNATURE) || !has_hdr(HEADER_SIGNATURE_V2) {
                    return self.early_reply(raw, http::error_response(&ApiError::new(Category::Unauthenticated, "missing-signature-headers")), head);
                }
            }
        } else if matched.is_none() {
            let c = self.unanswered(raw);
            let mut r = http::response_headers(&c, http::failure(not_found("route"), &c));
            if head && !r.headers.iter().any(|h| h.0 == "content-length") {
                r.body = [].into();
                r = r.header("content-length", "0");
            }
            return respond(r);
        }

        if app::requires_session_before_body(&matched) {
            let authz = http::header_joined(&raw.headers, "authorization");
            let cookie = http::header_joined(&raw.headers, "cookie");
            if !auth::has_session_credential(authz.as_deref(), cookie.as_deref()) {
                return self.early_reply(raw, http::error_response(&ApiError::bare(Category::Unauthenticated)), head);
            }
        }

        let has_authz = raw.headers.iter().any(|(k, _)| k == "authorization");
        if matched.as_ref().is_some_and(|m| m.route.path == "/api/v1/mcp" && m.route.method == "POST") && !has_authz {
            if let Err(Error::Api(e)) = app::mcp_anon_admit_app(&self.app, xff.as_deref()) {
                return self.early_reply(raw, http_mcp::rpc_error(e.status, -32000, &e.message(), e.retry_after), head);
            }
            raw.pre_admitted = true;
        }

        if has_body {
            let read = async {
                // A declared length above the limit is refused without reading. One byte more than the limit tells the handler.
                if declared_too_large {
                    return Ok(vec![]);
                }
                match Limited::new(body, limit).collect().await {
                    Ok(b) => Ok(b.to_bytes().to_vec()),
                    Err(e) if e.is::<http_body_util::LengthLimitError>() => Ok(vec![b' '; limit + 1]),
                    Err(_) => Err(()), // The client went away.
                }
            };
            raw.body = tokio::select! {
                biased;
                () = self.stop.wait() => return respond(self.aborted(raw, "shutting-down")),
                out = timeout(BODY_TIME, read) => match out { Ok(Ok(b)) => b, Ok(Err(())) => return bare(400), Err(_) => return bare(408) },
            };
        }

        // Verify `/internal/*` HMAC before entering `Turns(Class::Quick)` so invalid signatures never acquire the writer queue.
        if is_internal && !declared_too_large && raw.body.len() <= limit {
            let h = HmacHeaders {
                timestamp: http::header_joined(&raw.headers, HEADER_TIMESTAMP),
                delivery: http::header_joined(&raw.headers, HEADER_DELIVERY),
                signature: http::header_joined(&raw.headers, HEADER_SIGNATURE),
                signature_v2: http::header_joined(&raw.headers, HEADER_SIGNATURE_V2),
            };
            let raw_path_q = if raw.query.is_empty() { raw.path.clone() } else { format!("{}?{}", raw.path, raw.query) };
            let body_text = if has_body { js::from_utf8(&raw.body) } else { std::borrow::Cow::Borrowed("") };
            if let Err(reason) = verify_internal(
                &self.app.secrets.read().internal_hmac_key, &h, &body_text, self.app.host.now(), Some(RequestBinding { method: &raw.method, path_with_query: &raw_path_q }),
            ) {
                return self.early_reply(raw, http::error_response(&ApiError::new(Category::Unauthenticated, reason)), head);
            }
        }

        // Shared snapshot wait happens asynchronously outside `Server::reads` so cold builds cannot exhaust reader permits or stall `/api/v1/status/live`.
        if app::is_snapshot_route(&matched) && self.app.snapshots.get().is_some() {
            if !has_authz {
                if let Err(Error::Api(e)) = app::public_read_app(&self.app, xff.as_deref()) {
                    return self.early_reply(raw, http::error_response(&e), head);
                }
                raw.pre_admitted = true;
            }
            let snap = tokio::select! {
                biased;
                () = self.stop.wait() => return respond(self.aborted(raw, "request-aborted")),
                s = SnapshotService::get_async(&self.app) => s,
            };
            if let Some(snap) = snap {
                if !has_authz {
                    let ae = http::header_joined(&raw.headers, "accept-encoding");
                    let r = snapshot_service::reply(&snap, ae.as_deref(), self.app.host.now());
                    return self.early_reply(raw, r, head);
                }
                // Authenticated caller (possible schnitzel bypass): check `public_read` on a quick reader without waiting on any build.
                let permit = tokio::select! { biased; () = self.stop.wait() => false, p = self.reads.acquire() => p.map(|p| p.forget()).is_ok() };
                if !permit {
                    return respond(self.aborted(raw, "request-aborted"));
                }
                let (this, permit) = (self.clone(), Permit(self.clone()));
                let reply = spawn_blocking(move || {
                    let _held = permit;
                    let ctx = this.app.ctx(this.reader());
                    let c = this.unanswered(raw);
                    let out = app::public_read(&ctx, &c).map(|()| snapshot_service::reply(&snap, c.header("accept-encoding").as_deref(), ctx.now()));
                    let mut r = http::response_headers(&c, out.unwrap_or_else(|e| http::failure(e, &c)));
                    if c.raw.method == "HEAD" {
                        r.body = [].into();
                    }
                    r
                }).await.unwrap_or_else(|_| failed());
                return respond(reply);
            }
        }

        // Async single-flight for cached public reads outside `Server::reads` so cold herds do not exhaust reader permits.
        let mut _cache_leader: Option<CacheLeaderGuard> = None;
        if let Some(cache_key) = app::coalesced_cache_key(&matched, &raw) {
            if !has_authz {
                if let Err(Error::Api(e)) = app::public_read_app(&self.app, xff.as_deref()) {
                    return self.early_reply(raw, http::error_response(&e), head);
                }
                raw.pre_admitted = true;
                if let Some(hit) = app::cached_hit_app(&self.app, &cache_key) {
                    return self.early_reply(raw, hit, head);
                }
            }
            loop {
                match self.cache_flights.enter(&cache_key) {
                    CacheRole::Leader(guard) => {
                        _cache_leader = Some(guard);
                        break;
                    }
                    CacheRole::Follower(notify, guard) => {
                        let notified = notify.notified();
                        tokio::pin!(notified);
                        if self.cache_flights.is_active(&cache_key) {
                            tokio::select! {
                                biased;
                                () = self.stop.wait() => return respond(self.aborted(raw, "request-aborted")),
                                () = notified => {}
                            }
                        }
                        drop(guard);
                        if !has_authz && let Some(hit) = app::cached_hit_app(&self.app, &cache_key) {
                            return self.early_reply(raw, hit, head);
                        }
                        // Authenticated caller or uncached/failed leader: if cache is now warm for auth caller, break to serve via reader; else retry leadership.
                        if has_authz && self.app.cache.lock().is_fresh(&cache_key, self.app.host.now()) {
                            break;
                        }
                    }
                }
            }
        }

        let lane = app::lane(&self.app, &matched, &raw);
        let mut reply = if lane == Lane::Write {
            let class = matched.as_ref().map_or(Class::Other, |m| class_of(m.route.method, m.route.path));
            self.write(class, Waiting::New(matched, raw), active).await
        } else {
            // While it waits here, a request whose client goes away is dropped.
            let permit = tokio::select! { biased; () = self.stop.wait() => false, p = self.reads.acquire() => p.map(|p| p.forget()).is_ok() };
            if !permit {
                return respond(self.aborted(raw, "request-aborted"));
            }
            let (this, permit) = (self.clone(), Permit(self.clone()));
            let read = spawn_blocking(move || {
                // From here on it runs to its end, whatever the client does, and the shutdown waits for it.
                let _held = permit;
                let db = this.reader();
                if lane == Lane::Read { Ok(this.app.run(matched, raw, db)) } else { this.app.try_read(matched, raw, db).map_err(|again| (again, active)) }
            });
            match read.await {
                Ok(Ok(reply)) => reply,
                Ok(Err((again, active))) => self.write(Class::Quick, Waiting::Again(again), active).await,
                Err(_) => failed(),
            }
        };
        drop(_cache_leader);
        // What Bun sends for a body that it was not told the length of.
        if head && !reply.headers.iter().any(|h| h.0 == "content-length") {
            reply = reply.header("content-length", "0");
        }
        respond(reply)
    }
}

/// A request for the writer.
enum Waiting {
    New(Option<app::Matched>, RawRequest),
    Again(app::Again),
}

/// The use of a reader, given back when the handler ends.
struct Permit(Arc<Server>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.reads.add_permits(1);
    }
}

/// One slot in the unified `Class::Other` admission budget, held across both permit wait and turn wait (and released on cancel).
struct OtherSlot(Arc<Server>);
impl OtherSlot {
    fn try_get(server: &Arc<Server>) -> Option<OtherSlot> {
        server.other_budget.try_acquire().ok()?.forget();
        Some(OtherSlot(server.clone()))
    }
}
impl Drop for OtherSlot {
    fn drop(&mut self) {
        self.0.other_budget.add_permits(1);
    }
}

/// A place among the writes that can have an outbound call under way, paired with its `Class::Other` admission slot.
struct WritePermit {
    server: Arc<Server>,
    _slot: OtherSlot,
}
impl WritePermit {
    /// None when the unified `Class::Other` budget is full.
    async fn get(server: &Arc<Server>) -> Option<WritePermit> {
        let slot = OtherSlot::try_get(server)?;
        server.writes.acquire().await.ok()?.forget();
        Some(WritePermit { server: server.clone(), _slot: slot })
    }
}
impl Drop for WritePermit {
    fn drop(&mut self) {
        self.server.writes.add_permits(1);
    }
}

// ---- connections ----------------------------------------------------------------------------------------------------------------------

/// A connection that ends with an error when nothing moved on it for `IDLE`.
struct Watched {
    stream: TcpStream,
    limit: Duration,
    idle: Pin<Box<Sleep>>,
}
impl Watched {
    fn new(stream: TcpStream, limit: Duration) -> Watched {
        Watched { stream, limit, idle: Box::pin(sleep(limit)) }
    }
    fn watch<T>(&mut self, cx: &mut Context<'_>, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            let limit = self.limit;
            self.idle.as_mut().reset(tokio::time::Instant::now() + limit);
            return polled;
        }
        ready!(self.idle.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}
impl AsyncRead for Watched {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let p = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.watch(cx, p)
    }
}
impl AsyncWrite for Watched {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.watch(cx, p)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.watch(cx, p)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The listening socket and its connections.
pub struct HttpListener {
    pub addr: SocketAddr,
    closing: Stop,
    forced: Stop,
    accepting: Mutex<Option<JoinHandle<()>>>,
    active: Arc<watch::Sender<usize>>,
}

impl HttpListener {
    pub fn start(listener: TcpListener, server: Arc<Server>, max_connections: usize, idle: Duration) -> io::Result<HttpListener> {
        let (closing, forced) = (Stop::default(), Stop::default());
        let out = HttpListener { addr: listener.local_addr()?, closing: closing.clone(), forced: forced.clone(), accepting: Mutex::default(), active: server.active.clone() };
        *out.accepting.lock() = Some(tokio::spawn(async move {
            let (graceful, room) = (GracefulShutdown::new(), Arc::new(Semaphore::new(max_connections)));
            loop {
                let Ok(permit) = (tokio::select! { biased; () = closing.wait() => break, p = room.clone().acquire_owned() => p }) else { break };
                let accepted = tokio::select! { biased; () = closing.wait() => break, a = listener.accept() => a };
                let Ok((stream, _)) = accepted else {
                    // Out of file descriptors, or a connection that ended before it was accepted.
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let server = server.clone();
                let service = service_fn(move |req| { let server = server.clone(); async move { Ok::<_, Infallible>(server.handle(req).await) } });
                let connection = http1::Builder::new().timer(TokioTimer::new()).header_read_timeout(idle).max_buf_size(16 << 10)
                    .serve_connection(TokioIo::new(Watched::new(stream, idle)), service);
                let (connection, forced) = (graceful.watch(connection), forced.clone());
                tokio::spawn(async move {
                    // An error is the client's: it went away, sent no HTTP or did nothing for too long.
                    tokio::select! { biased; () = forced.wait() => {}, _ = connection => {} }
                    drop(permit);
                });
            }
            drop(listener);
            graceful.shutdown().await;
        }));
        Ok(out)
    }
}

impl Listener for HttpListener {
    fn stop(&self) -> Work {
        self.closing.stop();
        let accepting = self.accepting.lock().take();
        async move {
            let Some(accepting) = accepting else { return Ok(()) };
            accepting.await.map_err(|_| Fault::Failure)
        }.boxed()
    }
    fn force(&self) -> Work {
        self.forced.stop();
        async { Ok(()) }.boxed()
    }
    fn idle(&self) -> BoxFuture<'static, ()> {
        let mut active = self.active.subscribe();
        async move { let _ = active.wait_for(|n| *n == 0).await; }.boxed()
    }
}

// ---- startup and shutdown ---------------------------------------------------------------------------------------------------------------

struct Synced(Arc<ContentSync>);
impl Syncing for Synced {
    fn trigger(&self) -> Result<(), Fault> {
        self.0.trigger(None);
        Ok(())
    }
    fn stop(&self) {
        self.0.stop();
    }
    fn drain(&self) -> Work {
        let sync = self.0.clone();
        async move { sync.drain().await; Ok(()) }.boxed()
    }
}

pub type Listening = Arc<dyn Fn(SocketAddr, &Arc<Server>) + Send + Sync>;

/// What a test replaces.
#[derive(Clone)]
pub struct Parts {
    pub load: LoadRepo,
    pub log: Log,
    /// Called with the address once the server listens.
    pub listening: Listening,
    pub idle: Duration,
}
impl Default for Parts {
    fn default() -> Parts {
        Parts { load: Arc::new(loader::load_repo_after), log: Arc::new(print), listening: Arc::new(|_, _| {}), idle: IDLE }
    }
}

/// A line for the operator. A broken console must not stop anything.
pub fn print(line: &str) {
    use io::Write;
    let _ = writeln!(io::stdout(), "{line}");
}

fn shown(e: Error) -> String {
    match e { Error::Api(e) => e.message(), Error::Internal(text) => text, Error::NotPorted(what) => format!("not ported: {what}") }
}

/// True when `boot_sha` is an older commit that `content.sync` already moved past in this database: the startup import must not
/// settle the ledger against the older content and post false reversals before the sync catches up.
fn is_superseded_boot_sha(ctx: &Ctx, boot_sha: Option<&str>) -> Res<bool> {
    let Some(sha) = boot_sha.filter(|s| !s.is_empty()) else { return Ok(false) };
    let latest = ctx.db.get::<String>("SELECT object FROM audit WHERE op = 'content.sync' AND new_state = 'imported' ORDER BY seq DESC LIMIT 1", [])?;
    if latest.is_none_or(|l| l == sha) {
        return Ok(false);
    }
    ctx.db.exists("SELECT 1 AS x FROM audit WHERE op = 'content.sync' AND new_state = 'imported' AND (object = ?1 OR prior_state = ?1) LIMIT 1", [sha])
}

fn clients(s: &mut Settings, stop: &Stop, hooks: &Hooks, log: &Log) -> Result<(Clients, Option<Arc<dyn crate::contentsync::ContentFetcher>>), String> {
    let o = &mut s.outside;
    let http = Http::new(o.github_api.iter().chain(&o.github_downloads).cloned().collect(), std::mem::take(&mut o.proxy))?;
    let shown = |b: Option<&crate::http_client::Base>| b.map(|b| b.at(""));
    log(&js::stringify(&json!({
        "msg": "clients", "github_web": shown(o.sign_in.as_ref().map(|s| &s.web)), "github_api": shown(o.github_api.as_ref()), "lambda": shown(o.lambda.as_ref().map(|l| &l.base)),
    })));
    let lambda = o.lambda.take().map(|l| Arc::new(Lambda { http: http.clone(), base: l.base, region: l.region, keys: l.keys }));
    let broker = lambda.as_ref().zip(o.broker.as_ref()).map(|(l, function)| Arc::new(Broker::new(Arc::new(l.clone()), function, ISSUE_FILER_TIMEOUT)));
    let read = o.read_token.take().map(ReadCredential::Fixed).or_else(|| broker.clone().map(ReadCredential::Broker));
    let (repo, api) = (s.config.content_repo.clone(), o.github_api.clone());
    let clients = Clients {
        runtime: Handle::current(), stop: stop.clone(), log: log.clone(), hooks: hooks.clone(), content_sync: OnceLock::new(),
        github: o.sign_in.take().zip(api.clone()).map(|(i, api)| HttpGitHubClient {
            http: http.clone(), web: i.web, api, client_id: i.client_id, client_secret: i.client_secret, callback_url: format!("{}/auth/github/callback", s.config.site_origin),
            app_token: read.clone(), timeout: GITHUB_TIMEOUT,
        }),
        issue_filer: broker.filter(|_| s.issue_filer_absence.is_none()).zip(api.clone()).map(|(broker, api)| BrokerIssueFiler { http: http.clone(), api, repo: repo.clone(), broker, timeout: ISSUE_FILER_TIMEOUT }),
        // Needs a read credential: anonymous reads are too few to spend here.
        pull_reader: read.clone().zip(api.clone()).map(|(credential, api)| GitHubPullReader { http: http.clone(), api, repo: repo.clone(), credential, timeout: GITHUB_TIMEOUT }),
        reviewer: lambda.filter(|_| s.auto_review.is_some()),
    };
    let fetcher = api.map(|api| Arc::new(GitHubContentFetcher::new(http, api, &repo, read, Duration::from_secs(30))) as Arc<dyn crate::contentsync::ContentFetcher>);
    Ok((clients, fetcher))
}

/// A job that uses the database, on a blocking thread.
fn job(server: &Arc<Server>, run: impl Fn(&Ctx) -> Res + Send + Sync + 'static) -> Job {
    let (server, run) = (server.clone(), Arc::new(run));
    Arc::new(move || {
        let (server, run) = (server.clone(), run.clone());
        async move {
            let done = spawn_blocking(move || run(&server.app.ctx(Db::hold(&server.writer)))).await;
            done.map_err(|_| Fault::Defect)?.map_err(|_| Fault::Failure)
        }.boxed()
    })
}

/// Writes the export beside the requests: it reads every table and takes seconds. A throughput change that it finds missing in the
/// audit log is written after it, as with the snapshot, and is in the next export.
fn export_job(server: &Arc<Server>, dir: PathBuf, db: PathBuf) -> Job {
    let (server, dir, db) = (server.clone(), Arc::new(dir), Arc::new(db));
    Arc::new(move || {
        let (server, dir, db) = (server.clone(), dir.clone(), db.clone());
        let run = move || -> Res {
            let ctx = server.app.ctx(Db::hold_reader(&open_reader(&db)?));
            let ctx = ctx.deferring_throughput_audit(ctx.now());
            export_data(&ctx, &dir, 1000)?;
            let people = ctx.deferred_throughput();
            drop(ctx);
            if people.is_empty() { Ok(()) } else { record_throughput_changes(&server.app.ctx(Db::hold(&server.writer)), &people).map(drop) }
        };
        async move { spawn_blocking(run).await.map_err(|_| Fault::Defect)?.map_err(|_| Fault::Failure) }.boxed()
    })
}

/// Runs the API until `signal` gives the name of a signal, and closes the database. `signal` can be answered at any time after
/// the call, also during the startup. True when everything ended in time; false when a handler or job still runs.
pub async fn serve(mut s: Settings, parts: Parts, signal: impl Future<Output = &'static str> + Send + 'static) -> Result<bool, String> {
    let log = parts.log.clone();
    let signalled = Arc::new(watch::channel(None).0);
    let (tell, mut signal_seen) = (signalled.clone(), signalled.subscribe());
    let watching = tokio::spawn(async move { tell.send_replace(Some(signal.await)); });
    let bye = |name: &str| log(&format!("task api shutting down ({name})"));
    let stop = Stop::default();
    let (hooks, kicks) = Hooks::new();
    let (clients, fetcher) = clients(&mut s, &stop, &hooks, &log)?;
    let s = Arc::new(s);

    // The startup blocks for seconds: content, migrations and the import.
    let (settings, load) = (s.clone(), parts.load.clone());
    let (hook, syncs) = (log.clone(), s.content_sync.is_some());
    let server_stop = stop.clone();
    let clients = Arc::new(clients);
    let outbound = clients.clone();
    let server = spawn_blocking(move || -> Result<Arc<Server>, String> {
        let s = settings;
        let root = &s.repo_root;
        if let Some(sync) = &s.content_sync && std::fs::create_dir_all(&sync.state_dir).is_err() {
            hook("ALERT content-sync-failed {\"msg\":\"content-sync.state_dir_unavailable\"}");
        }
        let writer = open_db(Some(&s.db_path)).map_err(shown)?;
        // More than cores: some of them wait while another makes an index that all of them need.
        let readers = 2 * std::thread::available_parallelism().map_or(4, usize::from);
        let reader = || open_reader(&s.db_path).map_err(shown);
        let content = Content { policy: loader::load_policy(root)?.into(), governance: loader::load_governance(root)?.into(), repo: None, repo_root: root.to_string_lossy().into() };
        let host = System { fixed_now: s.fixed_now };
        let flags = Flags {
            auto_review: s.auto_review.as_ref().map(|r| json!({ "functionName": r.function, "model": r.model, "maxInFlight": js::num(r.max_in_flight), "onResult": true, "scheduleResettle": true })),
            auto_review_gate: false, issue_filer: outbound.issue_filer.is_some(), issue_filer_searches_labels: true, issue_filer_absence: s.issue_filer_absence.map(str::to_owned),
            content_sync: syncs, pull_reader: outbound.pull_reader.is_some(), started_at: js::iso(host.now()),
        };
        let app = Arc::new(App::new(Box::new(host), Box::new(Shares(outbound)), Box::new(DiskLoader), s.config.clone(), s.secrets.clone(), flags, content));
        links::watch(&app, &writer, |_| {});
        let repo = load(root, None)?;
        {
            let ctx = app.ctx(Db::hold(&writer));
            let settle = !syncs && !is_superseded_boot_sha(&ctx, s.boot.sha.as_deref()).map_err(shown)?;
            import_repo(&ctx, "startup", "system:import", Some(repo.into()), settle).map_err(shown)?;
        }
        let readers = (0..readers).map(|_| reader()).collect::<Result<_, _>>()?;
        // Unless READ_WORKERS=0: snapshots are built beside the requests, over a reader of their own.
        if s.snapshots_aside {
            let (own, of) = (reader()?, Arc::downgrade(&writer));
            let writer = move || of.upgrade().map(|w| Db::hold(&w));
            let _ = app.snapshots.set(SnapshotService::new(Box::new(move || Db::hold_reader(&own)), Box::new(writer)));
        }
        Ok(Arc::new(Server::new(app, writer, readers, reader()?, server_stop, s.max_connections)))
    }).await.map_err(|_| "startup panicked")??;

    // A signal during startup must end it without listening or polling.
    if let Some(name) = *signal_seen.borrow_and_update() {
        bye(name);
        return Ok(true);
    }
    let content_sync = s.content_sync.as_ref().zip(fetcher).map(|(c, fetcher)| {
        let opts = ContentSyncOptions {
            state_dir: c.state_dir.clone(), fetcher, log: log.clone(), min_gap: c.min_gap, load: parts.load.clone(), validate: Some(c.validate.clone()), sha: c.boot.sha.clone(), date: c.boot.date.clone(),
        };
        ContentSync::new(server.app.clone(), server.writer.clone(), opts)
    });
    if let Some(sync) = &content_sync {
        let _ = clients.content_sync.set(Arc::downgrade(sync));
        let (server, runtime) = (Arc::downgrade(&server), Handle::current());
        let _ = sync.imported.set(Box::new(move || if let Some(server) = server.upgrade() { server.prepare_soon(&runtime) }));
    }
    // The worker's first sweep tick comes one interval after start, but next/claim/heartbeat sweep on demand. Extend the leases
    // for the downtime before listening so no request expires them without the grace (#28884). Fail-open on purpose: a failure
    // alerts and the server still listens; the first 30 s tick retries it, and requests in between sweep without the grace.
    let grace = |ctx: &Ctx| apply_worker_outage_grace(ctx, ctx.now()).map(drop);
    if job(&server, grace)().await.is_err() {
        log("ALERT api-worker-failed {\"stage\":\"outage-grace\",\"error\":\"failure\"}");
    }
    let socket = TcpListener::bind((s.hostname.as_str(), s.port)).await.map_err(|e| format!("cannot listen on {}:{}: {e}", s.hostname, s.port))?;
    let listener = Arc::new(HttpListener::start(socket, server.clone(), s.max_connections, parts.idle).map_err(|e| e.to_string())?);
    server.clone().prepare_soon(&Handle::current());
    let reviews = s.auto_review.is_some();
    let (checked, stopping, line) = (Mutex::new(CheckedAt::default()), stop.clone(), log.clone());
    let (dispatch_stop, resettled) = (stop.clone(), server.clone());
    let jobs = Jobs {
        sweep: {
            let (server, sweep) = (server.clone(), job(&server, move |ctx| { grace(ctx)?; sweep(ctx, ctx.now(), None).map(drop) }));
            Arc::new(move || { let (server, sweep) = (server.clone(), sweep.clone()); async move { server.prepare().await; sweep().await }.boxed() })
        },
        dispatch: reviews.then(|| job(&server, move |ctx| autoreview::dispatch(ctx, &|| dispatch_stop.stopped()).map(drop))),
        resettle: reviews.then(|| Arc::new(move |id: String| job(&resettled, move |ctx| autoreview::resettle(ctx, &id).map(drop))()) as Arc<dyn Fn(String) -> Work + Send + Sync>),
        content_sync: content_sync.clone().map(|c| Arc::new(Synced(c)) as Arc<dyn Syncing>),
        content_interval_seconds: s.content_sync.as_ref().and_then(|c| c.interval_seconds),
        export_data: s.export_dir.clone().map(|dir| export_job(&server, dir, s.db_path.clone())),
        reconcile_prs: clients.pull_reader.is_some().then(|| job(&server, move |ctx| reconcile_prs(ctx, &mut checked.lock(), &|| stopping.stopped(), &|l| line(l)).map(drop))),
        reconcile_interval_seconds: Some(pr_reconcile::INTERVAL_SECONDS as f64),
        log: log.clone(),
    };
    let workers = start_api_workers(jobs, listener.clone(), (hooks, kicks), stop);
    log(&format!("task api listening on {}:{}", s.hostname, listener.addr.port()));
    (parts.listening)(listener.addr, &server);
    let name = signal_seen.wait_for(Option::is_some).await.ok().and_then(|s| *s).unwrap_or("closed");
    watching.abort();
    bye(name);
    let clean = workers.shutdown().await;
    if clean {
        drop((content_sync, listener, parts));
        // Closing checkpoints the write-ahead log, as TypeScript's `db.close()` does.
        let closed = spawn_blocking(move || Arc::into_inner(server).is_some_and(|s| {
            let Server { app, writer, readers, health, .. } = s;
            // Drain any background snapshot refresh before closing the writer so a compressing refresh cannot later touch a closed DB.
            if let Some(snaps) = app.snapshots.get() {
                snaps.shutdown();
            }
            drop((readers, health));
            // Freeing a gigabyte of records takes seconds, and the process ends now.
            std::mem::forget(app);
            // A snapshot that is just being built may have it for a moment.
            for _ in 0..100 {
                if Arc::strong_count(&writer) == 1 { break }
                std::thread::sleep(Duration::from_millis(10));
            }
            Arc::into_inner(writer).is_some_and(|w| w.into_inner().close().is_ok())
        })).await.unwrap_or(false);
        if !closed {
            log("ALERT api-shutdown-failed: database close failed");
        }
    }
    Ok(clean)
}

/// The app owns its outbound dependencies; the server keeps the clients too.
struct Shares(Arc<Clients>);
impl Outbound for Shares {
    fn call(&self, dep: &str, function: &str, args: &[Value]) -> Result<Value, CallError> {
        self.0.call(dep, function, args)
    }
    fn call_until(&self, dep: &str, function: &str, args: &[Value], deadline: Instant) -> Result<Value, CallError> {
        self.0.call_until(dep, function, args, deadline)
    }
}
