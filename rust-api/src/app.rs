//! Routing, the rate limits and cache of public reads, and what every request passes through. Mirrors api/src/app.ts.
//!
//! Each `http_*.rs` file holds a table of its routes (`ROUTES`); `TABLES` below lists them. `App::route` finds the route,
//! `App::run` answers the request on a connection the caller chose by the route's lane.
use crate::{
    auth::{self, Auth}, context::{App, Ctx}, db::Db, http_boundary::{self as http, RawRequest, Reply, TaskRequest}, js, mutation_boundary::{self, Access, Command},
    people::{person_row, sync_exception}, snapshot_service::{self, SnapshotService}, throughput::{is_schnitzel, throughput}, turns::{Class, class_of}, util::{ApiError, Category, MIN, Res, hmac_hex, not_found},
};
use parking_lot::{ArcMutexGuard, Mutex, RawMutex};
use regex::Regex;
use std::{collections::{BTreeMap, HashMap}, sync::{Arc, LazyLock}};

/// Which connection a route needs.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Lane {
    /// A read-only connection from the pool. A write fails ("attempt to write a readonly database"), in the replay too.
    Read,
    /// The one writer. Also for a GET that can write: standing, throughput audit entries, settling a lease.
    Write,
    /// A read that writes in rare cases: an exception that was granted or has expired, the audit entry of a throughput grant, a lease
    /// that is over. It runs on a reader. When it tries to write there, it starts over on the writer.
    Try,
    /// `Try` for a request with credentials, `Read` for the others: those never write.
    Caller,
}

pub type Handler = fn(&Ctx, &TaskRequest) -> Res<Reply>;

#[derive(Clone, Copy)]
pub enum Kind {
    /// The handler does its own limits.
    Plain(Handler),
    /// A public read behind the per-address limit and the 15 s cache (`snapshotCache` in app.ts).
    Cached(Handler),
    /// An authenticated command with idempotency (`mutate(...)`).
    Mutation(Access, Command),
}

pub struct Route {
    pub method: &'static str,
    /// `/api/v1/tasks/:id`: a `:name` segment is a parameter.
    pub path: &'static str,
    pub lane: Lane,
    pub kind: Kind,
}

/// A read through the 15 s cache.
pub const fn cached(path: &'static str, lane: Lane, handler: Handler) -> Route {
    Route { method: "GET", path, lane, kind: Kind::Cached(handler) }
}
pub const fn plain(method: &'static str, path: &'static str, lane: Lane, handler: Handler) -> Route {
    Route { method, path, lane, kind: Kind::Plain(handler) }
}
pub const fn mutation(method: &'static str, path: &'static str, access: Access, command: Command) -> Route {
    Route { method, path, lane: Lane::Write, kind: Kind::Mutation(access, command) }
}

const TABLES: &[&[Route]] = &[
    crate::http_accounts::ROUTES, crate::http_admin_writes::ROUTES, crate::http_board::ROUTES, crate::http_catalog::ROUTES, crate::http_community::ROUTES,
    crate::http_community_writes::ROUTES, crate::http_graveyard_mission::ROUTES, crate::http_history::ROUTES, crate::http_internal::ROUTES,
    crate::http_issue_map::ROUTES, crate::http_lease_writes::ROUTES, crate::http_leases::ROUTES, crate::http_mcp::ROUTES, crate::http_public::ROUTES, crate::http_session_writes::ROUTES,
];

pub fn routes() -> impl Iterator<Item = &'static Route> {
    TABLES.iter().flat_map(|t| t.iter())
}

pub struct Matched {
    pub route: &'static Route,
    params: Vec<(&'static str, String)>,
}

/// FindMyWay with `strictConfig` and `decodeStaticPath`: exact case and slashes; a static segment wins over a parameter.
fn find(method: &str, encoded: &str, gate: impl Fn(&Route) -> bool) -> Option<Matched> {
    static TABLE: LazyLock<Vec<(&'static Route, Vec<&'static str>)>> = LazyLock::new(|| {
        let mut t: Vec<_> = routes().map(|r| (r, r.path.split('/').collect::<Vec<_>>())).collect();
        // With every route in this order, the first that fits is the one the router's backtracking finds.
        t.sort_by_key(|(_, segments)| segments.iter().map(|s| s.starts_with(':')).collect::<Vec<_>>());
        t
    });
    let decoded = if encoded.contains('%') { js::decode_uri(&encoded.replace("%25", "%2525"))? } else { encoded.to_owned() };
    let given: Vec<&str> = decoded.split('/').collect();
    let fits = |(route, want): &&(&'static Route, Vec<&'static str>)| {
        route.method == method && want.len() == given.len() && want.iter().zip(&given).all(|(w, g)| w.starts_with(':') || w == g) && gate(route)
    };
    let (route, want) = TABLE.iter().find(fits)?;
    let params = want.iter().zip(&given).filter_map(|(w, g)| Some((w.strip_prefix(':')?, param(g)))).collect();
    Some(Matched { route, params })
}

/// The second decoding pass: the escapes `decodeURI` leaves.
fn param(s: &str) -> String {
    static ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new("%[0-9A-Fa-f]{2}").unwrap());
    ESCAPE.replace_all(s, |c: &regex::Captures| js::decode_uri_component(&c[0]).unwrap_or_else(|| c[0].to_owned())).into_owned()
}

impl App {
    /// The route for a request, or None (404). A HEAD falls back to its GET.
    pub fn route(&self, method: &str, path: &str) -> Option<Matched> {
        let controls = self.config.read().admin_http_controls;
        // ADR 0030: disabled control paths must miss routing altogether.
        let gate = |r: &Route| controls || !matches!(r.path, "/api/v1/admin/control" | "/api/v1/admin/controls");
        let encoded = http::routing_path(path);
        find(method, &encoded, gate).or_else(|| if method == "HEAD" { find("GET", &encoded, gate) } else { None })
    }

    /// Answers one request. `db` must match `lane(&matched)`.
    pub fn run(self: &Arc<App>, matched: Option<Matched>, raw: RawRequest, db: Db) -> Reply {
        let ctx = self.ctx(db);
        let (c, route) = begin(&ctx, matched, raw);
        finish(&c, route.and_then(|r| answer(&ctx, &c, r)))
    }

    /// The same for `Lane::Try`, with a reader as `db`. When the request turns out to write, nothing has been written and the reader is
    /// free again: then `run_again` answers it.
    pub fn try_read(self: &Arc<App>, matched: Option<Matched>, raw: RawRequest, db: Db) -> Result<Reply, Again> {
        let ctx = self.ctx(db);
        let (c, route) = begin(&ctx, matched, raw);
        let route = match route { Ok(r) => r, Err(e) => return Ok(finish(&c, Err(e))) };
        let trying = http::Trying::new();
        let out = answer(&ctx, &c, route);
        drop(trying);
        if ctx.db.write_wanted() { Err(Again { c, route }) } else { Ok(finish(&c, out)) }
    }

    /// Answers the request from its start, on the writer. Its limits are charged already, and it keeps its ID.
    pub fn run_again(self: &Arc<App>, Again { c, route }: Again, db: Db) -> Reply {
        let mut ctx = self.ctx(db);
        ctx.started_over = true;
        finish(&c, answer(&ctx, &c, route))
    }
}

/// A request that ran on a reader and has to write.
pub struct Again {
    pub c: TaskRequest,
    route: &'static Route,
}

/// What comes before the handler.
fn begin(ctx: &Ctx, matched: Option<Matched>, raw: RawRequest) -> (TaskRequest, Res<&'static Route>) {
    let (path, query) = (http::request_path(&raw.path), js::search_params(&raw.query));
    // The first draw of every request.
    let mut c = TaskRequest { raw, path, query, request_id: format!("req_{}", ctx.random_token(9)), params: vec![] };
    let route = (|| {
        // Apply the internal rate limit before any body read, even on a route miss.
        if !c.raw.pre_admitted && (c.path == "/internal" || c.path.starts_with("/internal/")) {
            unauth_call(ctx, &c, "internal")?;
        }
        let Some(m) = matched else { return Err(not_found("route")) };
        c.params = m.params;
        if c.params.iter().any(|(_, v)| v.is_empty()) {
            return Err(not_found("route"));
        }
        Ok(m.route)
    })();
    (c, route)
}

fn answer(ctx: &Ctx, c: &TaskRequest, route: &Route) -> Res<Reply> {
    match route.kind {
        Kind::Plain(handler) => handler(ctx, c),
        Kind::Cached(handler) => snapshot_cache(ctx, c, handler),
        Kind::Mutation(access, command) => mutation_boundary::mutate(ctx, c, access, command, class_of(route.method, route.path) != Class::Other),
    }
}

fn finish(c: &TaskRequest, out: Res<Reply>) -> Reply {
    let mut reply = http::response_headers(c, out.unwrap_or_else(|e| http::failure(e, c)));
    if reply.encoded {
        let n = reply.body.len().to_string();
        reply = reply.header("content-length", n);
    }
    if c.raw.method == "HEAD" {
        reply.body = [].into();
    }
    reply
}

/// The lane of a request: `Read`, `Write` or `Try`. One without a route only needs the 404.
pub fn lane(app: &App, m: &Option<Matched>, raw: &RawRequest) -> Lane {
    let Some(m) = m else { return Lane::Read };
    let has = |name: &str| raw.headers.iter().any(|(k, _)| k == name);
    // Only `ask_question` and `report_bug` write to SQLite, and both require a bearer token.
    // Anonymous MCP calls never write; authenticated read tools fall back to the writer only if standing writes an audit.
    if m.route.path == "/api/v1/mcp" {
        if !has("authorization") {
            return Lane::Read;
        }
        return if crate::mcp::tools::is_write_mcp_call(&raw.body) { Lane::Write } else { Lane::Try };
    }
    match m.route.lane {
        // Built beside the requests, the snapshot takes its own connections.
        _ if m.route.path == SNAPSHOT_PATH && app.snapshots.get().is_some() => Lane::Read,
        Lane::Caller if has("authorization") || has("cookie") => Lane::Try,
        Lane::Caller => Lane::Read,
        lane => lane,
    }
}

pub fn is_snapshot_route(m: &Option<Matched>) -> bool {
    m.as_ref().is_some_and(|m| m.route.path == SNAPSHOT_PATH)
}

/// Whether this route requires a session credential (Bearer or `__Host-shrincs_session`) before reading its body.
pub fn requires_session_before_body(m: &Option<Matched>) -> bool {
    let Some(m) = m else { return false };
    matches!(m.route.kind, Kind::Mutation(..)) || m.route.path.starts_with("/api/v1/missions/graveyard/")
}

/// Returns the cache key if this request uses the 15 s response cache (excluding `/api/v1/snapshot`, `include_grace=1`, and single-lease detail).
pub fn coalesced_cache_key(m: &Option<Matched>, raw: &RawRequest) -> Option<String> {
    let m = m.as_ref()?;
    if !matches!(m.route.kind, Kind::Cached(_)) || m.route.path == SNAPSHOT_PATH {
        return None;
    }
    let path = http::request_path(&raw.path);
    if http::is_lease_detail_path(&path) {
        return None;
    }
    let query = js::search_params(&raw.query);
    if path == "/api/v1/leases" && query.iter().find(|(k, _)| k == "include_grace").map(|(_, v)| v.as_str()) == Some("1") {
        return None;
    }
    let c = TaskRequest { raw: RawRequest::default(), path, query, request_id: String::new(), params: vec![] };
    Some(cache_key(&c))
}
const SNAPSHOT_PATH: &str = "/api/v1/snapshot";

// ---- who is calling -----------------------------------------------------------------------------------------------

/// Collapse IPv6 addresses to their /64 prefix so one host allocation cannot rotate host bits past per-address limits.
fn normalize_addr(raw: &str) -> String {
    static MAPPED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(?:0{0,4}:){0,5}:?ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$").unwrap());
    let clean = raw.strip_prefix('[').unwrap_or(raw);
    let clean = clean.strip_suffix(']').unwrap_or(clean).split('%').next().unwrap_or("");
    if !clean.contains(':') {
        return clean.to_owned();
    }
    // An IPv4-mapped address keeps its own key; without this every one of them would share the all-zero /64.
    if let Some(m) = MAPPED.captures(clean) {
        return m[1].to_owned();
    }
    let mut halves = clean.split("::");
    let mut groups = || halves.next().unwrap_or("").split(':').filter(|g| !g.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    let (mut full, right) = (groups(), groups());
    full.resize(full.len().max(8usize.saturating_sub(right.len())), "0".into());
    full.extend(right);
    let prefix: Vec<String> = full.iter().take(4).map(|g| format!("{g:0>4}").to_lowercase()).collect();
    format!("{}::/64", prefix.join(":"))
}

/// Keyed hash of the caller's address (REQ-1318). Key on the LAST X-Forwarded-For hop: CloudFront appends the real viewer
/// address to it, and every earlier hop is viewer-controlled.
pub fn addr_key_app(app: &App, forwarded_for: Option<&str>) -> String {
    let last = forwarded_for.unwrap_or("").split(',').map(js::trim).rfind(|s| !s.is_empty()).unwrap_or("unknown").to_owned();
    let mut h = hmac_hex(&app.secrets.read().address_hash_key, normalize_addr(&last));
    h.truncate(32);
    h
}
pub fn addr_key_of(ctx: &Ctx, forwarded_for: Option<&str>) -> String {
    addr_key_app(&ctx.app, forwarded_for)
}
pub fn addr_key(ctx: &Ctx, c: &TaskRequest) -> String {
    addr_key_of(ctx, c.header("x-forwarded-for").as_deref())
}

pub fn require_auth(ctx: &Ctx, c: &TaskRequest) -> Res<Auth> {
    let a = auth::authenticate(ctx, c.header("authorization").as_deref(), c.header("cookie").as_deref())?.ok_or(ApiError::bare(Category::Unauthenticated))?;
    // ADR 0019: an exception that expired (or was granted) since the last refresh takes effect on the next call.
    if let Some(p) = person_row(ctx, a.person)? {
        sync_exception(ctx, p, "auth-sync")?;
    }
    Ok(a)
}

/// The person behind a session that may be absent (`optionalPerson`).
pub fn optional_person(ctx: &Ctx, c: &TaskRequest) -> Res<Option<i64>> {
    let a = auth::authenticate(ctx, c.header("authorization").as_deref(), c.header("cookie").as_deref())?;
    let Some(a) = a.filter(|a| a.session.role != "orchestrator") else { return Ok(None) };
    if let Some(p) = person_row(ctx, a.person)? {
        sync_exception(ctx, p, "auth-sync")?;
    }
    Ok(Some(a.person))
}

// ---- limits --------------------------------------------------------------------------------------------------------

/// A per-person rate limit: the resolved tier and profile default, so T4/T5/M tier rates apply without a profile (ADR 0020).
/// `key` is contributor_mutations_per_minute or next_task_min_interval_seconds.
pub fn person_limit(ctx: &Ctx, person: i64, key: &str, fallback: f64) -> Res<f64> {
    let Some(p) = person_row(ctx, person)? else { return Ok(fallback) };
    Ok(throughput(ctx, &p, false, None)?.limits.get(key).unwrap_or(fallback))
}

/// Spends one token of the person's mutation bucket, shared by HTTP and MCP.
pub fn contributor_mutation(ctx: &Ctx, person: i64) -> Res {
    let per_min = person_limit(ctx, person, "contributor_mutations_per_minute", ctx.policy.rate("contributor_mutations_per_minute", 30.0))?;
    ctx.app.limiter.lock().take(&format!("mut:{person}"), per_min, per_min / 60_000.0, ctx.now(), "contributor-mutations")
}

pub fn is_schnitzel_bearer(ctx: &Ctx, authorization: Option<&str>) -> Res<bool> {
    let Some(authorization) = authorization.filter(|a| !a.is_empty()) else { return Ok(false) };
    match auth::authenticate(ctx, Some(authorization), None)? {
        Some(a) if a.session.role != "orchestrator" => is_schnitzel(ctx, a.person),
        _ => Ok(false),
    }
}

pub fn public_read(ctx: &Ctx, c: &TaskRequest) -> Res {
    if ctx.started_over || c.raw.pre_admitted {
        return Ok(());
    }
    if is_schnitzel_bearer(ctx, c.header("authorization").as_deref())? {
        return Ok(());
    }
    let (burst, per_min) = (ctx.policy.rate("public_burst", 30.0), ctx.policy.rate("public_reads_per_minute", 120.0));
    ctx.app.ip_limiter.lock().take(&format!("read:{}", addr_key(ctx, c)), burst, per_min / 60_000.0, ctx.now(), "public-reads")
}

/// Unauthenticated public read limit without needing a DB connection (for anonymous requests).
pub fn public_read_app(app: &App, forwarded_for: Option<&str>) -> Res {
    let policy = app.content.read().policy.clone();
    let (burst, per_min) = (policy.rate("public_burst", 30.0), policy.rate("public_reads_per_minute", 120.0));
    app.ip_limiter.lock().take(&format!("read:{}", addr_key_app(app, forwarded_for)), burst, per_min / 60_000.0, app.host.now(), "public-reads")
}

/// Unauthenticated MCP admission (`public_read` + per-address `mcp` bucket) without needing a DB connection.
pub fn mcp_anon_admit_app(app: &App, forwarded_for: Option<&str>) -> Res {
    public_read_app(app, forwarded_for)?;
    let policy = app.content.read().policy.clone();
    let per_min = policy.rate("mcp_calls_per_minute_per_address", 60.0);
    app.ip_limiter.lock().take(&format!("mcp:{}", addr_key_app(app, forwarded_for)), policy.rate("mcp_burst", 20.0), per_min / 60_000.0, app.host.now(), "mcp-calls-per-address")
}

/// Unauthenticated routes outside `public_read` (OAuth start, HMAC-gated internal calls): per-address bucket.
pub fn unauth_call(ctx: &Ctx, c: &TaskRequest, kind: &str) -> Res {
    let per_min = ctx.policy.rate(&format!("{kind}_per_minute_per_address"), 60.0);
    let reason = format!("{}-per-address", kind.replace('_', "-"));
    ctx.app.ip_limiter.lock().take(&format!("{kind}:{}", addr_key(ctx, c)), per_min, per_min / 60_000.0, ctx.now(), &reason)
}

/// Same per-address bucket without needing a DB connection (checked before reading request bodies).
pub fn unauth_call_app(app: &App, forwarded_for: Option<&str>, kind: &str) -> Res {
    let policy = app.content.read().policy.clone();
    let per_min = policy.rate(&format!("{kind}_per_minute_per_address"), 60.0);
    let reason = format!("{}-per-address", kind.replace('_', "-"));
    app.ip_limiter.lock().take(&format!("{kind}:{}", addr_key_app(app, forwarded_for)), per_min, per_min / 60_000.0, app.host.now(), &reason)
}

/// Serves a fresh cached response directly without acquiring a SQLite connection.
pub fn cached_hit_app(app: &App, key: &str) -> Option<Reply> {
    app.cache.lock().get(key, app.host.now()).map(|(status, body, remaining)| {
        share_large_body(Reply {
            status, headers: vec![("content-type".into(), "application/json".into()), ("cache-control".into(), format!("public, max-age={}", remaining.div_euclid(1000)))], body, encoded: false,
        })
    })
}

// ---- the 15 s cache of public reads (REQ-604) ------------------------------------------------------------------------

pub const CACHE_MS: i64 = 15_000;
const CACHE_MAX: usize = 2_000;
const CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

const VALID_TASK_KINDS: [&str; 17] = [
    "area-review", "finding-review", "object-review", "reproduce", "refute-attempt", "crosstest-vectors", "crosstest-adapter", "model-section", "proof-recheck",
    "proof-new", "statement-check", "lead-research", "explainer-module", "graph-curation", "triage", "baseline-update", "unsolicited-finding",
];
const VALID_TASK_STATES: [&str; 9] = ["proposed", "open", "backlog", "full", "awaiting-outcome", "done", "stale-baseline", "paused", "retired"];

/// Route path plus only the parameters this route reads, in a fixed order, so ignored query strings share one entry.
pub fn cache_key(c: &TaskRequest) -> String {
    let allowed: &[&str] = match c.path.as_str() {
        "/api/v1/tasks" => &["claimable", "kind", "state", "limit", "cursor"],
        "/api/v1/audit" => &["after", "limit", "object", "op"],
        "/api/v1/misalignments" => &["state"],
        "/api/v1/follow-ups" => &["limit", "offset"],
        _ => &[],
    };
    let parts: Vec<String> = allowed.iter().filter_map(|p| {
        let v = c.query(p)?;
        let v = match (c.path.as_str(), *p) {
            ("/api/v1/tasks", "claimable") => if v == "true" || v == "1" { "1" } else { "0" },
            ("/api/v1/tasks", "kind") if !v.is_empty() && !VALID_TASK_KINDS.contains(&v) => "__none__",
            ("/api/v1/tasks", "state") if !v.is_empty() && !VALID_TASK_STATES.contains(&v) => "__none__",
            _ => v,
        };
        Some(format!("{p}={}", js::encode_uri_component(v)))
    }).collect();
    if parts.is_empty() { c.path.clone() } else { format!("{}?{}", c.path, parts.join("&")) }
}

struct Entry {
    at: i64,
    bytes: usize,
    used: u64,
    status: u16,
    body: Arc<[u8]>,
}

/// Bounded LRU cache with entry count, byte budget, and expired-entry sweeping.
#[derive(Default)]
pub struct SnapshotCache {
    entries: HashMap<String, Entry>,
    order: BTreeMap<u64, String>,
    total: usize,
    uses: u64,
    pruned_at: Option<i64>,
}

impl SnapshotCache {
    fn remove(&mut self, key: &str) -> Option<Entry> {
        let e = self.entries.remove(key)?;
        self.order.remove(&e.used);
        self.total -= e.bytes;
        Some(e)
    }
    fn insert(&mut self, key: &str, mut e: Entry) {
        self.uses += 1;
        e.used = self.uses;
        self.total += e.bytes;
        self.order.insert(self.uses, key.to_owned());
        self.entries.insert(key.to_owned(), e);
    }
    fn prune(&mut self, now: i64) {
        self.pruned_at = Some(now);
        let stale: Vec<String> = self.entries.iter().filter(|(_, e)| now - e.at >= CACHE_MS).map(|(k, _)| k.clone()).collect();
        stale.iter().for_each(|k| drop(self.remove(k)));
    }
    pub fn is_fresh(&self, key: &str, now: i64) -> bool {
        self.entries.get(key).is_some_and(|e| CACHE_MS - (now - e.at) > 0)
    }
    /// The stored reply and how long it stays fresh.
    fn get(&mut self, key: &str, now: i64) -> Option<(u16, Arc<[u8]>, i64)> {
        if !self.entries.is_empty() && self.pruned_at.is_none_or(|at| (now - at).abs() >= 1_000) {
            self.prune(now);
        }
        let e = self.remove(key)?;
        let remaining = CACHE_MS - (now - e.at);
        if remaining <= 0 {
            return None;
        }
        let out = (e.status, e.body.clone(), remaining);
        self.insert(key, e);
        Some(out)
    }
    fn set(&mut self, key: &str, status: u16, body: Arc<[u8]>, now: i64) {
        self.prune(now);
        self.remove(key);
        // Two bytes per character of the key, as the TypeScript counts.
        let bytes = js::len(key) * 2 + body.len();
        if bytes > CACHE_MAX_BYTES {
            return;
        }
        while self.entries.len() >= CACHE_MAX || self.total + bytes > CACHE_MAX_BYTES {
            let Some(oldest) = self.order.values().next().cloned() else { break };
            self.remove(&oldest);
        }
        self.insert(key, Entry { at: now, bytes, used: 0, status, body });
    }
}

/// The answers that are being made, by key. An explicit `users` counter ensures deterministic removal without `Arc::strong_count` races.
struct FlightEntry {
    lock: Arc<Mutex<()>>,
    users: usize,
}
#[derive(Default)]
struct Flights(Mutex<HashMap<String, FlightEntry>>);

struct FlightUser<'a> {
    flights: &'a Flights,
    key: &'a str,
}
impl Drop for FlightUser<'_> {
    fn drop(&mut self) {
        let mut all = self.flights.0.lock();
        if let Some(e) = all.get_mut(self.key) {
            e.users -= 1;
            if e.users == 0 {
                all.remove(self.key);
            }
        }
    }
}

struct Landing<'a> {
    _turn: ArcMutexGuard<RawMutex, ()>,
    _user: FlightUser<'a>,
}

const SHARED_BODY_MIN_BYTES: usize = 1 << 20;

/// `shareLargeBody`: TypeScript sends a large body as a stream over one shared buffer, with its length in a header. Here every
/// body is shared; the header is what remains.
pub fn share_large_body(r: Reply) -> Reply {
    let n = r.body.len();
    if n < SHARED_BODY_MIN_BYTES { r } else { r.header("content-length", n.to_string()) }
}

/// Public reads are served from a 15 s cache: bounded LRU, stale entries dropped on access.
fn snapshot_cache(ctx: &Ctx, c: &TaskRequest, handler: Handler) -> Res<Reply> {
    if c.path == "/api/v1/leases" && c.query("include_grace") == Some("1") {
        return handler(ctx, c);
    }
    public_read(ctx, c)?;
    // A single-lease read always reflects the latest write; the list and every other public read stay cached (REQ-604).
    if http::is_lease_detail_path(&c.path) {
        return handler(ctx, c);
    }
    if c.path == SNAPSHOT_PATH && ctx.app.snapshots.get().is_some() {
        // A build takes one of the connections, perhaps this one.
        if let Some(s) = ctx.db.released(|| Ok(SnapshotService::get(&ctx.app)))? {
            return Ok(snapshot_service::reply(&s, c.header("accept-encoding").as_deref(), ctx.now()));
        }
        // No build and nothing to serve: build it here, as without the service.
    }
    let key = cache_key(c);
    let reply = |status, body: Arc<[u8]>, age: i64| share_large_body(Reply {
        status, headers: vec![("content-type".into(), "application/json".into()), ("cache-control".into(), format!("public, max-age={age}"))], body, encoded: false,
    });
    let hit = || ctx.app.cache.lock().get(&key, ctx.now()).map(|(status, body, remaining)| reply(status, body, remaining.div_euclid(1000)));
    if let Some(r) = hit() {
        return Ok(r);
    }
    // `inFlightSnapshots`: one request makes the answer and the others wait for it, without the database. Each answer would take
    // the time and memory of the first again, and the largest has more than 100 MB.
    let flights = ctx.app.state.get(Flights::default);
    let flight = {
        let mut all = flights.0.lock();
        let entry = all.entry(key.clone()).or_insert_with(|| FlightEntry { lock: Arc::new(Mutex::new(())), users: 0 });
        entry.users += 1;
        entry.lock.clone()
    };
    let user = FlightUser { flights: &flights, key: &key };
    let (turn, waited) = match flight.try_lock_arc() {
        Some(turn) => (turn, false),
        None => (ctx.db.released(|| Ok(flight.lock_arc()))?, true),
    };
    let _landing = Landing { _turn: turn, _user: user };
    if let Some(r) = hit() {
        return Ok(r);
    }
    // Re-align DB snapshot and `Content` if this reader released SQLite while waiting on another flight.
    let refreshed;
    let run_ctx = if waited { refreshed = ctx.refresh_read(); &refreshed } else { ctx };
    let r = handler(run_ctx, c)?;
    // Cache only the encoded JSON, never the per-request headers.
    if !r.encoded {
        return Ok(r);
    }
    run_ctx.app.cache.lock().set(&key, r.status, r.body.clone(), run_ctx.now());
    Ok(reply(r.status, r.body, CACHE_MS / 1000))
}

/// `/healthz` probes one address may make: a health checker asks a few times a minute.
const HEALTHZ_BURST: f64 = 20.0;
const HEALTHZ_PER_MINUTE: f64 = 60.0;

/// Whether a `/healthz` probe from this address is within its rate (does not require a DB connection).
pub fn healthz_allowed_app(app: &App, forwarded_for: Option<&str>) -> bool {
    let Some(xff) = forwarded_for.filter(|x| !x.is_empty()) else { return true };
    let key = format!("healthz:{}", addr_key_app(app, Some(xff)));
    app.ip_limiter.lock().take(&key, HEALTHZ_BURST, HEALTHZ_PER_MINUTE / MIN as f64, app.host.now(), "healthz").is_ok()
}

/// Whether a `/healthz` probe from this address is within its rate. A probe with no `X-Forwarded-For` did not come through
/// the CDN (the host's own check) and is never limited.
pub fn healthz_allowed(ctx: &Ctx, forwarded_for: Option<&str>) -> bool {
    healthz_allowed_app(&ctx.app, forwarded_for)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(normalize_addr("203.0.113.7"), "203.0.113.7");
        assert_eq!(normalize_addr("[2001:DB8::1]"), "2001:0db8:0000:0000::/64");
        assert_eq!(normalize_addr("::ffff:10.0.0.1"), "10.0.0.1");
        assert_eq!(normalize_addr("fe80::1%eth0"), "fe80:0000:0000:0000::/64");
        assert_eq!(normalize_addr("1:2:3:4:5:6:7:8"), "0001:0002:0003:0004::/64");
    }

    #[test]
    fn matching() {
        let at = |m: &str, p: &str| find(m, &http::routing_path(p), |_| true).map(|x| (x.route.path, x.params.into_iter().map(|p| p.1).collect::<Vec<_>>()));
        let one = |p, v: &str| Some((p, vec![v.to_owned()]));
        assert_eq!(at("GET", "/api/v1/tasks/map"), Some(("/api/v1/tasks/map", vec![])));
        assert_eq!(at("GET", "/api/v1/tasks/x"), one("/api/v1/tasks/:id", "x"));
        assert_eq!(at("GET", "/api/v1/%6de"), Some(("/api/v1/me", vec![])));
        assert_eq!(at("GET", "/api/v1/implementer/subjects/a%2Fb"), one("/api/v1/implementer/subjects/:id", "a/b"));
        assert_eq!(at("GET", "/api/v1/implementer/subjects/a%252Fb"), one("/api/v1/implementer/subjects/:id", "a%2Fb"));
        assert_eq!(at("GET", "/api/v1/implementer/subjects/%ZZ"), one("/api/v1/implementer/subjects/:id", "%ZZ"));
        assert_eq!(at("GET", "/api/v1/status/"), None);
        assert_eq!(at("GET", "/api/v1/Status"), None);
        assert_eq!(at("DELETE", "/auth/sessions/current"), one("/auth/sessions/:id", "current"));
    }

    /// Twenty requests for one answer at once, and again after it is too old.
    #[test]
    fn one_request_makes_the_answer() {
        use crate::{checker::loader, context::{ApiConfig, ApiSecrets, CallError, Content, DiskLoader, Flags, Host, Outbound}, db::{open_db, open_reader}};
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst};
        static MADE: AtomicUsize = AtomicUsize::new(0);
        static NOW: AtomicI64 = AtomicI64::new(1_797_300_000_000);
        struct Nothing;
        impl Host for Nothing {
            fn now(&self) -> i64 { NOW.load(SeqCst) }
            fn random(&self) -> f64 { 0.0 }
            fn random_bytes(&self, n: usize) -> Vec<u8> { vec![0; n] }
        }
        impl Outbound for Nothing {
            fn call(&self, _: &str, _: &str, _: &[serde_json::Value]) -> Result<serde_json::Value, CallError> { unreachable!() }
        }
        fn slow(_: &Ctx, _: &TaskRequest) -> Res<Reply> {
            std::thread::sleep(std::time::Duration::from_millis(100));
            Ok(Reply::json(200, &serde_json::json!({ "made": MADE.fetch_add(1, SeqCst) })))
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let content = Content { policy: loader::load_policy(root).unwrap().into(), governance: loader::load_governance(root).unwrap().into(), repo: None, repo_root: "".into() };
        let app = Arc::new(App::new(Box::new(Nothing), Box::new(Nothing), Box::new(DiskLoader), ApiConfig::default(), ApiSecrets::default(), Flags::default(), content));
        let file = std::env::temp_dir().join(format!("shrincs-flights-{}", std::process::id()));
        let _writer = open_db(Some(&file)).unwrap();
        let readers = [open_reader(&file).unwrap(), open_reader(&file).unwrap()];
        for round in 0..2 {
            std::thread::scope(|s| for n in 0..20 {
                let (app, reader) = (&app, &readers[n % 2]);
                s.spawn(move || {
                    let raw = RawRequest { method: "GET".into(), path: "/api/v1/status".into(), query: String::new(), headers: vec![("x-forwarded-for".into(), format!("10.0.{round}.{n}"))], body: vec![], ..Default::default() };
                    let c = TaskRequest { path: raw.path.clone(), raw, query: vec![], request_id: String::new(), params: vec![] };
                    let r = snapshot_cache(&app.ctx(Db::hold_reader(reader)), &c, slow).unwrap();
                    assert_eq!(*r.body, *format!("{{\"made\":{round}}}").as_bytes());
                });
            });
            assert_eq!((MADE.load(SeqCst), app.state.get(Flights::default).0.lock().len()), (round + 1, 0));
            NOW.fetch_add(CACHE_MS, SeqCst);
        }
        for end in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{end}", file.display())); }
    }

    /// Two routes of one method and path would hide each other.
    #[test]
    fn no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        assert!(routes().all(|r| seen.insert((r.method, r.path))));
    }
}
