//! Hash-chained append-only audit log (REQ-611, REQ-612, REQ-614). Mirrors api/src/audit.ts.
use crate::{context::Ctx, db::{Args, Db}, js, util::{Object, Res, canonical, parse_json, sha256}};
use rusqlite::params;
use serde_json::{Value, json};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Default)]
pub struct AuditInput<'a> {
    pub at: String,
    pub actor: String,
    pub op: &'a str,
    pub object: String,
    pub prior_state: Option<String>,
    pub new_state: Option<String>,
    pub reason: Option<String>,
    pub request_id: String,
    /// The replay payload (REQ-614), a `json!({...})` object, or Null.
    pub data: Value,
}

/// Keys that must never be written to the public log (REQ-612), compared without regard to case.
const FORBIDDEN_KEYS: [&str; 21] = [
    "access_token", "refresh_token", "token", "device_code", "poll_token", "email", "address", "ip", "addr", "github_token", "csrf_token", "cookie",
    "set_cookie", "authorization", "session_id", "password", "passphrase", "secret", "api_key", "private_key", "hmac_key",
];

fn scrub(v: &Value, depth: u32) -> Value {
    if depth > 32 {
        return "[truncated]".into();
    }
    match v {
        Value::Array(a) => a.iter().map(|x| scrub(x, depth + 1)).collect(),
        Value::Object(o) => o.iter()
            .filter(|(k, _)| !FORBIDDEN_KEYS.iter().any(|f| f.eq_ignore_ascii_case(k)))
            .map(|(k, x)| (k.clone(), scrub(x, depth + 1))).collect::<Object>().into(),
        _ => v.clone(),
    }
}

crate::row! {
    /// An entry as stored. `data` is JSON text.
    pub struct AuditRow {
        pub seq: i64, pub at: String, pub actor: String, pub op: String, pub object: String, pub prior_state: Option<String>, pub new_state: Option<String>,
        pub reason: Option<String>, pub request_id: String, pub data: Option<String>, pub prev_hash: String, pub hash: String,
    }
}

/// `AuditEntry` as a rebuild replays it: `data` is parsed.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct AuditEntry {
    pub seq: i64,
    pub at: String,
    pub actor: String,
    pub op: String,
    pub object: String,
    pub prior_state: Option<String>,
    pub new_state: Option<String>,
    pub reason: Option<String>,
    pub request_id: String,
    /// An object or Null.
    pub data: Value,
}

impl AuditRow {
    /// Parses `data`: absent/empty is `Value::Null`; invalid JSON returns `None` rather than coercing to `Null`.
    pub fn parsed_data(&self) -> Option<Value> {
        match self.data.as_deref() {
            None | Some("") => Some(Value::Null),
            Some(raw) => js::parse(raw),
        }
    }
    /// `entryHash`. Returns `None` if stored `data` is malformed JSON.
    pub fn entry_hash(&self) -> Option<String> {
        let data = self.parsed_data()?;
        Some(sha256(canonical(&json!({
            "seq": self.seq, "at": self.at, "actor": self.actor, "op": self.op, "object": self.object, "prior_state": self.prior_state, "new_state": self.new_state,
            "reason": self.reason, "request_id": self.request_id, "data": data, "prev_hash": self.prev_hash,
        }))))
    }
    /// The entry as the `replay_*` functions take it.
    pub fn entry(&self) -> AuditEntry {
        AuditEntry {
            seq: self.seq, at: self.at.clone(), actor: self.actor.clone(), op: self.op.clone(), object: self.object.clone(), prior_state: self.prior_state.clone(),
            new_state: self.new_state.clone(), reason: self.reason.clone(), request_id: self.request_id.clone(), data: parse_json(self.data.as_deref()),
        }
    }
    /// The public entry, in column order.
    pub fn to_json(&self) -> Value {
        json!({
            "seq": self.seq, "at": self.at, "actor": self.actor, "op": self.op, "object": self.object, "prior_state": self.prior_state, "new_state": self.new_state,
            "reason": self.reason, "request_id": self.request_id, "data": parse_json(self.data.as_deref()), "prev_hash": self.prev_hash, "hash": self.hash,
        })
    }
}

/// Append one entry. Call inside the mutation's transaction so state and log commit together.
/// Writes nothing while `ctx.db.suppressed` is set.
pub fn append_audit(ctx: &Ctx, e: AuditInput) -> Res<AuditRow> {
    if ctx.db.suppressed.get() {
        return Ok(AuditRow { at: e.at, actor: e.actor, op: e.op.to_owned(), object: e.object, request_id: e.request_id, prev_hash: GENESIS.into(), hash: GENESIS.into(), ..Default::default() });
    }
    let last = ctx.db.get::<(i64, String)>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1", [])?;
    let (seq, prev_hash) = last.unwrap_or((0, GENESIS.into()));
    let mut row = AuditRow {
        seq: seq + 1, at: e.at, actor: e.actor, op: e.op.to_owned(), object: e.object, prior_state: e.prior_state, new_state: e.new_state, reason: e.reason,
        request_id: e.request_id, data: e.data.is_object().then(|| js::stringify(&scrub(&e.data, 0))), prev_hash, hash: String::new(),
    };
    row.hash = row.entry_hash().expect("scrubbed JSON is valid");
    ctx.db.run(
        "INSERT INTO audit (seq, at, actor, op, object, prior_state, new_state, reason, request_id, data, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![row.seq, row.at, row.actor, row.op, row.object, row.prior_state, row.new_state, row.reason, row.request_id, row.data, row.prev_hash, row.hash],
    )?;
    Ok(row)
}

pub struct AuditQuery<'a> {
    pub after: i64,
    pub limit: i64,
    pub object: Option<&'a str>,
    pub op: Option<&'a str>,
}
impl Default for AuditQuery<'_> {
    fn default() -> Self {
        Self { after: 0, limit: 100, object: None, op: None }
    }
}

/// Keep optional filters indexable. Returns `{ entries, next_after }`.
pub fn read_audit_page(db: &Db, q: &AuditQuery) -> Res<Value> {
    let mut a = Args::default();
    let mut filter = format!("seq > {}", a.put(q.after.max(0)));
    for (column, v) in [("object", q.object), ("op", q.op)] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            filter += &format!(" AND {column} = {}", a.put(v.to_owned()));
        }
    }
    let limit = q.limit.clamp(1, 1000);
    let sql = format!("SELECT * FROM audit WHERE {filter} ORDER BY seq LIMIT {}", a.put(limit));
    let rows = db.all::<AuditRow>(&sql, a.params())?;
    let next = (rows.len() as i64 == limit).then(|| rows.last().map(|r| r.seq)).flatten();
    Ok(json!({ "entries": rows.iter().map(AuditRow::to_json).collect::<Vec<_>>(), "next_after": next }))
}

pub fn all_audit(db: &Db) -> Res<Vec<AuditRow>> {
    db.all("SELECT * FROM audit ORDER BY seq", [])
}

/// The last `n` entries, oldest first.
pub fn audit_tail(db: &Db, n: i64) -> Res<Vec<AuditRow>> {
    let mut rows = db.all::<AuditRow>("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", [n])?;
    rows.reverse();
    Ok(rows)
}

pub struct Chain {
    pub ok: bool,
    /// The first bad seq, or None when intact.
    pub bad_seq: Option<i64>,
    pub head: String,
}

/// Verify sequence continuity and the hash chain.
pub fn verify_chain(entries: &[AuditRow]) -> Chain {
    let (mut prev, mut expect) = (GENESIS, entries.first().map_or(1, |e| e.seq));
    for e in entries {
        if e.seq != expect || e.prev_hash != prev || e.entry_hash().as_deref() != Some(e.hash.as_str()) {
            return Chain { ok: false, bad_seq: Some(e.seq), head: prev.to_owned() };
        }
        (prev, expect) = (&e.hash, expect + 1);
    }
    Chain { ok: true, bad_seq: None, head: prev.to_owned() }
}

/// `{ ok, bad_seq, head }` of the stored log.
pub fn verify_db_chain(db: &Db) -> Res<Value> {
    let c = verify_chain(&all_audit(db)?);
    Ok(json!({ "ok": c.ok, "bad_seq": c.bad_seq, "head": c.head }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_data_fails_verify_chain() {
        let mut row = AuditRow {
            seq: 1, at: "2026-12-16T00:00:00.000Z".into(), actor: "u1".into(), op: "test".into(), object: "obj".into(),
            prior_state: None, new_state: None, reason: None, request_id: "r1".into(), data: None, prev_hash: GENESIS.into(), hash: String::new(),
        };
        row.hash = row.entry_hash().unwrap();
        assert!(verify_chain(std::slice::from_ref(&row)).ok);
        row.data = Some("{tampered".into());
        let c = verify_chain(std::slice::from_ref(&row));
        assert_eq!((c.ok, c.bad_seq), (false, Some(1)));
        assert_eq!(AuditQuery::default().limit, 100);
    }
}
