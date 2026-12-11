//! `audit`: the hash-chained operator record.
//!
//! Every entry carries the hash of the one before it, so a deletion from the
//! middle is **detectable** rather than silent. That is the property that makes
//! an audit log worth keeping: a log that can be edited without evidence tells
//! you only what its editor wanted you to see.
//!
//! The shape, typed columns, composite indexes led by `server_id`, a retention
//! column with an index to sweep it, is the one the existing audit plugin
//! already uses (`docs/STORAGE.md` L5). What is deliberately *not* copied is
//! its own database file per plugin: one database, one pool, one backup.

mod snapshot;

use std::sync::Arc;

use prost::Message as _;
use sha2::{Digest as _, Sha256};
use starling_proto_fancy::audit::audit_server::{Audit, AuditServer};
use starling_proto_fancy::audit::{
    Attachment, Entry, EntryPage, QueryRequest, RecordResult, VerifyRequest, VerifyResult,
};
use starling_proto_fancy::fancy::feature::{
    AuditEnvelope, AuditRecord, Config, Page, ProfileSnapshot, SnapshotQuery,
    VerifyResult as VerifyResultMsg, audit_envelope,
};
use starling_proto_fancy::fancy::wire::PageInfo;
use starling_proto_fancy::perm::Perm;
use starling_proto_fancy::types::ServiceKind;
use starling_runtime::ids::{Uuid7, now_ms};
use starling_runtime::log::{Category, LogEvent, Logger};
use starling_runtime::permit::Permit;
use starling_runtime::plane::{Actions, ClientService, Fanout, Inbound, Plane, to_conn};
use starling_runtime::serve::{Serve, ServiceContext, ServiceError};
use starling_runtime::storage::{Migration, Store};
use starling_runtime::trail;
use tonic::{Request, Response, Status};

/// The schema, with the indexes the three query shapes actually use.
const SCHEMA: &[Migration<'static>] = &[
    Migration::new(
        "0001_audit",
        &[
            "CREATE TABLE IF NOT EXISTS server_audit (\
             server_id BIGINT NOT NULL, id BLOB NOT NULL, at_ms BIGINT NOT NULL, \
             category VARCHAR(64) NOT NULL, action VARCHAR(64) NOT NULL, \
             actor VARCHAR(190) NOT NULL, target_account BIGINT NOT NULL, \
             target_channel BIGINT NOT NULL, detail TEXT NOT NULL, \
             expires_at_ms BIGINT NULL, event_offset BIGINT NULL, \
             prev_hash BLOB NOT NULL, entry_hash BLOB NOT NULL, \
             PRIMARY KEY (server_id, id))",
            "CREATE INDEX IF NOT EXISTS ix_audit_server_ts ON server_audit(server_id, at_ms)",
            "CREATE INDEX IF NOT EXISTS ix_audit_target ON server_audit(server_id, target_account, at_ms)",
            "CREATE INDEX IF NOT EXISTS ix_audit_expiry ON server_audit(server_id, expires_at_ms)",
        ],
    ),
    Migration::new(
        // The profile history, beside the chain rather than in it: a copy is
        // pruned per user long before retention reaches its entry, and the entry's
        // detail carries the copy's digest so a swapped copy still fails `verify`.
        "0002_profile_snapshot",
        &[
            "CREATE TABLE IF NOT EXISTS audit_profile_snapshot (\
             server_id BIGINT NOT NULL, entry_id BLOB NOT NULL, \
             subject VARCHAR(190) NOT NULL, kind VARCHAR(16) NOT NULL, \
             mime VARCHAR(64) NOT NULL, encoding VARCHAR(16) NOT NULL, \
             original_size BIGINT NOT NULL, content_hash BLOB NOT NULL, \
             body BLOB NOT NULL, PRIMARY KEY (server_id, entry_id))",
            "CREATE INDEX IF NOT EXISTS ix_profile_subject ON audit_profile_snapshot(server_id, subject, kind)",
        ],
    ),
    Migration::new(
        // The channel filter, indexed for the same reason the target filter
        // is: a filter that scans the log is a way to slow the server from a
        // chat window.
        "0003_audit_channel",
        &[
            "CREATE INDEX IF NOT EXISTS ix_audit_channel ON server_audit(server_id, target_channel, at_ms)",
        ],
    ),
    Migration::new(
        // Who an entry was done to by name, and whether the actor did it to
        // themselves: what tells a user changing channel from a moderator
        // dragging them. NULL `by_self` is an entry from before it was known.
        "0004_audit_target",
        &[
            "ALTER TABLE server_audit ADD COLUMN target_name VARCHAR(190) NOT NULL DEFAULT ''",
            "ALTER TABLE server_audit ADD COLUMN by_self BIGINT NULL",
        ],
    ),
];

/// Every filter of `request`, as clauses of the statement `query` holds.
fn push_filters(query: &mut sqlx::QueryBuilder<sqlx::Any>, request: &QueryRequest) {
    let _ = query
        .push(" AND at_ms >= ")
        .push_bind(request.since_ms as i64);
    if request.until_ms > 0 {
        let _ = query
            .push(" AND at_ms <= ")
            .push_bind(request.until_ms as i64);
    }
    if !request.category.is_empty() {
        let _ = query
            .push(" AND category = ")
            .push_bind(request.category.clone());
    }
    if request.target_account > 0 {
        let _ = query
            .push(" AND target_account = ")
            .push_bind(request.target_account as i64);
    }
    if let Some(channel) = request.target_channel {
        let _ = query
            .push(" AND target_channel = ")
            .push_bind(i64::from(channel));
    }
    // Severity is the category's, so it narrows to the categories of
    // that severity; one no category has matches nothing rather than
    // everything.
    if !request.severity.is_empty() {
        // One branch per thing `by_self` can be, each narrowed to the
        // categories that are this severity in that case.
        let _ = query.push(" AND (1 = 0");
        for (by_self, clause) in [
            (Some(true), "by_self = 1"),
            (Some(false), "by_self = 0"),
            (None, "by_self IS NULL"),
        ] {
            let categories = trail::severity::categories(&request.severity, by_self);
            if categories.is_empty() {
                continue;
            }
            let _ = query.push(" OR (").push(clause).push(" AND category IN (");
            let mut listed = query.separated(", ");
            for category in categories {
                let _ = listed.push_bind(category.to_owned());
            }
            let _ = query.push("))");
        }
        let _ = query.push(")");
    }
    // Everything on this chain the server wrote itself.
    if !request.source.is_empty() && request.source != "server" {
        let _ = query.push(" AND 1 = 0");
    }
    // Bounded by the page and the window like every other filter, but not
    // by an index: the log is kept for weeks, not years, so a scan of it
    // is the price of a search box.
    if !request.text.trim().is_empty() {
        let pattern = format!("%{}%", like_escaped(&request.text.trim().to_lowercase()));
        let _ = query
            .push(" AND (LOWER(action) LIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '!' OR LOWER(actor) LIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '!' OR LOWER(detail) LIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '!' OR LOWER(target_name) LIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '!')");
    }
}

/// `text` for a `LIKE ... ESCAPE '!'` pattern: its own `%`, `_` and `!` match
/// themselves, not anything. `!` rather than a backslash because SQLite has no
/// default escape and MySQL treats a backslash in a literal as one already.
fn like_escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '!' | '%' | '_') {
            escaped.push('!');
        }
        escaped.push(c);
    }
    escaped
}

/// The service.
#[derive(Debug)]
pub struct AuditService {
    store: Store,
    fanout: Fanout,
    logger: Logger,
    /// Gates every client-facing read of the record.
    permit: Permit,
    /// `log_days`, the retention an operator sets.
    ///
    /// It existed in `server-config` and was read by nothing, so the operator
    /// log had no retention at all (`docs/GAP-ANALYSIS.md` §5): a record of
    /// every login and every moderation action, kept for ever, on a server
    /// whose operator had written down how long they wanted to keep it.
    settings: starling_runtime::Settings,
    /// Held from reading the chain's head to writing the entry after it.
    ///
    /// `Trail` sends every record on its own task, so records do arrive
    /// together, and without this two of them chain onto the same head and
    /// `verify` reports the second as tampering.
    chain: tokio::sync::Mutex<()>,
}

/// How often expired entries are swept.
///
/// Hourly, because the unit of the setting is a *day*: sweeping more often
/// would be a query per minute to delete nothing, and a record surviving an
/// extra few minutes past a 31-day retention is not a retention failure.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

/// Milliseconds in a day.
const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// The channel `ViewAudit` is held on.
///
/// The fork gates the audit surface on Write in the root channel
/// (`AuditLogBridge::pushConfig`), which is its "is this an administrator"
/// test. Reading the operator record is not a per-channel power: an entry names
/// channels the reader may not be in, so a check against any other channel
/// would be one an admin of one room could pass.
const ROOT_CHANNEL: u32 = 0;

/// What `ViewAudit` is, until it is a permission of its own.
const WRITE: u32 = Perm::WRITE.bits();

/// The hash of one entry, given the hash before it.
///
/// The previous hash is part of the input, which is what makes the chain a
/// chain rather than a list of independently verifiable rows.
#[must_use]
pub fn chain_hash(previous: &[u8], entry: &Entry) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    hasher.update(entry.at_ms.to_be_bytes());
    hasher.update(entry.category.as_bytes());
    hasher.update(entry.action.as_bytes());
    hasher.update(entry.actor_name.as_bytes());
    hasher.update(entry.target_account.to_be_bytes());
    hasher.update(entry.target_channel.to_be_bytes());
    hasher.update(entry.detail.as_bytes());
    // Added only when set, so every entry written before these existed
    // hashes exactly as it did and the chain still verifies.
    if !entry.target_name.is_empty() || entry.by_self.is_some() {
        hasher.update(b"\x1ftarget");
        hasher.update(entry.target_name.as_bytes());
        hasher.update([match entry.by_self {
            None => 2_u8,
            Some(false) => 0,
            Some(true) => 1,
        }]);
    }
    hasher.finalize().to_vec()
}

/// `by_self` as the store keeps it.
fn by_self_column(by_self: Option<bool>) -> Option<i64> {
    by_self.map(i64::from)
}

/// `by_self` as the store gave it back.
fn by_self_of(row: &sqlx::any::AnyRow) -> Option<bool> {
    use sqlx::Row as _;
    row.try_get::<Option<i64>, _>("by_self")
        .ok()
        .flatten()
        .map(|value| value != 0)
}

impl AuditService {
    /// The hash of the most recent entry, which the next one chains onto.
    async fn head(&self, scope: u32) -> Vec<u8> {
        use sqlx::Row as _;
        sqlx::query(
            "SELECT entry_hash FROM server_audit WHERE server_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(i64::from(scope))
        .fetch_optional(self.store.pool())
        .await
        .ok()
        .flatten()
        .and_then(|row| row.try_get::<Vec<u8>, _>("entry_hash").ok())
        .unwrap_or_default()
    }

    /// How many entries the chain holds.
    ///
    /// Counted rather than walked: the status card wants a number beside the
    /// verify button, and reading every row to produce one would make opening
    /// the config half as expensive as the verify it sits next to.
    async fn height(&self, scope: u32) -> u64 {
        use sqlx::Row as _;
        sqlx::query("SELECT count(*) AS n FROM server_audit WHERE server_id = ?")
            .bind(i64::from(scope))
            .fetch_optional(self.store.pool())
            .await
            .ok()
            .flatten()
            .and_then(|row| row.try_get::<i64, _>("n").ok())
            .unwrap_or_default()
            .unsigned_abs()
    }

    /// Delete entries older than `log_days`, for one server instance.
    ///
    /// Returns how many went, so the operator log can say so, a retention
    /// sweep that silently removes a month of records is exactly the kind of
    /// deletion this service exists to make visible.
    ///
    /// **The chain is not re-linked.** Every surviving entry keeps the
    /// `prev_hash` it was written with, so a verify across the seam reports a
    /// break, which is correct and is the point: retention *is* a deletion,
    /// and an audit log that could delete its own history and still verify
    /// clean would be an audit log that can be edited without evidence. The
    /// sweep is announced in the log so the break has a documented cause.
    ///
    /// Zero days is "keep for ever", the same convention every other limit
    /// here uses, and it is also what an unreachable `server-config` yields,
    /// so the failure mode of this path is keeping too much, never deleting
    /// something an operator meant to keep.
    pub async fn sweep(&self, scope: u32, now_ms: u64) -> u64 {
        let days = u64::from(self.settings.get(scope).log_days);
        if days == 0 {
            return 0;
        }
        let cutoff = now_ms.saturating_sub(days.saturating_mul(DAY_MS));
        // `at_ms` rather than `expires_at_ms`: that column is a per-entry
        // deadline some records carry, and this is the server-wide policy.
        // A record with its own earlier deadline is swept by whichever comes
        // first, which is what both settings mean read together.
        let result = sqlx::query(
            "DELETE FROM server_audit WHERE server_id = ? AND (at_ms < ? \
             OR (expires_at_ms > 0 AND expires_at_ms < ?))",
        )
        .bind(i64::from(scope))
        .bind(cutoff as i64)
        .bind(now_ms as i64)
        .execute(self.store.pool())
        .await;

        match result {
            Ok(done) if done.rows_affected() > 0 => {
                let removed = done.rows_affected();
                self.logger.log(
                    LogEvent::notice(Category::Server, "audit retention swept")
                        .with("removed", removed)
                        .with("days", days)
                        .with("scope", scope),
                );
                removed
            }
            Ok(_) => 0,
            Err(error) => {
                // Reported rather than swallowed: a retention policy that has
                // silently stopped running looks exactly like one that is
                // working, until the disk fills.
                tracing::error!(%error, scope, "the audit retention sweep failed");
                0
            }
        }
    }

    /// Drop copies whose entry is gone, and trim every user to
    /// `profile_history`. Returns how many went.
    ///
    /// Retention deletes entries without knowing about copies, and trimming
    /// here as well as on each write is what makes a lowered setting reach
    /// users who never change their profile again. Zero stops recording but
    /// deletes nothing.
    pub async fn sweep_snapshots(&self, scope: u32) -> u64 {
        use sqlx::Row as _;
        let mut removed = sqlx::query(
            "DELETE FROM audit_profile_snapshot WHERE server_id = ? AND NOT EXISTS \
             (SELECT 1 FROM server_audit a WHERE a.server_id = audit_profile_snapshot.server_id \
              AND a.id = audit_profile_snapshot.entry_id)",
        )
        .bind(i64::from(scope))
        .execute(self.store.pool())
        .await
        .map_or(0, |done| done.rows_affected());

        let keep = self.settings.get(scope).profile_history;
        if keep > 0 {
            let crowded = sqlx::query(
                "SELECT subject, kind FROM audit_profile_snapshot WHERE server_id = ? \
                 GROUP BY subject, kind HAVING count(*) > ?",
            )
            .bind(i64::from(scope))
            .bind(i64::from(keep))
            .fetch_all(self.store.pool())
            .await
            .unwrap_or_default();
            for row in crowded {
                let subject: String = row.try_get("subject").unwrap_or_default();
                let kind: String = row.try_get("kind").unwrap_or_default();
                removed += self.prune(scope, &subject, &kind, keep).await;
            }
        }
        removed
    }

    /// Keep only the newest `keep` copies of one user's `kind`. Returns how
    /// many went.
    async fn prune(&self, scope: u32, subject: &str, kind: &str, keep: u32) -> u64 {
        use sqlx::Row as _;
        if keep == 0 {
            return 0;
        }
        let oldest_kept = sqlx::query(
            "SELECT entry_id FROM audit_profile_snapshot \
             WHERE server_id = ? AND subject = ? AND kind = ? \
             ORDER BY entry_id DESC LIMIT 1 OFFSET ?",
        )
        .bind(i64::from(scope))
        .bind(subject)
        .bind(kind)
        .bind(i64::from(keep - 1))
        .fetch_optional(self.store.pool())
        .await
        .ok()
        .flatten()
        .and_then(|row| row.try_get::<Vec<u8>, _>("entry_id").ok());
        let Some(oldest_kept) = oldest_kept else {
            return 0;
        };
        sqlx::query(
            "DELETE FROM audit_profile_snapshot \
             WHERE server_id = ? AND subject = ? AND kind = ? AND entry_id < ?",
        )
        .bind(i64::from(scope))
        .bind(subject)
        .bind(kind)
        .bind(oldest_kept)
        .execute(self.store.pool())
        .await
        .map_or(0, |done| done.rows_affected())
    }

    /// The copy an attachment would be kept as, when `profile_history` is on.
    fn pack(
        &self,
        scope: u32,
        attachment: Option<Attachment>,
    ) -> Option<(Attachment, snapshot::Packed)> {
        let attachment = attachment?;
        if self.settings.get(scope).profile_history == 0 {
            return None;
        }
        let packed = snapshot::pack(&attachment.kind, &attachment.body);
        if packed.is_none() {
            tracing::debug!(scope, kind = %attachment.kind, "a profile change had nothing worth keeping");
        }
        packed.map(|packed| (attachment, packed))
    }

    /// Whether the newest copy of this user's `kind` is already this content.
    ///
    /// A guest's client sends its avatar again on every connect, and a history
    /// of the same picture is no history.
    async fn unchanged(
        &self,
        scope: u32,
        attachment: &Attachment,
        packed: &snapshot::Packed,
    ) -> bool {
        use sqlx::Row as _;
        sqlx::query(
            "SELECT content_hash FROM audit_profile_snapshot \
             WHERE server_id = ? AND subject = ? AND kind = ? ORDER BY entry_id DESC LIMIT 1",
        )
        .bind(i64::from(scope))
        .bind(&attachment.subject)
        .bind(&attachment.kind)
        .fetch_optional(self.store.pool())
        .await
        .ok()
        .flatten()
        .and_then(|row| row.try_get::<Vec<u8>, _>("content_hash").ok())
        .is_some_and(|newest| newest == packed.content_hash)
    }

    /// Store the copy for the entry `entry_id`, then trim that user's history.
    async fn keep(
        &self,
        scope: u32,
        entry_id: &[u8],
        attachment: &Attachment,
        packed: &snapshot::Packed,
    ) {
        let stored = sqlx::query(
            "INSERT INTO audit_profile_snapshot (server_id, entry_id, subject, kind, mime, \
                 encoding, original_size, content_hash, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(i64::from(scope))
        .bind(entry_id)
        .bind(&attachment.subject)
        .bind(&attachment.kind)
        .bind(&packed.mime)
        .bind(packed.encoding)
        .bind(attachment.body.len() as i64)
        .bind(packed.content_hash.as_slice())
        .bind(packed.body.as_slice())
        .execute(self.store.pool())
        .await;
        if let Err(error) = stored {
            tracing::warn!(%error, scope, "a profile snapshot was not kept");
            return;
        }
        let keep = self.settings.get(scope).profile_history;
        let _ = self
            .prune(scope, &attachment.subject, &attachment.kind, keep)
            .await;
    }

    /// One kept copy, decoded.
    async fn snapshot(&self, scope: u32, entry_id: &[u8]) -> Option<ProfileSnapshot> {
        use sqlx::Row as _;
        if entry_id.is_empty() {
            return None;
        }
        let row = sqlx::query(
            "SELECT kind, mime, encoding, original_size, body FROM audit_profile_snapshot \
             WHERE server_id = ? AND entry_id = ?",
        )
        .bind(i64::from(scope))
        .bind(entry_id)
        .fetch_optional(self.store.pool())
        .await
        .ok()??;
        let stored: Vec<u8> = row.try_get("body").ok()?;
        let encoding: String = row.try_get("encoding").ok()?;
        let stored_size = stored.len() as u64;
        Some(ProfileSnapshot {
            found: true,
            kind: row.try_get("kind").ok()?,
            mime: row.try_get("mime").ok()?,
            original_size: row
                .try_get::<i64, _>("original_size")
                .unwrap_or_default()
                .unsigned_abs(),
            stored_size,
            body: snapshot::unpack(&encoding, stored)?,
            ..ProfileSnapshot::default()
        })
    }

    /// The first kept copy whose bytes no longer match the digest its entry
    /// chained.
    async fn first_swapped_snapshot(&self, scope: u32) -> Option<Vec<u8>> {
        use sqlx::Row as _;
        let rows = sqlx::query(
            "SELECT s.entry_id, s.body, a.detail FROM audit_profile_snapshot s \
             JOIN server_audit a ON a.server_id = s.server_id AND a.id = s.entry_id \
             WHERE s.server_id = ? ORDER BY s.entry_id ASC",
        )
        .bind(i64::from(scope))
        .fetch_all(self.store.pool())
        .await
        .unwrap_or_default();
        rows.into_iter().find_map(|row| {
            let body: Vec<u8> = row.try_get("body").unwrap_or_default();
            let detail: String = row.try_get("detail").unwrap_or_default();
            (!snapshot::matches(&detail, &body))
                .then(|| row.try_get::<Vec<u8>, _>("entry_id").unwrap_or_default())
        })
    }

    /// One sweep per interval, across every server instance, until aborted.
    async fn sweep_forever(self: Arc<Self>, scopes: Vec<u32>) {
        loop {
            tokio::time::sleep(SWEEP_INTERVAL).await;
            for scope in &scopes {
                let _ = self.sweep(*scope, now_ms()).await;
                let _ = self.sweep_snapshots(*scope).await;
            }
        }
    }

    /// Append one entry, and keep a copy of what it is about when it has one.
    async fn record(&self, scope: u32, mut entry: Entry) -> RecordResult {
        if entry.at_ms == 0 {
            entry.at_ms = now_ms();
        }
        let copy = self.pack(scope, entry.attachment.take());
        if let Some((attachment, packed)) = &copy {
            if self.unchanged(scope, attachment, packed).await {
                return RecordResult {
                    duplicate: true,
                    ..RecordResult::default()
                };
            }
            entry.detail = snapshot::with_digest(&entry.detail, &packed.digest());
        }

        let chain = self.chain.lock().await;
        // Minted under the lock, not before it. `verify` replays the chain in
        // `id` order while `record` links it in insertion order, so the two
        // orders have to be the same one. Minted outside, two records racing
        // here take their ids in one order and the lock in the other, and the
        // chain is then permanently broken at the row whose id sorts before
        // the head it was linked onto - a tampering report for a log nobody
        // touched.
        let id = Uuid7::now();
        let previous = self.head(scope).await;
        let hash = chain_hash(&previous, &entry);

        let result = sqlx::query(
            "INSERT INTO server_audit (server_id, id, at_ms, category, action, actor, \
                 target_account, target_channel, detail, expires_at_ms, event_offset, \
                 prev_hash, entry_hash, target_name, by_self) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(i64::from(scope))
        .bind(id.to_vec())
        .bind(entry.at_ms as i64)
        .bind(&entry.category)
        .bind(&entry.action)
        .bind(&entry.actor_name)
        .bind(entry.target_account as i64)
        .bind(i64::from(entry.target_channel))
        .bind(&entry.detail)
        .bind(entry.expires_at_ms as i64)
        .bind(entry.event_offset.map(|offset| offset as i64))
        .bind(previous.as_slice())
        .bind(hash.as_slice())
        .bind(&entry.target_name)
        .bind(by_self_column(entry.by_self))
        .execute(self.store.pool())
        .await;
        drop(chain);

        match result {
            Ok(_) => {
                if let Some((attachment, packed)) = &copy {
                    self.keep(scope, &id.to_vec(), attachment, packed).await;
                }
                RecordResult {
                    id: id.to_vec(),
                    entry_hash: hash,
                    duplicate: false,
                }
            }
            // A duplicate offset is accepted once and then ignored, which is
            // what makes a producer safe to retry.
            Err(_) => RecordResult {
                id: id.to_vec(),
                entry_hash: hash,
                duplicate: true,
            },
        }
    }

    /// A page, newest first.
    async fn query(&self, scope: u32, request: &QueryRequest) -> EntryPage {
        use sqlx::Row as _;
        // Not `clamp(1, 500)`: an operator calling `GET /v1/log` without a
        // limit sends 0, and clamping that up returned a one-row audit log.
        let limit = starling_proto_fancy::page::page_size(request.limit, 50, 500);

        // Every filter below was already in the contract and **none of them was
        // applied**: the statement bound `scope` and `since_ms` and nothing
        // else, so an operator narrowing by category, by target or by time
        // window got the unfiltered log back and no indication of it. A filter
        // that is accepted and ignored is worse than one that is refused,
        // whoever is reading the result believes it.
        //
        // A `QueryBuilder` rather than an assembled string: every clause sits
        // beside the value it binds, so the two cannot fall out of order, and
        // no operator-supplied text reaches the statement as text.
        let mut query = sqlx::QueryBuilder::<sqlx::Any>::new(
            "SELECT id, at_ms, category, action, actor, target_account, target_channel, \
                    detail, entry_hash, target_name, by_self, \
                    (SELECT count(*) FROM audit_profile_snapshot s \
                    WHERE s.server_id = server_audit.server_id AND s.entry_id = server_audit.id) \
                    AS snapshots FROM server_audit WHERE server_id = ",
        );
        let _ = query.push_bind(i64::from(scope));
        push_filters(&mut query, request);
        // Keyset pagination: entries are UUIDv7, so "older than this id" stays
        // a stable position as the log grows underneath the reader.
        if !request.before.is_empty() {
            let _ = query.push(" AND id < ").push_bind(request.before.clone());
        }
        let _ = query
            .push(" ORDER BY id DESC LIMIT ")
            .push_bind(i64::from(limit + 1));

        let rows = query
            .build()
            .fetch_all(self.store.pool())
            .await
            .unwrap_or_default();

        let more = rows.len() > limit as usize;
        let mut entries = Vec::new();
        let mut hashes = Vec::new();
        for row in rows.into_iter().take(limit as usize) {
            hashes.push(row.try_get::<Vec<u8>, _>("entry_hash").unwrap_or_default());
            entries.push(Entry {
                scope: None,
                id: row.try_get("id").unwrap_or_default(),
                at_ms: row.try_get::<i64, _>("at_ms").unwrap_or_default() as u64,
                category: row.try_get("category").unwrap_or_default(),
                action: row.try_get("action").unwrap_or_default(),
                actor: None,
                actor_name: row.try_get("actor").unwrap_or_default(),
                target_account: row.try_get::<i64, _>("target_account").unwrap_or_default() as u64,
                target_channel: row.try_get::<i64, _>("target_channel").unwrap_or_default() as u32,
                detail: row.try_get("detail").unwrap_or_default(),
                expires_at_ms: 0,
                event_offset: None,
                attachment: None,
                has_snapshot: row.try_get::<i64, _>("snapshots").unwrap_or_default() > 0,
                target_name: row.try_get("target_name").unwrap_or_default(),
                by_self: by_self_of(&row),
            });
        }
        EntryPage {
            entries,
            hashes,
            more,
        }
    }

    /// Walk the chain and report the first link that does not hold.
    async fn verify(&self, scope: u32) -> VerifyResult {
        use sqlx::Row as _;
        let rows = sqlx::query(
            "SELECT id, at_ms, category, action, actor, target_account, target_channel, \
                    detail, prev_hash, entry_hash, target_name, by_self FROM server_audit \
             WHERE server_id = ? ORDER BY id ASC",
        )
        .bind(i64::from(scope))
        .fetch_all(self.store.pool())
        .await
        .unwrap_or_default();

        let mut previous: Vec<u8> = Vec::new();
        let mut checked = 0_u64;
        for row in rows {
            let entry = Entry {
                at_ms: row.try_get::<i64, _>("at_ms").unwrap_or_default() as u64,
                category: row.try_get("category").unwrap_or_default(),
                action: row.try_get("action").unwrap_or_default(),
                actor_name: row.try_get("actor").unwrap_or_default(),
                target_account: row.try_get::<i64, _>("target_account").unwrap_or_default() as u64,
                target_channel: row.try_get::<i64, _>("target_channel").unwrap_or_default() as u32,
                detail: row.try_get("detail").unwrap_or_default(),
                target_name: row.try_get("target_name").unwrap_or_default(),
                by_self: by_self_of(&row),
                ..Entry::default()
            };
            let expected = chain_hash(&previous, &entry);
            let stored: Vec<u8> = row.try_get("entry_hash").unwrap_or_default();
            if expected != stored {
                let broken_at: Vec<u8> = row.try_get("id").unwrap_or_default();
                // The audit chain not matching means rows were altered under
                // the server. Nothing else in this system is worth an `error`
                // more than this, and it must not depend on whoever called
                // `verify` bothering to read the result.
                tracing::error!(
                    checked,
                    scope,
                    "the audit chain is broken; entries have been altered"
                );
                self.logger.log(
                    LogEvent::error(Category::Security, "the audit chain is broken")
                        .with("scope", scope)
                        .with("verified", checked)
                        .with(
                            "broken_at",
                            Uuid7::from_slice(&broken_at)
                                .map(|id| id.to_string())
                                .unwrap_or_default(),
                        ),
                );
                return VerifyResult {
                    intact: false,
                    checked,
                    broken_at,
                };
            }
            previous = stored;
            checked += 1;
        }
        if let Some(broken_at) = self.first_swapped_snapshot(scope).await {
            tracing::error!(
                scope,
                "a kept profile snapshot does not match its audit entry"
            );
            self.logger.log(
                LogEvent::error(Category::Security, "an audit profile snapshot was altered")
                    .with("scope", scope)
                    .with(
                        "broken_at",
                        Uuid7::from_slice(&broken_at)
                            .map(|id| id.to_string())
                            .unwrap_or_default(),
                    ),
            );
            return VerifyResult {
                intact: false,
                checked,
                broken_at,
            };
        }
        tracing::info!(checked, scope, "the audit chain verified intact");
        VerifyResult {
            intact: true,
            checked,
            broken_at: Vec::new(),
        }
    }
}

/// The gRPC surface, as a type this crate owns.
#[derive(Debug, Clone)]
pub struct AuditRpc(Arc<AuditService>);

#[tonic::async_trait]
impl Audit for AuditRpc {
    async fn record(&self, request: Request<Entry>) -> Result<Response<RecordResult>, Status> {
        let entry = request.into_inner();
        let scope = entry.scope.as_ref().map_or(1, |s| s.instance);
        Ok(Response::new(self.0.record(scope, entry).await))
    }

    async fn query(&self, request: Request<QueryRequest>) -> Result<Response<EntryPage>, Status> {
        let req = request.into_inner();
        let scope = req.scope.as_ref().map_or(1, |s| s.instance);
        Ok(Response::new(self.0.query(scope, &req).await))
    }

    async fn verify(
        &self,
        request: Request<VerifyRequest>,
    ) -> Result<Response<VerifyResult>, Status> {
        let req = request.into_inner();
        let scope = req.scope.as_ref().map_or(1, |s| s.instance);
        Ok(Response::new(self.0.verify(scope).await))
    }
}

impl ClientService for AuditService {
    async fn frame(&self, inbound: Inbound) -> Actions {
        let outer = ServiceKind::Audit.outer_type();
        if inbound.type_id != outer {
            return Actions::new();
        }
        let Ok(envelope) = AuditEnvelope::decode(inbound.payload.as_slice()) else {
            tracing::debug!(
                conn = inbound.conn,
                session = inbound.session,
                len = inbound.payload.len(),
                "undecodable AuditEnvelope"
            );
            return Actions::new();
        };
        let Some(body) = envelope.body else {
            return Actions::new();
        };

        // Every body below reads the operator record, so the gate is taken once
        // here rather than per arm: an arm added later inherits the check
        // instead of having to remember it.
        //
        // **This was missing entirely, and the log was world-readable.** Any
        // connected client could send this envelope and page the whole record
        // of who banned whom, who was registered under which name and every
        // channel an operator touched. `ViewAudit` is Write on the root channel
        // (`vendor/server/src/murmur/AuditLogBridge.cpp:218`), which is the
        // fork's admin gate and the one the client's tab already assumes.
        if !self.permit.allows(&inbound, ROOT_CHANNEL, WRITE).await {
            tracing::info!(
                session = inbound.session,
                scope = inbound.scope,
                "audit access refused: no Write on the root channel"
            );
            // Silence rather than a refusal message: an unauthorized query
            // "receives an empty response, never a partial leak"
            // (`Mumble.proto`, FancyAuditQuery), and answering "you may not"
            // tells an unprivileged client the log exists and is non-empty.
            return Actions::new();
        }

        match body {
            audit_envelope::Body::Query(query) => self.serve_query(&inbound, &query, outer).await,
            audit_envelope::Body::ConfigQuery(_) => self.serve_config(&inbound, outer).await,
            audit_envelope::Body::Verify(verify) => {
                self.serve_verify(&inbound, &verify, outer).await
            }
            audit_envelope::Body::SnapshotQuery(query) => {
                self.serve_snapshot(&inbound, &query, outer).await
            }
            // The rest are server->client bodies; a client sending one is
            // either confused or probing, and neither deserves an answer.
            _ => Actions::new(),
        }
    }
}

impl AuditService {
    /// A page of the record, newest first.
    async fn serve_query(
        &self,
        inbound: &Inbound,
        query: &starling_proto_fancy::fancy::feature::Query,
        outer: u16,
    ) -> Actions {
        let cursor = query.page.clone().unwrap_or_default();
        let page = self
            .query(
                inbound.scope,
                &QueryRequest {
                    since_ms: query.since_ms,
                    until_ms: query.until_ms,
                    category: query.category.clone(),
                    target_account: query.target_account,
                    limit: cursor.page_size(50, 200),
                    text: query.text.clone(),
                    severity: query.severity.clone(),
                    source: query.source.clone(),
                    target_channel: query.target_channel,
                    // Keyset pagination, so a client pages by handing back the
                    // id of the oldest entry it holds.
                    before: Uuid7::parse(&cursor.before_id)
                        .map(Uuid7::to_vec)
                        .unwrap_or_default(),
                    ..QueryRequest::default()
                },
            )
            .await;

        let reply = AuditEnvelope {
            body: Some(audit_envelope::Body::Page(Page {
                query_id: query.query_id.clone(),
                page: Some(if page.more {
                    PageInfo::more_before(
                        page.entries
                            .last()
                            .and_then(|entry| Uuid7::from_slice(&entry.id))
                            .map(|id| id.to_string())
                            .unwrap_or_default(),
                    )
                } else {
                    PageInfo::complete()
                }),
                records: page
                    .entries
                    .into_iter()
                    .zip(page.hashes)
                    .map(|(entry, hash)| AuditRecord {
                        id: Uuid7::from_slice(&entry.id)
                            .map(|id| id.to_string())
                            .unwrap_or_default(),
                        at_ms: entry.at_ms,
                        severity: trail::severity::of(&entry.category, entry.by_self).to_owned(),
                        target_name: entry.target_name,
                        by_self: entry.by_self,
                        category: entry.category,
                        action: entry.action,
                        actor: entry.actor_name,
                        detail: entry.detail,
                        entry_hash: hex(&hash),
                        target_account: entry.target_account,
                        target_channel: entry.target_channel,
                        has_snapshot: entry.has_snapshot,
                    })
                    .collect(),
            })),
        };

        // The config rides along with the first page rather than waiting to be
        // asked for. The tab runs a query as it opens and reads the config half
        // afterwards, so sending both here means the chain-status card has a
        // height by the time anybody can look at it, and a client that never
        // opens the config half has paid one `count(*)` for it.
        let mut actions = vec![to_conn(inbound.conn, outer, reply.encode_to_vec())];
        actions.extend(self.serve_config(inbound, outer).await);
        actions
    }

    /// The config snapshot, and the chain height the status card renders.
    async fn serve_config(&self, inbound: &Inbound, outer: u16) -> Actions {
        let settings = self.settings.get(inbound.scope);
        let reply = AuditEnvelope {
            body: Some(audit_envelope::Body::Config(Config {
                // Reaching this point means the service is running and the
                // caller may read it; there is no separate off switch to
                // report, and claiming one would be a toggle that does nothing.
                enabled: true,
                categories: trail::category::ALL
                    .iter()
                    .map(|category| (*category).to_owned())
                    .collect(),
                retention_days: settings.log_days,
                chain_height: self.height(inbound.scope).await,
                profile_history: settings.profile_history,
            })),
        };
        vec![to_conn(inbound.conn, outer, reply.encode_to_vec())]
    }

    /// One kept avatar or comment, for the operator looking at its entry.
    async fn serve_snapshot(
        &self,
        inbound: &Inbound,
        query: &SnapshotQuery,
        outer: u16,
    ) -> Actions {
        let id = Uuid7::parse(&query.entry_id)
            .map(Uuid7::to_vec)
            .unwrap_or_default();
        let reply = AuditEnvelope {
            body: Some(audit_envelope::Body::Snapshot(ProfileSnapshot {
                entry_id: query.entry_id.clone(),
                query_id: query.query_id.clone(),
                ..self.snapshot(inbound.scope, &id).await.unwrap_or_default()
            })),
        };
        vec![to_conn(inbound.conn, outer, reply.encode_to_vec())]
    }

    /// Walk the chain for the operator who asked.
    async fn serve_verify(
        &self,
        inbound: &Inbound,
        verify: &starling_proto_fancy::fancy::feature::Verify,
        outer: u16,
    ) -> Actions {
        let result = self.verify(inbound.scope).await;
        let reply = AuditEnvelope {
            body: Some(audit_envelope::Body::VerifyResult(VerifyResultMsg {
                intact: result.intact,
                checked: result.checked,
                broken_at: Uuid7::from_slice(&result.broken_at)
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
                query_id: verify.query_id.clone(),
            })),
        };
        vec![to_conn(inbound.conn, outer, reply.encode_to_vec())]
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Serve for AuditService {
    const NAME: &'static str = "audit";

    async fn build(ctx: ServiceContext) -> Result<Arc<Self>, ServiceError> {
        let store = ctx.storage().await?;
        store.migrate(SCHEMA).await?;
        let settings =
            starling_runtime::Settings::new(ctx.resolver.clone()).logging_to(ctx.logger.clone());
        Ok(Arc::new(Self {
            store,
            fanout: Fanout::default(),
            logger: ctx.logger.clone(),
            permit: Permit::new(ctx.resolver.clone()),
            settings,
            chain: tokio::sync::Mutex::new(()),
        }))
    }

    /// Sweep expired entries until shutdown.
    ///
    /// A timer rather than a check per write: retention is a coarse deadline,
    /// and doing it on the write path would make every audited action wait for
    /// a `DELETE` that concerns none of it.
    async fn run(self: Arc<Self>, ctx: ServiceContext) -> Result<(), ServiceError> {
        let scopes = ctx.instances();
        let sweeper = tokio::spawn(Arc::clone(&self).sweep_forever(scopes));
        // Here rather than in `build`, where there was nowhere to stop it: the
        // subscription is a stream on `server-config`, and that service cannot
        // finish its own drain while this one holds a stream open into it.
        let watchers = self.settings.watch(&ctx.instances());
        ctx.shutdown.wait().await;
        sweeper.abort();
        for watcher in watchers {
            watcher.abort();
        }
        Ok(())
    }

    fn routes(self: Arc<Self>) -> tonic::service::Routes {
        let plane = Plane::new(Arc::clone(&self), self.fanout.clone(), Self::NAME).into_server();
        tonic::service::Routes::default()
            .add_service(AuditServer::new(AuditRpc(Arc::clone(&self))))
            .add_service(plane)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn service() -> Arc<AuditService> {
        service_keeping(starling_runtime::settings::defaults(1).log_days).await
    }

    /// The same service, with `log_days` pinned to `days`.
    async fn service_keeping(days: u32) -> Arc<AuditService> {
        service_with(days, 0).await
    }

    /// The same service, with `log_days` and `profile_history` pinned.
    async fn service_with(days: u32, history: u32) -> Arc<AuditService> {
        // A name unique per call: `cache=shared` makes same-named in-memory
        // databases visible to every connection that names them, so two tests
        // sharing one name would race on the same `starling_migration` row.
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let store = Store::open(
            &format!("sqlite:file:audit-test-{id}?mode=memory&cache=shared"),
            1,
        )
        .await
        .expect("in-memory database");
        store.migrate(SCHEMA).await.expect("schema");
        let resolver = starling_runtime::channel::Resolver::new(
            Arc::new(starling_runtime::config::Config::with_defaults(
                std::path::Path::new("/run/starling"),
            )),
            starling_runtime::inproc::Broker::new(),
        );
        Arc::new(AuditService {
            store,
            fanout: Fanout::default(),
            logger: Logger::null(),
            // Points at a socket nothing is serving, so every check denies.
            // That is the useful default for a test: the gate's failure
            // direction is the property worth pinning.
            permit: Permit::new(resolver.clone()),
            settings: starling_runtime::Settings::fixed(
                resolver,
                starling_proto_fancy::serverconfig::Snapshot {
                    log_days: days,
                    profile_history: history,
                    ..starling_runtime::settings::defaults(1)
                },
            ),
            chain: tokio::sync::Mutex::new(()),
        })
    }

    fn entry(action: &str) -> Entry {
        Entry {
            category: "moderation".to_owned(),
            action: action.to_owned(),
            actor_name: "operator".to_owned(),
            detail: "detail".to_owned(),
            ..Entry::default()
        }
    }

    #[tokio::test]
    async fn a_filtered_query_actually_filters() {
        // Every one of these filters was in the contract and none was applied:
        // the statement bound `scope` and `since_ms` and nothing else. An
        // operator narrowing the log got the whole log back, looking narrowed.
        let service = service().await;
        let _ = service
            .record(
                1,
                Entry {
                    category: "moderation".to_owned(),
                    target_account: 7,
                    ..entry("ban")
                },
            )
            .await;
        let _ = service
            .record(
                1,
                Entry {
                    category: "channel".to_owned(),
                    target_account: 9,
                    ..entry("create")
                },
            )
            .await;

        let by_category = service
            .query(
                1,
                &QueryRequest {
                    category: "moderation".to_owned(),
                    limit: 100,
                    ..QueryRequest::default()
                },
            )
            .await;
        assert_eq!(by_category.entries.len(), 1, "the category was ignored");
        assert_eq!(by_category.entries[0].action, "ban");

        let by_target = service
            .query(
                1,
                &QueryRequest {
                    target_account: 9,
                    limit: 100,
                    ..QueryRequest::default()
                },
            )
            .await;
        assert_eq!(by_target.entries.len(), 1, "the target was ignored");
        assert_eq!(by_target.entries[0].target_account, 9);

        // An upper bound in the past matches nothing, which is the case that
        // proves `until_ms` is bound rather than silently dropped: without it
        // this returns both entries.
        let ancient = service
            .query(
                1,
                &QueryRequest {
                    until_ms: 1,
                    limit: 100,
                    ..QueryRequest::default()
                },
            )
            .await;
        assert!(ancient.entries.is_empty(), "until_ms was ignored");
    }

    #[tokio::test]
    async fn the_search_box_filters_narrow_the_log() {
        // Severity, source, channel and free text came from the client and
        // were dropped on the way in, so every one of them "did nothing".
        let service = service().await;
        for entry in [
            Entry {
                category: trail::category::BAN.to_owned(),
                detail: "Banned for 100% spam".to_owned(),
                ..entry("ban")
            },
            Entry {
                category: trail::category::MOVE.to_owned(),
                actor_name: "Erik".to_owned(),
                target_channel: 9,
                ..entry("move")
            },
            Entry {
                category: trail::category::CONFIG.to_owned(),
                ..entry("update")
            },
        ] {
            let _ = service.record(1, entry).await;
        }
        let ask = |request: QueryRequest| {
            let service = Arc::clone(&service);
            async move {
                service
                    .query(
                        1,
                        &QueryRequest {
                            limit: 100,
                            ..request
                        },
                    )
                    .await
                    .entries
                    .into_iter()
                    .map(|entry| entry.action)
                    .collect::<Vec<_>>()
            }
        };

        let warning = ask(QueryRequest {
            severity: "warning".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert_eq!(warning, ["ban"], "severity is the category's");
        let critical = ask(QueryRequest {
            severity: "critical".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert!(
            critical.is_empty(),
            "a severity nothing has matches nothing"
        );

        let server = ask(QueryRequest {
            source: "server".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert_eq!(server.len(), 3, "everything here is the server's");
        let client = ask(QueryRequest {
            source: "client".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert!(client.is_empty());

        let channel = ask(QueryRequest {
            target_channel: Some(9),
            ..QueryRequest::default()
        })
        .await;
        assert_eq!(channel, ["move"]);

        let by_actor = ask(QueryRequest {
            text: "erik".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert_eq!(by_actor, ["move"], "text matches the actor, in any case");
        let literal = ask(QueryRequest {
            text: "100%".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert_eq!(literal, ["ban"], "a % in the search is a %");
        let underscore = ask(QueryRequest {
            text: "_".to_owned(),
            ..QueryRequest::default()
        })
        .await;
        assert!(underscore.is_empty(), "and an _ is an _, not any character");
    }

    #[tokio::test]
    async fn a_page_says_each_entrys_severity() {
        let service = service().await;
        let _ = service
            .record(
                1,
                Entry {
                    category: trail::category::KICK.to_owned(),
                    ..entry("kick")
                },
            )
            .await;
        let actions = service
            .serve_query(
                &frame_of(audit_envelope::Body::Query(
                    starling_proto_fancy::fancy::feature::Query::default(),
                )),
                &starling_proto_fancy::fancy::feature::Query::default(),
                ServiceKind::Audit.outer_type(),
            )
            .await;
        let Some(starling_proto_fancy::control::server_action::Action::Send(send)) =
            actions[0].action.as_ref()
        else {
            panic!("a page is sent");
        };
        let envelope = AuditEnvelope::decode(send.payload.as_slice()).expect("an envelope");
        let Some(audit_envelope::Body::Page(page)) = envelope.body else {
            panic!("a page");
        };
        assert_eq!(
            page.records[0].severity, "warning",
            "a kick shuts somebody out"
        );
    }

    #[tokio::test]
    async fn a_self_action_is_routine_and_the_same_done_to_another_is_not() {
        // A user changing channel and a moderator dragging them read alike in
        // the log, and both were "info".
        let service = service().await;
        let moved = |by_self: bool, action: &str| Entry {
            category: trail::category::MOVE.to_owned(),
            target_name: "Sebi2".to_owned(),
            by_self: Some(by_self),
            ..entry(action)
        };
        let _ = service.record(1, moved(true, "went")).await;
        let _ = service.record(1, moved(false, "dragged")).await;
        let _ = service
            .record(
                1,
                Entry {
                    category: trail::category::MOVE.to_owned(),
                    ..entry("older")
                },
            )
            .await;
        let actions = |severity: &str| {
            let service = Arc::clone(&service);
            let severity = severity.to_owned();
            async move {
                let mut found: Vec<String> = service
                    .query(
                        1,
                        &QueryRequest {
                            severity,
                            limit: 100,
                            ..QueryRequest::default()
                        },
                    )
                    .await
                    .entries
                    .into_iter()
                    .map(|entry| entry.action)
                    .collect();
                found.sort();
                found
            }
        };
        assert_eq!(actions("info").await, ["older", "went"]);
        assert_eq!(actions("notice").await, ["dragged"]);

        let page = service
            .query(
                1,
                &QueryRequest {
                    limit: 100,
                    ..QueryRequest::default()
                },
            )
            .await;
        let dragged = page
            .entries
            .iter()
            .find(|entry| entry.action == "dragged")
            .expect("kept");
        assert_eq!(dragged.target_name, "Sebi2");
        assert_eq!(dragged.by_self, Some(false));
        let older = page
            .entries
            .iter()
            .find(|entry| entry.action == "older")
            .expect("kept");
        assert_eq!(older.by_self, None, "unknown stays unknown");
    }

    #[tokio::test]
    async fn the_chain_holds_across_entries_with_and_without_a_target() {
        // The new fields join the hash only when set, so a chain begun before
        // them still verifies after them.
        let service = service().await;
        let _ = service.record(1, entry("before")).await;
        let _ = service
            .record(
                1,
                Entry {
                    target_name: "Sebi2".to_owned(),
                    by_self: Some(true),
                    ..entry("after")
                },
            )
            .await;
        let result = service.verify(1).await;
        assert!(result.intact, "the chain must verify");
        assert_eq!(result.checked, 2);
    }

    #[test]
    fn an_older_entry_hashes_as_it_always_did() {
        let plain = entry("x");
        let mut hasher = Sha256::new();
        hasher.update(b"prev");
        hasher.update(plain.at_ms.to_be_bytes());
        hasher.update(plain.category.as_bytes());
        hasher.update(plain.action.as_bytes());
        hasher.update(plain.actor_name.as_bytes());
        hasher.update(plain.target_account.to_be_bytes());
        hasher.update(plain.target_channel.to_be_bytes());
        hasher.update(plain.detail.as_bytes());
        assert_eq!(chain_hash(b"prev", &plain), hasher.finalize().to_vec());
    }

    /// One client frame carrying `body`.
    fn frame_of(body: audit_envelope::Body) -> Inbound {
        Inbound {
            conn: 1,
            session: 42,
            type_id: ServiceKind::Audit.outer_type(),
            payload: AuditEnvelope { body: Some(body) }.encode_to_vec(),
            gateway: "test".to_owned(),
            scope: 1,
        }
    }

    #[tokio::test]
    async fn a_client_without_write_on_root_is_told_nothing() {
        // The hole this gate closes: `frame` ran the query for anybody who
        // sent the envelope, so any connected client could page the whole
        // record of who banned whom and who was registered under which name.
        //
        // `permissions` is unreachable here, which is itself a denial: a stale
        // deny is safe, a stale grant is a security bug.
        let service = service().await;
        let _ = service.record(1, entry("ban")).await;

        for body in [
            audit_envelope::Body::Query(starling_proto_fancy::fancy::feature::Query::default()),
            audit_envelope::Body::ConfigQuery(starling_proto_fancy::fancy::feature::ConfigQuery {}),
            audit_envelope::Body::Verify(starling_proto_fancy::fancy::feature::Verify::default()),
        ] {
            let actions = service.frame(frame_of(body)).await;
            assert!(
                actions.is_empty(),
                "an ungated client was answered; the log is world-readable"
            );
        }
    }

    #[tokio::test]
    async fn a_server_to_client_body_is_never_acted_on() {
        // A client that sends back a Page or a Config is either confused or
        // probing. Answering either would let it drive the reply path.
        let service = service().await;
        let actions = service
            .frame(frame_of(audit_envelope::Body::Page(Page::default())))
            .await;
        assert!(actions.is_empty());
    }

    #[tokio::test]
    async fn the_chain_height_is_what_the_status_card_reports() {
        // The card renders a height beside the verify button, so the number
        // has to be the row count rather than the page size a query happens
        // to return.
        let service = service().await;
        assert_eq!(service.height(1).await, 0);
        for action in ["ban", "kick", "unban"] {
            let _ = service.record(1, entry(action)).await;
        }
        assert_eq!(service.height(1).await, 3);
        // Another server instance's entries are not this one's height.
        assert_eq!(service.height(2).await, 0);
    }

    #[tokio::test]
    async fn an_intact_chain_verifies() {
        let service = service().await;
        for action in ["ban", "kick", "unban"] {
            let _ = service.record(1, entry(action)).await;
        }
        let result = service.verify(1).await;
        assert!(result.intact);
        assert_eq!(result.checked, 3);
    }

    #[tokio::test]
    async fn every_entry_hashes_over_the_one_before_it() {
        // Without the previous hash in the input, a row could be removed and
        // the rest would still verify, which is the whole failure this is
        // built to make visible.
        let first = chain_hash(&[], &entry("ban"));
        let second = chain_hash(&first, &entry("ban"));
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn a_tampered_row_is_reported_with_the_entry_it_broke_at() {
        let service = service().await;
        for action in ["ban", "kick"] {
            let _ = service.record(1, entry(action)).await;
        }
        let _ = sqlx::query("UPDATE server_audit SET detail = 'edited' WHERE server_id = 1")
            .execute(service.store.pool())
            .await;
        let result = service.verify(1).await;
        assert!(!result.intact);
        assert!(!result.broken_at.is_empty());
    }

    /// One entry, recorded as though it happened `days` ago.
    async fn record_aged(service: &AuditService, days: u64, now: u64) {
        let _ = service
            .record(
                1,
                Entry {
                    at_ms: now.saturating_sub(days * DAY_MS),
                    ..entry("ban")
                },
            )
            .await;
    }

    /// How many entries the log holds for scope 1.
    ///
    /// The limit is explicit because `QueryRequest::default()` asks for zero,
    /// which the query clamps to one, a count taken through the default would
    /// read "1" however many entries survived.
    async fn held(service: &AuditService) -> usize {
        service
            .query(
                1,
                &QueryRequest {
                    limit: 100,
                    ..QueryRequest::default()
                },
            )
            .await
            .entries
            .len()
    }

    #[tokio::test]
    async fn log_days_decides_how_much_of_the_operator_log_survives() {
        // §5's `log_days`: in `server-config`, read by nothing, so the operator
        // log had no retention at all. An operator who wrote down 7 days kept
        // every login and every ban for ever.
        //
        // The same three entries, swept twice, with only the setting different.
        let now = now_ms();

        let strict = service_keeping(7).await;
        for age in [1, 10, 40] {
            record_aged(&strict, age, now).await;
        }
        assert_eq!(strict.sweep(1, now).await, 2, "two entries are past 7 days");
        assert_eq!(held(&strict).await, 1);

        let lenient = service_keeping(90).await;
        for age in [1, 10, 40] {
            record_aged(&lenient, age, now).await;
        }
        assert_eq!(
            lenient.sweep(1, now).await,
            0,
            "all three are inside 90 days"
        );
        assert_eq!(held(&lenient).await, 3);
    }

    #[tokio::test]
    async fn a_retention_of_zero_keeps_everything() {
        // The convention every other limit here uses, and the direction this
        // one has to fail in: an unreachable `server-config` must not be a way
        // to delete an operator's records.
        let now = now_ms();
        let service = service_keeping(0).await;
        record_aged(&service, 4_000, now).await;
        assert_eq!(service.sweep(1, now).await, 0);
        assert_eq!(held(&service).await, 1);
    }

    #[tokio::test]
    async fn an_entry_with_its_own_deadline_goes_at_whichever_comes_first() {
        // `log_days` is the server-wide policy and `expires_at_ms` is a
        // per-entry one. Read together they mean "delete at the earlier", and
        // a sweep that honoured only the policy would keep a record somebody
        // deliberately marked short-lived.
        let now = now_ms();
        let service = service_keeping(365).await;
        let _ = service
            .record(
                1,
                Entry {
                    at_ms: now,
                    expires_at_ms: now.saturating_sub(1_000),
                    ..entry("ban")
                },
            )
            .await;
        assert_eq!(service.sweep(1, now).await, 1);
        assert_eq!(held(&service).await, 0);
    }

    /// A profile change for `subject`, carrying `comment`.
    fn comment_change(subject: &str, comment: &str) -> Entry {
        Entry {
            category: trail::category::PROFILE.to_owned(),
            detail: subject.to_owned(),
            attachment: Some(Attachment {
                kind: snapshot::COMMENT.to_owned(),
                subject: subject.to_owned(),
                body: comment.as_bytes().to_vec(),
            }),
            ..entry("comment changed")
        }
    }

    async fn snapshots(service: &AuditService) -> i64 {
        use sqlx::Row as _;
        sqlx::query("SELECT count(*) AS n FROM audit_profile_snapshot")
            .fetch_one(service.store.pool())
            .await
            .expect("counts")
            .try_get("n")
            .expect("a count")
    }

    #[tokio::test]
    async fn no_copy_is_kept_while_profile_history_is_off() {
        let service = service_with(31, 0).await;
        let recorded = service
            .record(1, comment_change("account:7", "hello"))
            .await;
        assert!(!recorded.duplicate, "the change itself is still recorded");
        assert_eq!(snapshots(&service).await, 0);
    }

    #[tokio::test]
    async fn only_the_newest_copies_survive_per_user() {
        let service = service_with(31, 2).await;
        let mut ids = Vec::new();
        for comment in ["one", "two", "three", "four"] {
            ids.push(
                service
                    .record(1, comment_change("account:7", comment))
                    .await
                    .id,
            );
        }
        let _ = service
            .record(1, comment_change("account:8", "other"))
            .await;
        assert_eq!(snapshots(&service).await, 3, "two for 7, one for 8");

        assert!(service.snapshot(1, &ids[1]).await.is_none(), "pruned");
        let newest = service.snapshot(1, &ids[3]).await.expect("kept");
        assert_eq!(newest.body, b"four");
        assert_eq!(newest.kind, snapshot::COMMENT);

        let page = service
            .query(
                1,
                &QueryRequest {
                    limit: 10,
                    ..QueryRequest::default()
                },
            )
            .await;
        let flagged = page
            .entries
            .iter()
            .filter(|entry| entry.has_snapshot)
            .count();
        assert_eq!(flagged, 3, "the query says which entries still have a copy");
    }

    #[tokio::test]
    async fn the_same_content_sent_again_is_not_a_new_entry() {
        let service = service_with(31, 5).await;
        let _ = service.record(1, comment_change("guest:bob", "same")).await;
        let again = service.record(1, comment_change("guest:bob", "same")).await;
        assert!(again.duplicate);
        assert_eq!(service.height(1).await, 1);
        let _ = service
            .record(1, comment_change("guest:bob", "changed"))
            .await;
        assert_eq!(service.height(1).await, 2);
    }

    #[tokio::test]
    async fn a_swapped_copy_fails_verify_at_its_entry() {
        let service = service_with(31, 5).await;
        let id = service
            .record(1, comment_change("account:7", "the original"))
            .await
            .id;
        assert!(service.verify(1).await.intact);

        let _ = sqlx::query("UPDATE audit_profile_snapshot SET body = ?, encoding = 'identity'")
            .bind(b"words they never wrote".as_slice())
            .execute(service.store.pool())
            .await;
        let result = service.verify(1).await;
        assert!(!result.intact);
        assert_eq!(result.broken_at, id);
    }

    #[tokio::test]
    async fn a_copy_goes_with_its_entry() {
        let service = service_with(31, 5).await;
        let _ = service
            .record(1, comment_change("account:7", "hello"))
            .await;
        let _ = sqlx::query("DELETE FROM server_audit")
            .execute(service.store.pool())
            .await;
        assert_eq!(service.sweep_snapshots(1).await, 1);
        assert_eq!(snapshots(&service).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn records_arriving_together_still_chain() {
        // `Trail` spawns every record, so they race; without the chain lock two
        // of them link onto the same head and the log reads as tampered.
        //
        // **Multi-threaded on purpose.** On the default current-thread runtime
        // a record runs from its first line to its first pending await without
        // interruption, so minting the id and queueing for the lock are one
        // indivisible step and their orders can never disagree. That is why
        // this test passed while the ids were minted *outside* the lock: the
        // runtime it ran on could not produce the interleaving production has.
        // With real worker threads it broke on the first batch of eight.
        let service = service().await;
        for round in 0..20 {
            burst(&service, 8).await;
            let result = service.verify(1).await;
            assert!(result.intact, "round {round}: {result:?}");
        }
        assert_eq!(service.verify(1).await.checked, 160);
    }

    /// `count` records into server 1 at once, each on its own task, awaited.
    async fn burst(service: &Arc<AuditService>, count: u32) {
        let tasks: Vec<_> = (0..count)
            .map(|n| spawn_record(Arc::clone(service), n))
            .collect();
        for task in tasks {
            task.await.expect("records");
        }
    }

    fn spawn_record(service: Arc<AuditService>, n: u32) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _ = service.record(1, entry(&format!("action {n}"))).await;
        })
    }
}
