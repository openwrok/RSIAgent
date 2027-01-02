//! Archiving of old service runs (plan2:A1-17, plan2:D-84, plan2:AM-50).
//!
//! An archived run keeps its key and its dependency edges, so it stays a
//! revocable source; its goal and capabilities are gone.
use crate::capacity::RUN_PREDICATE;
use crate::lifecycle::parse_strict_json;
use crate::revocation::{HostRegistration, ServiceRunIngress, service_run_body};
use crate::{Session, internal};
use evo_core::capacity::MAX_ARCHIVED_SERVICE_RUNS;
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, hash};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const SERVICE_RUN_ARCHIVE_SCHEMA: &str = "rsia.service_run_archive.v1";
/// Digest input schema for formal dependency pinning of a service run across
/// its present form (unversioned `trusted_host_snapshot` artifact) and its
/// archived form (`rsia.service_run_archive.v1`).
pub const SERVICE_RUN_FORMAL_IDENTITY_SCHEMA: &str = "rsia.service_run_formal_identity.v1";
/// The name of the instance bound in governance/capacity-limits.json.
pub const ARCHIVE_CAPACITY_NAME: &str = "archived_service_runs";
/// The most runs one page archives.
pub const MAX_ARCHIVE_PAGE: usize = 500;
const MIN_ARCHIVE_AFTER_DAYS: u64 = 30;
const DAY_MS: u64 = 86_400_000;
/// The fields of a service run that it may or may not have.
const OPTIONAL_FIELDS: [&str; 6] = [
    "host_class",
    "ingress",
    "host_registration",
    "session_id",
    "host_model",
    "eval_arm_sha256",
];

/// The stored archived form, read strictly. `created_at` is in seconds, as in
/// the run; `original_sha256` is over the stored bytes of the replaced body.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRunArchive {
    pub schema_version: String,
    pub id: String,
    pub owner: String,
    pub snapshot_id: String,
    pub created_at: i64,
    pub original_sha256: String,
    pub archived_at_ms: i64,
    pub host_class: Option<String>,
    pub ingress: Option<ServiceRunIngress>,
    pub host_registration: Option<HostRegistration>,
    pub session_id: Option<String>,
    pub host_model: Option<String>,
    pub eval_arm_sha256: Option<String>,
}

pub fn service_run_archive_body(value: &Value) -> Option<ServiceRunArchive> {
    ServiceRunArchive::deserialize(value).ok().filter(|run| {
        value.is_object()
            && run.schema_version == SERVICE_RUN_ARCHIVE_SCHEMA
            && run.original_sha256.len() == 64
            && run
                .original_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Canonical formal identity of a service run, invariant across archiving.
///
/// For the archived form (`rsia.service_run_archive.v1`), `goal` and
/// `capabilities` were removed on archive so `original_sha256` cannot be
/// recomputed from the archived body; it is trusted only via equality with the
/// already-pinned formal identity digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceRunFormalIdentity {
    pub schema_version: String,
    pub content_digest: String,
    pub snapshot_id: String,
    pub archived: bool,
    pub canonical_body: Value,
}

#[allow(clippy::too_many_arguments)]
fn service_run_formal_identity_body(
    id: &str,
    owner: &str,
    snapshot_id: &str,
    created_at: i64,
    original_sha256: &str,
    host_class: &Option<String>,
    ingress: &Option<ServiceRunIngress>,
    host_registration: &Option<HostRegistration>,
    session_id: &Option<String>,
    host_model: &Option<String>,
    eval_arm_sha256: &Option<String>,
) -> Value {
    json!({
        "schema": SERVICE_RUN_FORMAL_IDENTITY_SCHEMA,
        "id": id,
        "owner": owner,
        "snapshot_id": snapshot_id,
        "created_at": created_at,
        "original_sha256": original_sha256,
        "host_class": host_class,
        "ingress": ingress,
        "host_registration": host_registration,
        "session_id": session_id,
        "host_model": host_model,
        "eval_arm_sha256": eval_arm_sha256,
    })
}

/// Computes the normalized formal identity of a service run directly from the
/// untouched `objects.body` string (`raw_body`) and its strict-parsed `value`.
///
/// - Present form: hashes `raw_body.as_bytes()` directly (never parse-then-re-serialize),
///   matching `archived_body` byte-for-byte.
/// - Archived form: uses `archive.original_sha256` and excludes `archived_at_ms`.
///   `original_sha256` is trusted only via equality with the already-pinned digest.
/// - Returns `Ok(None)` if `value` is neither a present nor archived service run.
pub fn service_run_formal_identity_from_raw(
    id: &str,
    raw_body: &str,
    value: &Value,
) -> Result<Option<ServiceRunFormalIdentity>> {
    if !value.is_object() {
        return Ok(None);
    }
    if value.get("schema_version").is_none() {
        if value.get("source").and_then(Value::as_str) != Some("trusted_host_snapshot") {
            return Ok(None);
        }
        let run = service_run_body(value)
            .ok_or_else(|| Error::Conflict("invalid service run body".into()))?;
        if run.id != id {
            return Err(Error::Conflict("service run identity alias".into()));
        }
        let original_sha256 = hash(raw_body.as_bytes());
        let canonical_body = service_run_formal_identity_body(
            &run.id,
            &run.owner,
            &run.snapshot_id,
            run.created_at,
            &original_sha256,
            &run.host_class,
            &run.ingress,
            &run.host_registration,
            &run.session_id,
            &run.host_model,
            &run.eval_arm_sha256,
        );
        let content_digest = canonical_fingerprint(&canonical_body)?;
        return Ok(Some(ServiceRunFormalIdentity {
            schema_version: SERVICE_RUN_FORMAL_IDENTITY_SCHEMA.into(),
            content_digest,
            snapshot_id: run.snapshot_id,
            archived: false,
            canonical_body,
        }));
    }
    if value.get("schema_version").and_then(Value::as_str) == Some(SERVICE_RUN_ARCHIVE_SCHEMA) {
        let run = service_run_archive_body(value)
            .ok_or_else(|| Error::Conflict("invalid archived service run body".into()))?;
        if run.id != id {
            return Err(Error::Conflict("service run archive identity alias".into()));
        }
        let canonical_body = service_run_formal_identity_body(
            &run.id,
            &run.owner,
            &run.snapshot_id,
            run.created_at,
            &run.original_sha256,
            &run.host_class,
            &run.ingress,
            &run.host_registration,
            &run.session_id,
            &run.host_model,
            &run.eval_arm_sha256,
        );
        let content_digest = canonical_fingerprint(&canonical_body)?;
        return Ok(Some(ServiceRunFormalIdentity {
            schema_version: SERVICE_RUN_FORMAL_IDENTITY_SCHEMA.into(),
            content_digest,
            snapshot_id: run.snapshot_id,
            archived: true,
            canonical_body,
        }));
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchivedPage {
    pub archived: u64,
    /// Places left in the instance after this page.
    pub remaining_capacity: u64,
    /// A further run of the namespace could be archived.
    pub more: bool,
}

// The runs of one namespace that may be old enough and free. The capacity index
// names the service runs that are not archived, so no other body is read.
// ?1 namespace, ?2 latest created_at in seconds, ?3 now in milliseconds.
fn candidates_where_clause() -> String {
    format!(
        "FROM (SELECT namespace,kind,id FROM objects INDEXED BY objects_capacity_run \
           WHERE ({RUN_PREDICATE}) AND namespace=?1 AND kind='artifact') i \
         CROSS JOIN objects o ON o.namespace=i.namespace AND o.kind=i.kind AND o.id=i.id \
         WHERE json_extract(o.body,'$.schema_version') IS NULL \
           AND typeof(json_extract(o.body,'$.created_at'))='integer' \
           AND json_extract(o.body,'$.created_at')<=?2 \
           AND NOT EXISTS(SELECT 1 FROM objects t \
             WHERE t.namespace=?1 AND t.kind='tombstone' AND t.id=o.id) \
           AND o.id NOT IN (SELECT s.anchor_run_id FROM memory_banks b \
             CROSS JOIN memory_snapshots s ON s.bank_id=b.bank_id \
             WHERE b.namespace=?1 AND s.expires_at_ms>?3 AND s.anchor_run_id IS NOT NULL) \
           AND NOT EXISTS(SELECT 1 FROM revoke_cleanup_jobs j WHERE j.namespace=?1 \
             AND j.source_kind='artifact' AND j.source_id=o.id AND j.state<>'complete')"
    )
}

fn candidates_first_query() -> String {
    format!(
        "SELECT o.id, CAST(json_extract(o.body,'$.created_at') AS INTEGER) AS created_at, o.body {} \
         ORDER BY json_extract(o.body,'$.created_at') ASC, o.id ASC LIMIT ?4",
        candidates_where_clause()
    )
}

fn candidates_after_query() -> String {
    format!(
        "SELECT o.id, CAST(json_extract(o.body,'$.created_at') AS INTEGER) AS created_at, o.body {} \
           AND (json_extract(o.body,'$.created_at')>?4 \
                OR (json_extract(o.body,'$.created_at')=?4 AND o.id>?5)) \
         ORDER BY json_extract(o.body,'$.created_at') ASC, o.id ASC LIMIT ?6",
        candidates_where_clause()
    )
}

/// The condition of the index `objects_capacity_archive`, word for word.
pub(crate) fn archive_predicate() -> String {
    format!(
        "kind='artifact' AND json_extract(body,'$.schema_version') IS '{SERVICE_RUN_ARCHIVE_SCHEMA}'"
    )
}

/// Counts the archived rows of every namespace, well formed or not.
pub(crate) fn archived_count_query() -> String {
    format!(
        "SELECT COUNT(*) FROM objects INDEXED BY objects_capacity_archive WHERE {}",
        archive_predicate()
    )
}

/// The archived body of the run stored as `body`.
fn archived_body(body: &str, value: &Value, now_ms: i64) -> Result<Value> {
    let run = service_run_body(value).ok_or(Error::Internal)?;
    let mut archived = json!({
        "schema_version": SERVICE_RUN_ARCHIVE_SCHEMA,
        "id": run.id,
        "owner": run.owner,
        "snapshot_id": run.snapshot_id,
        "created_at": run.created_at,
        "original_sha256": hash(body.as_bytes()),
        "archived_at_ms": now_ms,
    });
    for key in OPTIONAL_FIELDS {
        if let Some(kept) = value.get(key) {
            archived[key] = kept.clone();
        }
    }
    Ok(archived)
}

impl Session {
    /// Returns the strictly parsed [`ServiceRunArchive`] when `id` in
    /// `ctx.namespace()` is a valid archived service run backed by its
    /// `run -> snapshot` dependency edge (`plan2:AM-50`, `plan2:A1-17`).
    pub async fn valid_archived_service_run(
        &mut self,
        ctx: &Context,
        id: &str,
    ) -> Result<Option<ServiceRunArchive>> {
        let Some(row) = self.object_row(ctx, "artifact", id).await? else {
            return Ok(None);
        };
        let Ok(value) = parse_strict_json(&row.body) else {
            return Ok(None);
        };
        let Some(archived) = service_run_archive_body(&value) else {
            return Ok(None);
        };
        if !crate::revocation::valid_service_run_source(&mut self.tx, ctx.namespace(), id, &value)
            .await?
        {
            return Ok(None);
        }
        Ok(Some(archived))
    }

    /// Places left for archived service runs in the whole instance.
    pub async fn archived_service_run_places(&mut self, ctx: &Context) -> Result<u64> {
        ctx.require(&[Role::Admin])?;
        let used: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(archived_count_query()))
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
        Ok(MAX_ARCHIVED_SERVICE_RUNS.saturating_sub(u64::try_from(used).map_err(internal)?))
    }

    /// Archives, oldest first, at most `page` service runs of the namespace that
    /// are `after_days` (at least 30) old, have no unexpired snapshot anchored
    /// to them and are under no revocation; never more than
    /// `MAX_ARCHIVE_PAGE` or the places left. It does not commit.
    pub async fn archive_service_runs(
        &mut self,
        ctx: &Context,
        now_ms: i64,
        after_days: u64,
        page: usize,
    ) -> Result<ArchivedPage> {
        let (archived, _) = self
            .archive_service_runs_from(ctx, now_ms, after_days, page, None)
            .await?;
        Ok(archived)
    }

    /// Bounded `(created_at, id)` keyset-paginated service-run archival.
    /// Returns the page summary and, when `page.more` is `true`, the cursor
    /// `(created_at, id)` immediately preceding the next unarchived eligible
    /// run so subsequent pages continue without rescanning skipped rows
    /// (`plan2:A1-17`, `plan2:D-84`). It does not commit.
    pub async fn archive_service_runs_from(
        &mut self,
        ctx: &Context,
        now_ms: i64,
        after_days: u64,
        page: usize,
        after: Option<&(i64, String)>,
    ) -> Result<(ArchivedPage, Option<(i64, String)>)> {
        ctx.require(&[Role::Admin])?;
        if after_days < MIN_ARCHIVE_AFTER_DAYS {
            return Err(Error::Invalid(
                "run_archive_after_days: expected at least 30".into(),
            ));
        }
        if now_ms < 0 || page == 0 {
            return Err(Error::Invalid("invalid run archive page".into()));
        }
        self.savepoint("SAVEPOINT memory_run_archive").await?;
        let outcome = self
            .archive_run_page(ctx, now_ms, after_days, page.min(MAX_ARCHIVE_PAGE), after)
            .await;
        if outcome.is_err() {
            self.savepoint("ROLLBACK TO memory_run_archive").await?;
        }
        self.savepoint("RELEASE memory_run_archive").await?;
        outcome
    }

    async fn archive_run_page(
        &mut self,
        ctx: &Context,
        now_ms: i64,
        after_days: u64,
        page: usize,
        after: Option<&(i64, String)>,
    ) -> Result<(ArchivedPage, Option<(i64, String)>)> {
        let places = self.archived_service_run_places(ctx).await?;
        let room = places.min(page as u64);
        let age_ms = i64::try_from(after_days.saturating_mul(DAY_MS)).unwrap_or(i64::MAX);
        let latest = now_ms.saturating_sub(age_ms).div_euclid(1000);
        let batch_limit = (room as usize)
            .saturating_add(1)
            .clamp(64, MAX_ARCHIVE_PAGE + 1);
        let mut scan_cursor: Option<(i64, String)> = after.cloned();
        let mut next_cursor: Option<(i64, String)> = after.cloned();
        let mut archived = Vec::new();
        let mut more = false;
        'batches: loop {
            // Audited: built from constants of this crate alone.
            let rows: Vec<(String, i64, String)> = if let Some((after_ts, after_id)) = &scan_cursor
            {
                sqlx::query_as(sqlx::AssertSqlSafe(candidates_after_query()))
                    .bind(ctx.namespace())
                    .bind(latest)
                    .bind(now_ms)
                    .bind(after_ts)
                    .bind(after_id)
                    .bind(batch_limit as i64)
                    .fetch_all(&mut *self.tx)
                    .await
                    .map_err(internal)?
            } else {
                sqlx::query_as(sqlx::AssertSqlSafe(candidates_first_query()))
                    .bind(ctx.namespace())
                    .bind(latest)
                    .bind(now_ms)
                    .bind(batch_limit as i64)
                    .fetch_all(&mut *self.tx)
                    .await
                    .map_err(internal)?
            };
            let fetched = rows.len();
            if fetched == 0 {
                break;
            }
            for (id, created_at, body) in rows {
                let Ok(value) = parse_strict_json(&body) else {
                    scan_cursor = Some((created_at, id));
                    next_cursor = scan_cursor.clone();
                    continue;
                };
                if service_run_body(&value).is_none()
                    || !crate::revocation::valid_service_run_source(
                        &mut self.tx,
                        ctx.namespace(),
                        &id,
                        &value,
                    )
                    .await?
                {
                    scan_cursor = Some((created_at, id));
                    next_cursor = scan_cursor.clone();
                    continue;
                }
                if archived.len() as u64 == room {
                    more = true;
                    break 'batches;
                }
                sqlx::query(
                    "UPDATE objects SET body=?,revision=revision+1
                     WHERE namespace=? AND kind='artifact' AND id=?",
                )
                .bind(archived_body(&body, &value, now_ms)?.to_string())
                .bind(ctx.namespace())
                .bind(&id)
                .execute(&mut *self.tx)
                .await
                .map_err(internal)?;
                self.redact_cache(ctx, &id).await?;
                archived.push(id.clone());
                scan_cursor = Some((created_at, id));
                next_cursor = scan_cursor.clone();
            }
            if fetched < batch_limit {
                break;
            }
        }
        let count = archived.len() as u64;
        if count > 0 {
            self.audit(
                ctx,
                "memory.cleanup.archive_service_runs",
                &canonical_fingerprint(&json!(archived))?,
            )
            .await?;
        }
        Ok((
            ArchivedPage {
                archived: count,
                remaining_capacity: places - count,
                more,
            },
            more.then_some(next_cursor).flatten(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[tokio::test]
    async fn the_candidates_come_from_the_capacity_index() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::Store::open(&dir.path().join("db")).await.unwrap();
        let mut session = store.session().await.unwrap();
        let first_plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            candidates_first_query()
        )))
        .bind("n")
        .bind(0_i64)
        .bind(0_i64)
        .bind(501_i64)
        .fetch_all(&mut *session.tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
        let after_plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            candidates_after_query()
        )))
        .bind("n")
        .bind(0_i64)
        .bind(0_i64)
        .bind(0_i64)
        .bind("run-0")
        .bind(501_i64)
        .fetch_all(&mut *session.tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
        for (label, plan) in [("first", &first_plan), ("after", &after_plan)] {
            assert!(
                plan.iter()
                    .any(|step| step.contains("objects_capacity_run (namespace=?)")),
                "{label}: {plan:?}"
            );
            // Every other read of `objects` is by key.
            for step in plan {
                assert!(!step.starts_with("SCAN objects"), "{label}: {plan:?}");
                assert!(!step.starts_with("SCAN o"), "{label}: {plan:?}");
            }
        }
    }

    #[test]
    fn service_run_archive_body_refuses_an_array_of_the_field_values() {
        let array = json!([
            SERVICE_RUN_ARCHIVE_SCHEMA,
            "run-1",
            "agent",
            "snapshot-1",
            1,
            "a".repeat(64),
            1000,
            null,
            null,
            null,
            null,
            null,
            null
        ]);
        assert!(service_run_archive_body(&array).is_none());
    }
}
