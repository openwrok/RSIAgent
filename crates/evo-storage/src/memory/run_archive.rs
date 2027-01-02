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
use serde::Deserialize;
use serde_json::{Value, json};

pub const SERVICE_RUN_ARCHIVE_SCHEMA: &str = "rsia.service_run_archive.v1";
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

pub(crate) fn service_run_archive_body(value: &Value) -> Option<ServiceRunArchive> {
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
fn candidates_query() -> String {
    format!(
        "SELECT o.id FROM (SELECT namespace,kind,id FROM objects INDEXED BY objects_capacity_run \
           WHERE ({RUN_PREDICATE}) AND namespace=?1 AND kind='artifact') i \
         CROSS JOIN objects o ON o.namespace=i.namespace AND o.kind=i.kind AND o.id=i.id \
         WHERE json_extract(o.body,'$.schema_version') IS NULL \
           AND json_extract(o.body,'$.created_at')<=?2 \
           AND NOT EXISTS(SELECT 1 FROM objects t \
             WHERE t.namespace=?1 AND t.kind='tombstone' AND t.id=o.id) \
           AND o.id NOT IN (SELECT s.anchor_run_id FROM memory_banks b \
             CROSS JOIN memory_snapshots s ON s.bank_id=b.bank_id \
             WHERE b.namespace=?1 AND s.expires_at_ms>?3 AND s.anchor_run_id IS NOT NULL) \
           AND NOT EXISTS(SELECT 1 FROM revoke_cleanup_jobs j WHERE j.namespace=?1 \
             AND j.source_kind='artifact' AND j.source_id=o.id AND j.state<>'complete') \
         ORDER BY json_extract(o.body,'$.created_at'),o.id"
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
            .archive_run_page(ctx, now_ms, after_days, page.min(MAX_ARCHIVE_PAGE))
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
    ) -> Result<ArchivedPage> {
        let places = self.archived_service_run_places(ctx).await?;
        let room = places.min(page as u64);
        let age_ms = i64::try_from(after_days.saturating_mul(DAY_MS)).unwrap_or(i64::MAX);
        let latest = now_ms.saturating_sub(age_ms).div_euclid(1000);
        // Audited: built from constants of this crate alone.
        let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(candidates_query()))
            .bind(ctx.namespace())
            .bind(latest)
            .bind(now_ms)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(internal)?;
        let mut archived = Vec::new();
        let mut more = false;
        for id in ids {
            let body: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
            )
            .bind(ctx.namespace())
            .bind(&id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
            let Ok(value) = parse_strict_json(&body) else {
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
                continue;
            }
            if archived.len() as u64 == room {
                more = true;
                break;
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
            archived.push(id);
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
        Ok(ArchivedPage {
            archived: count,
            remaining_capacity: places - count,
            more,
        })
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
        let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            candidates_query()
        )))
        .bind("n")
        .bind(0)
        .bind(0)
        .fetch_all(&mut *session.tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("detail"))
        .collect();
        println!("{}", plan.join("\n"));
        assert!(
            plan.iter()
                .any(|step| step.contains("objects_capacity_run (namespace=?)")),
            "{plan:?}"
        );
        // Every other read of `objects` is by key.
        for step in &plan {
            assert!(!step.starts_with("SCAN objects"), "{plan:?}");
            assert!(!step.starts_with("SCAN o"), "{plan:?}");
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
