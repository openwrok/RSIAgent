//! Read snapshots of a memory bank and their lease renewal (plan2:A2-16,
//! plan2:D-64, plan2:AM-26, plan2:RV-61, plan2:RV-68).
//!
//! Each call runs inside its own savepoint of the caller's session, so a
//! refusal leaves every table as it was.
use super::banks::{MemoryBank, admit};
use super::error::MemoryError;
use super::ids::{session_scope_id, snapshot_id};
use crate::lifecycle::parse_strict_json;
use crate::revocation::{service_run_body, valid_service_run_source};
use crate::{Session, count_to_u64, internal};
use evo_core::capacity::MemoryLimit;
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, identifier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

type MemoryResult<T> = std::result::Result<T, MemoryError>;

const ARCHIVED_RUN_SCHEMA: &str = "rsia.service_run_archive.v1";
const CREATE: &str = "memory.snapshot.create";
const RENEW: &str = "memory.snapshot.renew";
const INDEX_VERSION: &str = "memory_tokens_v1";
/// A snapshot never lives longer than this from its creation.
const MAX_LIFETIME_MS: i64 = 259_200_000;
const MAX_LEASE_SECS: u64 = 86_400;
const MAX_SCOPES: usize = 9;

/// A validated snapshot request; `request_digest` covers the wire object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub freeze_request_id: String,
    pub anchor_run_id: Option<String>,
    /// As requested; `@session` may only come first.
    pub scope_chain: Vec<String>,
    pub lease_secs: u64,
    pub request_digest: String,
    pub actor_host_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotResponse {
    pub snapshot_id: String,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub read_watermark_seq: u64,
    pub ns_revoke_seq: u64,
    pub expires_at_ms: i64,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequest {
    pub snapshot_id: String,
    pub bank_epoch_id: String,
    pub extend_secs: u64,
    pub actor_host_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    pub snapshot_id: String,
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub expires_at_ms: i64,
}

/// The archived form of a service run (plan2:D-84), read strictly.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct ArchivedRun {
    schema_version: String,
    id: String,
    owner: String,
    snapshot_id: String,
    created_at: Value,
    original_sha256: String,
    archived_at_ms: Value,
    host_class: Option<String>,
    ingress: Option<Value>,
    host_registration: Option<Value>,
    session_id: Option<String>,
    host_model: Option<Value>,
    eval_arm_sha256: Option<Value>,
}

/// A service run the calling host class may name.
pub(super) struct HostRun {
    pub owner: String,
    pub session_id: Option<String>,
    pub ingress: Option<&'static str>,
    pub archived: bool,
}

impl HostRun {
    /// `sess:…` of this run, or the refusal when it has no session.
    pub(super) fn session_scope(&self, ctx: &Context) -> MemoryResult<String> {
        let session = self
            .session_id
            .as_deref()
            .filter(|s| !s.is_empty() && !self.owner.is_empty())
            .ok_or_else(|| MemoryError::refused("session_scope_unavailable"))?;
        Ok(session_scope_id(ctx.namespace(), &self.owner, session)?)
    }
}

fn ingress_name(value: &str) -> Result<&'static str> {
    match value {
        "http" => Ok("http"),
        "mcp_bridge" => Ok("mcp_bridge"),
        _ => Err(Error::Internal),
    }
}

impl Session {
    pub(super) async fn scoped_savepoint(&mut self, statement: &'static str) -> Result<()> {
        sqlx::query(statement)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        Ok(())
    }

    /// The run `run_id` as a run of `host_class`, archived or not; anything else
    /// is `not_found`. A body that cannot be read is an error, not an absence.
    pub(super) async fn host_run(
        &mut self,
        ctx: &Context,
        run_id: &str,
        host_class: &str,
    ) -> MemoryResult<HostRun> {
        let body: Option<String> = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
        )
        .bind(ctx.namespace())
        .bind(run_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let value = parse_strict_json(&body.ok_or(Error::NotFound)?)?;
        let (run_class, run) = if value["schema_version"] == ARCHIVED_RUN_SCHEMA {
            let run = ArchivedRun::deserialize(&value).map_err(internal)?;
            if run.id != run_id {
                return Err(Error::NotFound.into());
            }
            let ingress = run
                .ingress
                .as_ref()
                .map(|v| ingress_name(v.as_str().ok_or(Error::Internal)?))
                .transpose()?;
            (
                run.host_class,
                HostRun {
                    owner: run.owner,
                    session_id: run.session_id,
                    ingress,
                    archived: true,
                },
            )
        } else {
            if !valid_service_run_source(&mut self.tx, ctx.namespace(), run_id, &value).await? {
                return Err(Error::NotFound.into());
            }
            let run = service_run_body(&value).ok_or(Error::NotFound)?;
            let ingress = value["ingress"].as_str().map(ingress_name).transpose()?;
            (
                run.host_class,
                HostRun {
                    owner: run.owner,
                    session_id: run.session_id,
                    ingress,
                    archived: false,
                },
            )
        };
        if run_class.as_deref() != Some(host_class) {
            return Err(Error::NotFound.into());
        }
        Ok(run)
    }

    /// The revocation watermark of the namespace, writing level 0 if none.
    pub(super) async fn memory_watermark(&mut self, ctx: &Context) -> Result<(i64, String)> {
        crate::ensure_level0_revoke_watermark_for_write(&mut self.tx, ctx.namespace()).await?;
        self.watermark(ctx).await?.ok_or(Error::Internal)
    }

    /// Creates a snapshot, or returns the first response of the same
    /// `freeze_request_id`.
    pub async fn create_memory_snapshot(
        &mut self,
        ctx: &Context,
        request: &SnapshotRequest,
    ) -> MemoryResult<SnapshotResponse> {
        self.scoped_savepoint("SAVEPOINT memory_snapshot").await?;
        let outcome = self.snapshot_steps(ctx, request).await;
        if outcome.is_err() {
            self.scoped_savepoint("ROLLBACK TO memory_snapshot").await?;
        }
        self.scoped_savepoint("RELEASE memory_snapshot").await?;
        outcome
    }

    async fn snapshot_steps(
        &mut self,
        ctx: &Context,
        request: &SnapshotRequest,
    ) -> MemoryResult<SnapshotResponse> {
        ctx.require(&[Role::Host])?;
        if !(1..=MAX_LEASE_SECS).contains(&request.lease_secs)
            || !(1..=MAX_SCOPES).contains(&request.scope_chain.len())
        {
            return Err(Error::Invalid("invalid snapshot request".into()).into());
        }
        let run = match &request.anchor_run_id {
            Some(id) => {
                identifier(id)?;
                Some(self.host_run(ctx, id, &request.actor_host_class).await?)
            }
            None => None,
        };
        let bank = self.memory_bank(ctx, &request.bank_id).await?;
        if bank.bank_epoch_id != request.bank_epoch_id {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        if let Some(first) = self.first_snapshot(request).await? {
            return Ok(first);
        }
        if run.as_ref().is_some_and(|run| run.archived) {
            return Err(MemoryError::refused("run_archived"));
        }
        let mut scopes = request.scope_chain.clone();
        if scopes[0] == "@session" {
            scopes[0] = run
                .as_ref()
                .ok_or_else(|| MemoryError::refused("session_scope_unavailable"))?
                .session_scope(ctx)?;
        }
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        self.insert_snapshot(ctx, &bank, request, &scopes).await
    }

    async fn first_snapshot(
        &mut self,
        request: &SnapshotRequest,
    ) -> MemoryResult<Option<SnapshotResponse>> {
        let row = sqlx::query(
            "SELECT snapshot_id,read_watermark_seq,ns_revoke_seq,initial_lease_secs,request_digest,first_response_digest,created_at_ms FROM memory_snapshots WHERE bank_id=? AND bank_epoch_id=? AND freeze_request_id=?",
        )
        .bind(&request.bank_id)
        .bind(&request.bank_epoch_id)
        .bind(&request.freeze_request_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?;
        let Some(row) = row else { return Ok(None) };
        let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
        let number = |column: &str| row.try_get::<i64, _>(column).map_err(internal);
        if text("request_digest")? != request.request_digest {
            return Err(MemoryError::refused("snapshot_request_mismatch"));
        }
        // Renewal moves `expires_at_ms`; the first response is rebuilt from the
        // initial lease and checked against its stored digest.
        let mut first = SnapshotResponse {
            snapshot_id: text("snapshot_id")?,
            bank_id: request.bank_id.clone(),
            bank_epoch_id: request.bank_epoch_id.clone(),
            read_watermark_seq: count_to_u64(number("read_watermark_seq")?)?,
            ns_revoke_seq: count_to_u64(number("ns_revoke_seq")?)?,
            expires_at_ms: number("created_at_ms")? + number("initial_lease_secs")? * 1000,
            replayed: false,
        };
        if response_digest(&first)? != text("first_response_digest")? {
            return Err(Error::Conflict("stored snapshot differs".into()).into());
        }
        first.replayed = true;
        Ok(Some(first))
    }

    async fn insert_snapshot(
        &mut self,
        ctx: &Context,
        bank: &MemoryBank,
        request: &SnapshotRequest,
        scopes: &[String],
    ) -> MemoryResult<SnapshotResponse> {
        let now = self.now_millis()?;
        let (live, total): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(CASE WHEN expires_at_ms>? THEN 1 END), COUNT(*) FROM memory_snapshots WHERE bank_id=?",
        )
        .bind(now)
        .bind(&bank.bank_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        for (limit, used) in [
            (MemoryLimit::SnapshotsLive, live),
            (MemoryLimit::SnapshotsTotal, total),
        ] {
            admit(limit, count_to_u64(used)?, limit.limit(), 1)?;
        }
        let (revoke_seq, revoke_digest) = self.memory_watermark(ctx).await?;
        let lease = i64::try_from(request.lease_secs).map_err(internal)?;
        let response = SnapshotResponse {
            snapshot_id: snapshot_id(
                &bank.bank_id,
                &bank.bank_epoch_id,
                &request.freeze_request_id,
            )?,
            bank_id: bank.bank_id.clone(),
            bank_epoch_id: bank.bank_epoch_id.clone(),
            read_watermark_seq: bank.current_seq,
            ns_revoke_seq: count_to_u64(revoke_seq)?,
            expires_at_ms: now + lease * 1000,
            replayed: false,
        };
        sqlx::query(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&response.snapshot_id)
        .bind(&response.bank_id)
        .bind(&response.bank_epoch_id)
        .bind(&request.freeze_request_id)
        .bind(&request.anchor_run_id)
        .bind(serde_json::to_string(scopes).map_err(internal)?)
        .bind(i64::try_from(response.read_watermark_seq).map_err(internal)?)
        .bind(revoke_seq)
        .bind(revoke_digest)
        .bind(INDEX_VERSION)
        .bind(lease)
        .bind(&request.request_digest)
        .bind(response_digest(&response)?)
        .bind(now)
        .bind(response.expires_at_ms)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, CREATE, &response.snapshot_id).await?;
        Ok(response)
    }

    /// Extends a live lease, never shortening it nor passing 72 hours from the
    /// creation.
    pub async fn renew_memory_snapshot(
        &mut self,
        ctx: &Context,
        request: &RenewRequest,
    ) -> MemoryResult<RenewResponse> {
        self.scoped_savepoint("SAVEPOINT memory_renew").await?;
        let outcome = self.renew_steps(ctx, request).await;
        if outcome.is_err() {
            self.scoped_savepoint("ROLLBACK TO memory_renew").await?;
        }
        self.scoped_savepoint("RELEASE memory_renew").await?;
        outcome
    }

    async fn renew_steps(
        &mut self,
        ctx: &Context,
        request: &RenewRequest,
    ) -> MemoryResult<RenewResponse> {
        ctx.require(&[Role::Host])?;
        if !(1..=MAX_LEASE_SECS).contains(&request.extend_secs) {
            return Err(Error::Invalid("invalid renew request".into()).into());
        }
        let row = sqlx::query(
            "SELECT s.bank_id,s.bank_epoch_id,s.anchor_run_id,s.created_at_ms,s.expires_at_ms FROM memory_snapshots s JOIN memory_banks b ON b.bank_id=s.bank_id WHERE s.snapshot_id=? AND b.namespace=?",
        )
        .bind(&request.snapshot_id)
        .bind(ctx.namespace())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        .ok_or(Error::NotFound)?;
        let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
        let number = |column: &str| row.try_get::<i64, _>(column).map_err(internal);
        let anchor: Option<String> = row.try_get("anchor_run_id").map_err(internal)?;
        if let Some(anchor) = anchor {
            self.host_run(ctx, &anchor, &request.actor_host_class)
                .await?;
        }
        let bank = self.memory_bank(ctx, &text("bank_id")?).await?;
        if bank.bank_epoch_id != request.bank_epoch_id
            || text("bank_epoch_id")? != request.bank_epoch_id
        {
            return Err(MemoryError::refused("epoch_mismatch"));
        }
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        let now = self.now_millis()?;
        let expires = number("expires_at_ms")?;
        if expires <= now {
            return Err(MemoryError::refused("snapshot_expired"));
        }
        let cap = number("created_at_ms")? + MAX_LIFETIME_MS;
        if expires >= cap {
            return Err(MemoryError::refused("renew_limit_exceeded"));
        }
        let extend = i64::try_from(request.extend_secs).map_err(internal)?;
        let expires = expires.max((now + extend * 1000).min(cap));
        sqlx::query(
            "UPDATE memory_snapshots SET expires_at_ms=?, renew_count=renew_count+1 WHERE snapshot_id=?",
        )
        .bind(expires)
        .bind(&request.snapshot_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.audit(ctx, RENEW, &request.snapshot_id).await?;
        Ok(RenewResponse {
            snapshot_id: request.snapshot_id.clone(),
            bank_id: bank.bank_id,
            bank_epoch_id: request.bank_epoch_id.clone(),
            expires_at_ms: expires,
        })
    }
}

fn response_digest(response: &SnapshotResponse) -> Result<String> {
    canonical_fingerprint(&json!(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::host_fixture::{Env, refusal};

    fn request(env: &Env, key: &str, anchor: Option<&str>, chain: &[&str]) -> SnapshotRequest {
        SnapshotRequest {
            bank_id: env.bank_id.clone(),
            bank_epoch_id: env.epoch.clone(),
            freeze_request_id: key.into(),
            anchor_run_id: anchor.map(Into::into),
            scope_chain: chain.iter().map(|s| (*s).to_string()).collect(),
            lease_secs: 600,
            request_digest: "a".repeat(64),
            actor_host_class: "claude-code".into(),
        }
    }

    async fn create(env: &Env, request: &SnapshotRequest) -> MemoryResult<SnapshotResponse> {
        let mut session = env.store.write_session().await.unwrap();
        let response = session.create_memory_snapshot(&env.host, request).await;
        session.commit().await.unwrap();
        response
    }

    async fn renew(env: &Env, id: &str, epoch: &str, secs: u64) -> MemoryResult<RenewResponse> {
        let mut session = env.store.write_session().await.unwrap();
        let response = session
            .renew_memory_snapshot(
                &env.host,
                &RenewRequest {
                    snapshot_id: id.into(),
                    bank_epoch_id: epoch.into(),
                    extend_secs: secs,
                    actor_host_class: "claude-code".into(),
                },
            )
            .await;
        session.commit().await.unwrap();
        response
    }

    #[tokio::test]
    async fn create_replays_the_first_response_and_refuses_another_payload() {
        let env = Env::new().await;
        env.run("run-a", "claude-code", Some("s1")).await;
        let wanted = request(&env, "f1", Some("run-a"), &["@session", "proj"]);
        let first = create(&env, &wanted).await.unwrap();
        assert!(!first.replayed);
        let scopes: String = env
            .text("SELECT allowed_scopes_json FROM memory_snapshots")
            .await;
        assert!(
            scopes.starts_with("[\"sess:") && scopes.ends_with("\"proj\"]"),
            "{scopes}"
        );

        // Renewal does not change what a replay returns.
        renew(&env, &first.snapshot_id, &env.epoch, 86_400)
            .await
            .unwrap();
        env.sql("UPDATE memory_banks SET state='archived'").await;
        let before = env.snapshot_of_tables().await;
        let replay = create(&env, &wanted).await.unwrap();
        assert_eq!(
            replay,
            SnapshotResponse {
                replayed: true,
                ..first
            }
        );
        let mut other = wanted.clone();
        other.request_digest = "b".repeat(64);
        assert_eq!(
            refusal(create(&env, &other).await),
            "snapshot_request_mismatch"
        );
        assert_eq!(env.snapshot_of_tables().await, before);
    }

    #[tokio::test]
    async fn create_checks_run_as_the_order_says_and_writes_nothing() {
        let env = Env::new().await;
        env.run("run-a", "claude-code", Some("s1")).await;
        env.run("run-other", "codex", Some("s1")).await;
        env.run("run-bare", "claude-code", None).await;
        env.archived_run("run-old", "claude-code").await;
        env.sql("UPDATE memory_banks SET state='archived'").await;
        let before = env.snapshot_of_tables().await;

        // Host class comes before the epoch.
        for anchor in ["run-other", "run-missing"] {
            let mut wrong = request(&env, "f1", Some(anchor), &["proj"]);
            wrong.bank_epoch_id = "stale".into();
            assert!(matches!(
                create(&env, &wrong).await,
                Err(MemoryError::Store(Error::NotFound))
            ));
        }
        // Epoch before the archived run.
        let mut stale = request(&env, "f1", Some("run-old"), &["proj"]);
        stale.bank_epoch_id = "stale".into();
        assert_eq!(refusal(create(&env, &stale).await), "epoch_mismatch");
        // Archived run before the session and the bank state.
        let old = request(&env, "f1", Some("run-old"), &["@session"]);
        assert_eq!(refusal(create(&env, &old).await), "run_archived");
        // Session before the bank state.
        for anchor in [Some("run-bare"), None] {
            let bare = request(&env, "f1", anchor, &["@session"]);
            assert_eq!(
                refusal(create(&env, &bare).await),
                "session_scope_unavailable"
            );
        }
        let plain = request(&env, "f1", Some("run-a"), &["proj"]);
        assert_eq!(refusal(create(&env, &plain).await), "bank_archived");
        assert_eq!(env.snapshot_of_tables().await, before);
    }

    #[tokio::test]
    async fn idempotency_comes_before_the_archived_run() {
        let env = Env::new().await;
        env.run("run-a", "claude-code", Some("s1")).await;
        let wanted = request(&env, "f1", Some("run-a"), &["proj"]);
        create(&env, &wanted).await.unwrap();
        env.sql("DELETE FROM objects WHERE id='run-a'").await;
        env.archived_run("run-a", "claude-code").await;
        assert!(create(&env, &wanted).await.unwrap().replayed);
    }

    #[tokio::test]
    async fn live_and_total_snapshot_bounds_are_enforced_after_the_bank_state() {
        let env = Env::new().await;
        env.seed_snapshots(99, true).await;
        create(&env, &request(&env, "ok", None, &["proj"]))
            .await
            .unwrap();
        let before = env.snapshot_of_tables().await;
        let full = create(&env, &request(&env, "no", None, &["proj"])).await;
        let Err(MemoryError::Refused(refused)) = full else {
            panic!("{full:?}");
        };
        assert_eq!(refused.code, "memory_capacity_exceeded");
        assert_eq!(refused.details.unwrap()["limit_name"], "snapshots_live");
        assert_eq!(env.snapshot_of_tables().await, before);

        let env = Env::new().await;
        env.seed_snapshots(9_999, false).await;
        create(&env, &request(&env, "ok", None, &["proj"]))
            .await
            .unwrap();
        let full = create(&env, &request(&env, "no", None, &["proj"])).await;
        let Err(MemoryError::Refused(refused)) = full else {
            panic!("{full:?}");
        };
        assert_eq!(refused.details.unwrap()["limit_name"], "snapshots_total");
    }

    #[tokio::test]
    async fn renewal_never_shortens_and_stops_at_72_hours() {
        let env = Env::new().await;
        env.run("run-a", "claude-code", Some("s1")).await;
        let first = create(&env, &request(&env, "f1", Some("run-a"), &["proj"]))
            .await
            .unwrap();
        let id = first.snapshot_id.as_str();
        let kept = renew(&env, id, &env.epoch, 1).await.unwrap();
        assert_eq!(kept.expires_at_ms, first.expires_at_ms);
        let longer = renew(&env, id, &env.epoch, 86_400).await.unwrap();
        assert!(longer.expires_at_ms > first.expires_at_ms);
        assert_eq!(
            env.number("SELECT renew_count FROM memory_snapshots").await,
            2
        );

        // 100 seconds short of the cap: the extension is clamped to it.
        env.sql("UPDATE memory_snapshots SET created_at_ms=created_at_ms-259100000, expires_at_ms=created_at_ms-259100000+259150000")
            .await;
        let capped = renew(&env, id, &env.epoch, 86_400).await.unwrap();
        let created = env
            .number("SELECT created_at_ms FROM memory_snapshots")
            .await;
        assert_eq!(capped.expires_at_ms, created + MAX_LIFETIME_MS);
        assert_eq!(
            refusal(renew(&env, id, &env.epoch, 1).await),
            "renew_limit_exceeded"
        );
    }

    #[tokio::test]
    async fn renewal_is_scoped_ordered_and_writes_nothing_when_refused() {
        let env = Env::new().await;
        env.run("run-a", "claude-code", Some("s1")).await;
        let first = create(&env, &request(&env, "f1", Some("run-a"), &["proj"]))
            .await
            .unwrap();
        let id = first.snapshot_id.as_str();
        env.sql("UPDATE memory_snapshots SET created_at_ms=1, expires_at_ms=2")
            .await;
        let before = env.snapshot_of_tables().await;
        assert_eq!(
            refusal(renew(&env, id, &env.epoch, 1).await),
            "snapshot_expired"
        );
        assert_eq!(refusal(renew(&env, id, "stale", 1).await), "epoch_mismatch");
        assert_eq!(env.snapshot_of_tables().await, before);

        env.sql("UPDATE memory_banks SET state='archived'").await;
        assert_eq!(
            refusal(renew(&env, id, &env.epoch, 1).await),
            "bank_archived"
        );
        // Another host class does not learn that the snapshot exists.
        env.sql("UPDATE objects SET body=json_set(body,'$.host_class','codex') WHERE id='run-a'")
            .await;
        for snapshot in [id, "snap_00000000000000000000000000000000"] {
            assert!(matches!(
                renew(&env, snapshot, "stale", 1).await,
                Err(MemoryError::Store(Error::NotFound))
            ));
        }
    }
}
