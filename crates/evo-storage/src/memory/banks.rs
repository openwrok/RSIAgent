//! Memory banks and the event sequence each one hands out (plan2:D-36,
//! plan2:D-84, plan2:AM-16, plan2:RV-62).
//!
//! Every method runs in the caller's session. A refusal writes nothing.
use super::error::{MemoryError, MemoryRefusal};
use crate::{Session, count_to_u64, internal};
use evo_core::capacity::{MAX_MEMORY_RECORDS, MemoryLimit};
use evo_core::{Context, Error, Result, Role};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sqlx::Row;
use std::ops::RangeInclusive;

type MemoryResult<T> = std::result::Result<T, MemoryError>;

const CREATE: &str = "memory.bank.create";
const CONFIGURE: &str = "memory.bank.configure";
const ARCHIVE: &str = "memory.bank.archive";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceKind {
    PersistentDev,
    EphemeralEval,
}

impl InstanceKind {
    /// Which banks this kind of instance may hold (plan2:A1-10).
    pub fn accepts(self, data_use: DataUse) -> bool {
        (self == Self::EphemeralEval) == (data_use == DataUse::EphemeralEval)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataUse {
    Development,
    Replay,
    EphemeralEval,
}

impl DataUse {
    const ALL: [Self; 3] = [Self::Development, Self::Replay, Self::EphemeralEval];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Replay => "replay",
            Self::EphemeralEval => "ephemeral_eval",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|data_use| data_use.as_str() == value)
            .ok_or(Error::Internal)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBankRequest {
    pub request_key: String,
    pub repo_id: String,
    pub bank_label: String,
    pub data_use: DataUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBankResponse {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigureBankRequest {
    pub request_key: String,
    pub bank_id: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_host_scope_promotion: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub extraction_enabled: Option<bool>,
}

/// A switch is either absent or a boolean, never `null`.
fn present<'de, D: Deserializer<'de>>(value: D) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(value).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigureBankResponse {
    pub bank_id: String,
    pub allow_host_scope_promotion: bool,
    pub extraction_enabled: bool,
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBankRequest {
    pub request_key: String,
    pub bank_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchivedState {
    Archived,
}

/// Lifecycle state of a memory bank reported on `GET /v2/health` (plan2:AM-34,
/// plan2:D-36).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBankState {
    Active,
    Archived,
}

impl MemoryBankState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "active" => Ok(Self::Active),
            "archived" => Ok(Self::Archived),
            _ => Err(Error::Internal),
        }
    }
}

/// Read-only summary entry reported in `GET /v2/health`'s `memory_banks` array
/// for `Agent` and `Host` callers (plan2:AM-34, plan2:D-36).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryBankSummary {
    pub bank_id: String,
    pub repo_id: String,
    pub bank_label: String,
    pub bank_epoch_id: String,
    pub state: MemoryBankState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBankResponse {
    pub bank_id: String,
    pub state: ArchivedState,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryBank {
    pub bank_id: String,
    pub repo_id: String,
    pub bank_label: String,
    pub data_use: DataUse,
    pub bank_epoch_id: String,
    pub current_seq: u64,
    pub record_count: u64,
    pub active_count: u64,
    pub session_active_count: u64,
    pub archived: bool,
    pub allow_host_scope_promotion: bool,
    pub extraction_enabled: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// The closed set of `memory_diff_events.op`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffOp {
    Add,
    Update,
    Promote,
    Archive,
    Revoke,
    Cleanup,
    Correct,
}

/// What one write does to a bank's counters; `session_active` is the part of
/// `active` that is in a session scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CountDelta {
    pub records: i64,
    pub active: i64,
    pub session_active: i64,
}

pub(super) fn new_epoch_id() -> String {
    format!("epoch_{}", uuid::Uuid::new_v4().simple())
}

/// A resolved session scope reads `sess:…`.
pub(super) fn is_session_scope(scope_id: &str) -> bool {
    scope_id.starts_with("sess:")
}

/// The request schemas bound these strings in characters.
fn bounded(value: &str, name: &str) -> Result<()> {
    if value.is_empty() || value.chars().count() > 128 || value.contains('\0') {
        return Err(Error::Invalid(format!(
            "{name}: expected 1 to 128 characters"
        )));
    }
    Ok(())
}

pub(super) fn admit(limit: MemoryLimit, used: u64, bound: u64, delta: i64) -> MemoryResult<()> {
    let delta = u64::try_from(delta).unwrap_or(0);
    if delta == 0 || used.saturating_add(delta) <= bound {
        return Ok(());
    }
    Err(MemoryError::Refused(MemoryRefusal {
        code: "memory_capacity_exceeded",
        details: Some(
            json!({"limit_name": limit.name(), "used": used, "limit": bound, "delta": delta}),
        ),
    }))
}

impl Session {
    pub async fn create_memory_bank(
        &mut self,
        ctx: &Context,
        kind: InstanceKind,
        request: &CreateBankRequest,
    ) -> MemoryResult<CreateBankResponse> {
        ctx.require(&[Role::Admin])?;
        bounded(&request.repo_id, "repo_id")?;
        bounded(&request.bank_label, "bank_label")?;
        let key = &request.request_key;
        if let Some(mut first) = self
            .cached::<CreateBankResponse, _>(ctx, CREATE, key, request)
            .await?
        {
            first.replayed = true;
            return Ok(first);
        }
        if !kind.accepts(request.data_use) {
            return Err(MemoryError::refused("data_use_instance_mismatch"));
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM memory_banks WHERE namespace=? AND repo_id=? AND bank_label=?)",
        )
        .bind(ctx.namespace())
        .bind(&request.repo_id)
        .bind(&request.bank_label)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        if taken {
            return Err(MemoryError::refused("bank_exists"));
        }
        // Instance-wide: every namespace, archived banks included.
        let banks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_banks")
            .fetch_one(&mut *self.tx)
            .await
            .map_err(internal)?;
        let bound = MemoryLimit::BankCount.limit();
        admit(MemoryLimit::BankCount, count_to_u64(banks)?, bound, 1)?;
        let response = CreateBankResponse {
            bank_id: format!("bank_{}", uuid::Uuid::new_v4().simple()),
            bank_epoch_id: new_epoch_id(),
            replayed: false,
        };
        let now = self.now_millis()?;
        sqlx::query(
            "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,created_at_ms,updated_at_ms) VALUES(?,?,?,?,?,?,?,?)",
        )
        .bind(&response.bank_id)
        .bind(ctx.namespace())
        .bind(&request.repo_id)
        .bind(&request.bank_label)
        .bind(request.data_use.as_str())
        .bind(&response.bank_epoch_id)
        .bind(now)
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.cache(ctx, CREATE, key, request, &response.bank_id, &response)
            .await?;
        self.audit(ctx, CREATE, &response.bank_id).await?;
        Ok(response)
    }

    pub async fn configure_memory_bank(
        &mut self,
        ctx: &Context,
        request: &ConfigureBankRequest,
    ) -> MemoryResult<ConfigureBankResponse> {
        ctx.require(&[Role::Admin])?;
        bounded(&request.bank_id, "bank_id")?;
        let key = &request.request_key;
        if let Some(mut first) = self
            .cached::<ConfigureBankResponse, _>(ctx, CONFIGURE, key, request)
            .await?
        {
            first.replayed = true;
            return Ok(first);
        }
        let bank = self.bank_row(ctx.namespace(), &request.bank_id).await?;
        if bank.archived {
            return Err(MemoryError::refused("bank_archived"));
        }
        let response = ConfigureBankResponse {
            bank_id: bank.bank_id,
            allow_host_scope_promotion: request
                .allow_host_scope_promotion
                .unwrap_or(bank.allow_host_scope_promotion),
            extraction_enabled: request
                .extraction_enabled
                .unwrap_or(bank.extraction_enabled),
            replayed: false,
        };
        sqlx::query(
            "UPDATE memory_banks SET allow_host_scope_promotion=?, extraction_enabled=?, updated_at_ms=MAX(updated_at_ms,?) WHERE bank_id=?",
        )
        .bind(response.allow_host_scope_promotion)
        .bind(response.extraction_enabled)
        .bind(self.now_millis()?)
        .bind(&response.bank_id)
        .execute(&mut *self.tx)
        .await
        .map_err(internal)?;
        self.cache(ctx, CONFIGURE, key, request, &response.bank_id, &response)
            .await?;
        self.audit(ctx, CONFIGURE, &response.bank_id).await?;
        Ok(response)
    }

    /// Irreversible. Archiving an archived bank only records the request.
    pub async fn archive_memory_bank(
        &mut self,
        ctx: &Context,
        request: &ArchiveBankRequest,
    ) -> MemoryResult<ArchiveBankResponse> {
        ctx.require(&[Role::Admin])?;
        bounded(&request.bank_id, "bank_id")?;
        let key = &request.request_key;
        if let Some(mut first) = self
            .cached::<ArchiveBankResponse, _>(ctx, ARCHIVE, key, request)
            .await?
        {
            first.replayed = true;
            return Ok(first);
        }
        let bank = self.bank_row(ctx.namespace(), &request.bank_id).await?;
        if !bank.archived {
            sqlx::query(
                "UPDATE memory_banks SET state='archived', updated_at_ms=MAX(updated_at_ms,?) WHERE bank_id=?",
            )
            .bind(self.now_millis()?)
            .bind(&bank.bank_id)
            .execute(&mut *self.tx)
            .await
            .map_err(internal)?;
        }
        let response = ArchiveBankResponse {
            bank_id: bank.bank_id,
            state: ArchivedState::Archived,
            replayed: false,
        };
        self.cache(ctx, ARCHIVE, key, request, &response.bank_id, &response)
            .await?;
        self.audit(ctx, ARCHIVE, &response.bank_id).await?;
        Ok(response)
    }

    /// A bank of the caller's namespace.
    pub async fn memory_bank(&mut self, ctx: &Context, bank_id: &str) -> Result<MemoryBank> {
        self.bank_row(ctx.namespace(), bank_id).await
    }

    /// Whether any bank of the instance, in any namespace, is one `kind` may not
    /// hold. A server refuses to start when it is.
    pub async fn banks_mismatching(&mut self, kind: InstanceKind) -> Result<bool> {
        for data_use in DataUse::ALL {
            if kind.accepts(data_use) {
                continue;
            }
            let found: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM memory_banks WHERE data_use=?)")
                    .bind(data_use.as_str())
                    .fetch_one(&mut *self.tx)
                    .await
                    .map_err(internal)?;
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Takes `n_events` sequence numbers for the events the caller writes in this
    /// session and moves the bank's counters with them.
    pub async fn advance_bank(
        &mut self,
        namespace: &str,
        bank_id: &str,
        op: DiffOp,
        n_events: u64,
        delta: CountDelta,
    ) -> MemoryResult<RangeInclusive<u64>> {
        let events = i64::try_from(n_events)
            .ok()
            .filter(|events| *events > 0)
            .ok_or_else(|| Error::Invalid("n_events: expected at least 1".into()))?;
        let bank = self.bank_row(namespace, bank_id).await?;
        let grows = [delta.records, delta.active, delta.session_active]
            .iter()
            .any(|&change| change > 0);
        if bank.archived && (grows || !matches!(op, DiffOp::Cleanup | DiffOp::Revoke)) {
            return Err(MemoryError::refused("bank_archived"));
        }
        let limits = self.limits();
        admit(
            MemoryLimit::RecordsTotal,
            bank.record_count,
            MAX_MEMORY_RECORDS,
            delta.records,
        )?;
        admit(
            MemoryLimit::ActiveRecordsShared,
            bank.active_count - bank.session_active_count,
            limits.active_shared_records,
            delta.active.saturating_sub(delta.session_active),
        )?;
        admit(
            MemoryLimit::ActiveRecordsSession,
            bank.session_active_count,
            limits.active_session_records,
            delta.session_active,
        )?;
        if !matches!(op, DiffOp::Cleanup | DiffOp::Archive | DiffOp::Revoke) {
            admit(
                MemoryLimit::DiffEvents,
                bank.current_seq,
                limits.diff_events,
                events,
            )?;
        }
        // SQLite turns an overflowing sum into a REAL instead of failing. The
        // counters cannot get there: the record total and the table's checks
        // bound them.
        let fits = i64::try_from(bank.current_seq)
            .ok()
            .and_then(|seq| seq.checked_add(events));
        if fits.is_none() {
            return Err(Error::Invalid("n_events: the event sequence is exhausted".into()).into());
        }
        let last: i64 = sqlx::query_scalar(
            "UPDATE memory_banks SET current_seq=current_seq+?, record_count=record_count+?, active_count=active_count+?, session_active_count=session_active_count+?, updated_at_ms=MAX(updated_at_ms,?) WHERE bank_id=? RETURNING current_seq",
        )
        .bind(events)
        .bind(delta.records)
        .bind(delta.active)
        .bind(delta.session_active)
        .bind(self.now_millis()?)
        .bind(bank_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(internal)?;
        let last = count_to_u64(last)?;
        Ok(last - n_events + 1..=last)
    }

    async fn bank_row(&mut self, namespace: &str, bank_id: &str) -> Result<MemoryBank> {
        let row = sqlx::query(
            "SELECT bank_id,repo_id,bank_label,data_use,bank_epoch_id,current_seq,record_count,active_count,session_active_count,state,allow_host_scope_promotion,extraction_enabled,created_at_ms,updated_at_ms FROM memory_banks WHERE bank_id=? AND namespace=?",
        )
        .bind(bank_id)
        .bind(namespace)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(internal)?
        .ok_or(Error::NotFound)?;
        let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
        let number = |column: &str| row.try_get::<i64, _>(column).map_err(internal);
        let flag = |column: &str| row.try_get::<bool, _>(column).map_err(internal);
        Ok(MemoryBank {
            bank_id: text("bank_id")?,
            repo_id: text("repo_id")?,
            bank_label: text("bank_label")?,
            data_use: DataUse::parse(&text("data_use")?)?,
            bank_epoch_id: text("bank_epoch_id")?,
            current_seq: count_to_u64(number("current_seq")?)?,
            record_count: count_to_u64(number("record_count")?)?,
            active_count: count_to_u64(number("active_count")?)?,
            session_active_count: count_to_u64(number("session_active_count")?)?,
            archived: text("state")? == "archived",
            allow_host_scope_promotion: flag("allow_host_scope_promotion")?,
            extraction_enabled: flag("extraction_enabled")?,
            created_at_ms: number("created_at_ms")?,
            updated_at_ms: number("updated_at_ms")?,
        })
    }
}

impl crate::Store {
    /// Lists all memory banks in `ctx.namespace()` ordered ascending by
    /// `bank_id` (capped at `MemoryLimit::BankCount`) without opening a write
    /// transaction, for `Agent` and `Host` callers on `GET /v2/health`
    /// (plan2:AM-34, plan2:D-36).
    pub async fn list_memory_banks_readonly(
        &self,
        ctx: &Context,
    ) -> Result<Vec<MemoryBankSummary>> {
        ctx.require(&[Role::Agent, Role::Host])?;
        let limit = i64::try_from(MemoryLimit::BankCount.limit()).map_err(internal)?;
        let rows = sqlx::query(
            "SELECT bank_id, repo_id, bank_label, bank_epoch_id, state
             FROM memory_banks
             WHERE namespace = ?
             ORDER BY bank_id ASC
             LIMIT ?",
        )
        .bind(ctx.namespace())
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.into_iter()
            .map(|row| {
                let text = |column: &str| row.try_get::<String, _>(column).map_err(internal);
                Ok(MemoryBankSummary {
                    bank_id: text("bank_id")?,
                    repo_id: text("repo_id")?,
                    bank_label: text("bank_label")?,
                    bank_epoch_id: text("bank_epoch_id")?,
                    state: MemoryBankState::parse(&text("state")?)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod health_list_tests {
    use super::*;
    use crate::Store;
    use sqlx::Connection;
    use tempfile::TempDir;

    fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
        Context::new(namespace, actor, role).unwrap()
    }

    async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
        sqlx::query_scalar("PRAGMA data_version")
            .fetch_one(conn)
            .await
            .unwrap()
    }

    async fn insert_raw_bank(
        store: &Store,
        bank_id: &str,
        namespace: &str,
        repo_id: &str,
        bank_label: &str,
        bank_epoch_id: &str,
        state: &str,
    ) {
        sqlx::query(
            "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,state,created_at_ms,updated_at_ms)
             VALUES(?,?,?,?,'development',?,?,1000,1000)",
        )
        .bind(bank_id)
        .bind(namespace)
        .bind(repo_id)
        .bind(bank_label)
        .bind(bank_epoch_id)
        .bind(state)
        .execute(&store.pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn readonly_listing_enforces_role_namespace_sort_cap_state_and_zero_writes() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("banks-health.sqlite3");
        let store = Store::open(&db).await.unwrap();

        let agent_a = ctx("ns_a", "agent-a", Role::Agent);
        let host_a = ctx("ns_a", "host-a", Role::Host);
        let admin_a = ctx("ns_a", "admin-a", Role::Admin);
        let eval_a = ctx("ns_a", "eval-a", Role::Evaluator);
        let worker_a = ctx("ns_a", "worker-a", Role::Worker);
        let admin_b = ctx("ns_b", "admin-b", Role::Admin);

        // Empty namespace -> empty Vec for Agent & Host; Forbidden for non-Agent/Host roles.
        assert_eq!(
            store.list_memory_banks_readonly(&agent_a).await.unwrap(),
            vec![]
        );
        assert_eq!(
            store.list_memory_banks_readonly(&host_a).await.unwrap(),
            vec![]
        );
        for forbidden_ctx in [&admin_a, &eval_a, &worker_a] {
            let err = store
                .list_memory_banks_readonly(forbidden_ctx)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Forbidden),
                "role {:?} must be rejected with Forbidden, got {err:?}",
                forbidden_ctx.role()
            );
        }

        // Seed out-of-order active & archived banks in ns_a plus a foreign bank in ns_b.
        insert_raw_bank(
            &store, "bank_z", "ns_a", "repo-z", "main", "epoch_z1", "active",
        )
        .await;
        insert_raw_bank(
            &store, "bank_a", "ns_a", "repo-a", "default", "epoch_a1", "archived",
        )
        .await;
        insert_raw_bank(
            &store,
            "bank_m",
            "ns_a",
            "repo-m",
            "secondary",
            "epoch_m1",
            "active",
        )
        .await;
        {
            let mut s = store.session().await.unwrap();
            s.create_memory_bank(
                &admin_b,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "foreign-b-1".into(),
                    repo_id: "foreign-repo-sentinel".into(),
                    bank_label: "foreign-label-sentinel".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }

        let mut watcher = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap();
        let ver_before = data_version(&mut watcher).await;
        let audit_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&store.pool)
            .await
            .unwrap();

        let expected = vec![
            MemoryBankSummary {
                bank_id: "bank_a".into(),
                repo_id: "repo-a".into(),
                bank_label: "default".into(),
                bank_epoch_id: "epoch_a1".into(),
                state: MemoryBankState::Archived,
            },
            MemoryBankSummary {
                bank_id: "bank_m".into(),
                repo_id: "repo-m".into(),
                bank_label: "secondary".into(),
                bank_epoch_id: "epoch_m1".into(),
                state: MemoryBankState::Active,
            },
            MemoryBankSummary {
                bank_id: "bank_z".into(),
                repo_id: "repo-z".into(),
                bank_label: "main".into(),
                bank_epoch_id: "epoch_z1".into(),
                state: MemoryBankState::Active,
            },
        ];
        assert_eq!(
            store.list_memory_banks_readonly(&agent_a).await.unwrap(),
            expected
        );
        assert_eq!(
            store.list_memory_banks_readonly(&host_a).await.unwrap(),
            expected
        );
        assert_eq!(data_version(&mut watcher).await, ver_before, "zero writes");
        let audit_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(audit_after, audit_before, "zero audit writes");

        // Epoch rotation is reflected immediately without caching.
        sqlx::query("UPDATE memory_banks SET bank_epoch_id='epoch_z2' WHERE bank_id='bank_z'")
            .execute(&store.pool)
            .await
            .unwrap();
        let updated = store.list_memory_banks_readonly(&agent_a).await.unwrap();
        assert_eq!(updated[2].bank_epoch_id, "epoch_z2");

        // 105 banks in ns_cap -> strictly capped at MemoryLimit::BankCount (100) ascending.
        let agent_cap = ctx("ns_cap", "agent-cap", Role::Agent);
        for i in (0..105).rev() {
            insert_raw_bank(
                &store,
                &format!("bank_{i:03}"),
                "ns_cap",
                &format!("repo-{i:03}"),
                "main",
                &format!("epoch_{i:03}"),
                if i % 2 == 0 { "active" } else { "archived" },
            )
            .await;
        }
        let capped = store.list_memory_banks_readonly(&agent_cap).await.unwrap();
        assert_eq!(capped.len(), 100);
        assert_eq!(capped.first().unwrap().bank_id, "bank_000");
        assert_eq!(capped.last().unwrap().bank_id, "bank_099");

        // Corrupted state string fails closed with Error::Internal.
        let agent_bad = ctx("ns_bad", "agent-bad", Role::Agent);
        let mut raw = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap();
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&mut raw)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,state,created_at_ms,updated_at_ms)
             VALUES('bank_corrupt','ns_bad','repo-bad','main','development','epoch_bad','bogus_state',1000,1000)",
        )
        .execute(&mut raw)
        .await
        .unwrap();
        drop(raw);
        let err = store
            .list_memory_banks_readonly(&agent_bad)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Internal),
            "corrupted bank state must fail closed with Error::Internal, got {err:?}"
        );

        drop(watcher);
        store.close().await;
    }
}
