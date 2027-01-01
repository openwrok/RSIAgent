//! Real SQLite storage adapter implementing `DstBackend` over `Store::open_with_seams`,
//! `Clock::injected`, `CapacityLimits`, `HostService::prepare_complete_with_meta`,
//! `Session::{create,configure,archive}_memory_bank`, `Session::ingest_memory_trace`,
//! and `LifecycleStore::begin_revoke` (plan2:A2-01, plan2:P1-3, plan2:D-36,
//! plan2:D-64, plan2:D-104, plan2:D-116, plan2:A1-05, plan2:A1-10, plan2:A1-13,
//! plan2:A1-19).
//!
//! Scope boundary:
//! - Wires all nine `a1` operations currently implemented on trunk against a real
//!   per-seed SQLite database on disk (`DstProfile::A1Trunk`).
//! - Fails closed (`Err(BackendError)`) on the three `a1` operations not yet wired
//!   on trunk (`memory.records.archive`, `memory.cleanup.run`, and `memory_record`
//!   revocation cleanup) rather than faking them with test SQL.
//! - Human-origin records are test-seeded (`A1Operation::SeedHumanRecord`) via a
//!   schema-valid SQLite transaction because the `a1` profile omits
//!   `memory.records.correct`.

use super::model::{
    A1Operation, BackendError, BankState, CanonicalStateSnapshot, CapacityProfile, DiffEvent,
    DstBackend, EventKind, IdempotencyRow, IngestCandidate as ModelIngestCandidate, MemoryBank,
    MemoryPolicy, MemoryRecord, OpResponse, RecordOrigin, RecordState, RunEntry, StoredIngest,
    is_session_scope,
};
use evo_core::capacity::{CapacityLimits, MAX_FINDING_ACKS, MAX_MEMORY_RECORDS};
use evo_core::clock::Clock;
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshotV3, ToolSourceV1,
};
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{
    Context, Error, HostRegistration, Prepare, Role, ServiceRunIngress, canonical_fingerprint, hash,
};
use evo_engine::release_store::ReleaseStore;
use evo_engine::service::{CompleteHostPrepareConfig, HostService, ServiceRunMeta};
use evo_storage::Store;
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::{content_sha256, lineage_id};
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate as StorageIngestCandidate, IngestInput, IngestResponse,
    IngestStatus,
};
use evo_storage::memory::tokens::memory_tokens_v1;
use evo_storage::sqlx::sqlite::SqliteConnectOptions;
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DST_NAMESPACE: &str = "dst-ns";
const DST_ADMIN_ACTOR: &str = "dst-admin";
const DST_HOST_ACTOR: &str = "dst-host";
const DST_AGENT_ACTOR: &str = "dst-agent";
const DST_HOST_CLASS: &str = "claude-code";
const DST_HOST_SURFACE_ID: &str = "dst-reference-surface";
const TOKENIZER_VERSION: &str = "memory_tokens_v1";

/// Deterministic simulated start timestamp (2033-05-18T03:33:20Z) guaranteed to
/// stay ahead of migration wall-clock timestamps while remaining repeatable.
pub const REAL_SQLITE_BASE_CLOCK_MS: i64 = 2_000_000_000_000;

/// Compute the initial simulated clock in Unix ms for a `RealSqliteBackend` seed.
/// Always an exact multiple of 1,000 ms and strictly ahead of current wall time.
#[must_use]
pub fn real_sqlite_base_clock_ms() -> i64 {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    let min_ms = ((now_ms / 1_000) + 60) * 1_000;
    REAL_SQLITE_BASE_CLOCK_MS.max(min_ms)
}

fn backend_err(context: &str, err: impl std::fmt::Display) -> BackendError {
    BackendError::new(format!("{context}: {err}"))
}

fn to_capacity_limits(cap: CapacityProfile) -> CapacityLimits {
    CapacityLimits {
        active_shared_records: cap.active_records_shared as u64,
        active_session_records: cap.active_records_session as u64,
        record_upstream_nodes: cap.upstream_closure_nodes_per_record as u64,
        code_threads: cap.code_threads as u64,
        diff_events: cap.diff_events as u64,
        runs: cap.runs as u64,
        finding_acks: MAX_FINDING_ACKS,
    }
}

fn build_prepare_config() -> Result<CompleteHostPrepareConfig, BackendError> {
    let definitions = serde_json::from_str(include_str!(
        "../fixtures/ag168-actual-mcp-descriptors.json"
    ))
    .map_err(|e| backend_err("parse mcp descriptors fixture", e))?;
    let source = ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions,
    };
    let tools = source
        .names()
        .map_err(|e| backend_err("tool source names", e))?;
    Ok(CompleteHostPrepareConfig {
        profile_id: "dst-profile".into(),
        system_snapshot: SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: "dst-profile".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools,
            tool_source: source,
            mandatory_context_digest: hash(b"dst-mandatory-context"),
        },
        host_surface_id: DST_HOST_SURFACE_ID.into(),
        host_capabilities: HostCapabilities {
            available: ["fs_read".into()].into(),
            granted: ["fs_read".into()].into(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    })
}

async fn register_dst_host_surface(admin: &Context, store: &Store) -> Result<(), BackendError> {
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: concat!(
            "{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
            "\"host\":\"reference-host\",\"host_version\":\"1.0.0\",\"declarations\":[",
            "{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
            "\"default\":{\"kind\":\"none\"}}]}"
        )
        .into(),
    };
    let registration = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "model identity remains host-owned in ToolOnly DST fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    ReleaseStore::register_host_surface_from_source(
        admin,
        store,
        DST_HOST_SURFACE_ID,
        source,
        registration,
        None,
    )
    .await
    .map_err(|e| backend_err("register host surface", e))?;
    Ok(())
}

fn make_injected_clock(clock_ms: Arc<AtomicI64>) -> Clock {
    Clock::injected(move || {
        let ms = clock_ms.load(Ordering::SeqCst);
        if ms >= 0 {
            UNIX_EPOCH + Duration::from_millis(ms as u64)
        } else {
            // Strictly before UNIX_EPOCH so Clock::millis returns Error::ClockRegressed.
            UNIX_EPOCH
                .checked_sub(Duration::from_millis(ms.unsigned_abs()))
                .unwrap_or(UNIX_EPOCH)
        }
    })
}

fn derive_signal_sha256(model_lineage_id: &str) -> String {
    hash(model_lineage_id.as_bytes())
}

fn derive_ingest_payload_sha256(
    run_id: &str,
    scope_id: &str,
    candidates: &[ModelIngestCandidate],
    has_code_patch: bool,
    step_key: &str,
) -> Result<String, BackendError> {
    let cand_vals: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "lineage_id": c.lineage_id,
                "narrative_summary": c.narrative_summary,
                "own_details": c.own_details,
            })
        })
        .collect();
    canonical_fingerprint(&json!({
        "run_id": run_id,
        "scope_id": scope_id,
        "candidates": cand_vals,
        "has_code_patch": has_code_patch,
        "step_key": step_key,
    }))
    .map_err(|e| backend_err("canonical ingest payload digest", e))
}

fn map_memory_error(
    err: MemoryError,
    clock_regressed_count: &mut usize,
) -> Result<OpResponse, BackendError> {
    match err {
        MemoryError::Refused(refusal) => {
            if refusal.code == "memory_capacity_exceeded" {
                let limit_name = refusal
                    .details
                    .as_ref()
                    .and_then(|d| d.get("limit_name"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                Ok(OpResponse::capacity_err(limit_name))
            } else if refusal.code == "run_archived" {
                Ok(OpResponse::err(410, "run_archived"))
            } else {
                Ok(OpResponse::err(409, refusal.code))
            }
        }
        MemoryError::Store(Error::NotFound) => Ok(OpResponse::err(404, "not_found")),
        MemoryError::Store(Error::Conflict(_)) => Ok(OpResponse::err(409, "conflict")),
        MemoryError::Store(Error::Invalid(_)) => Ok(OpResponse::err(400, "invalid_input")),
        MemoryError::Store(Error::ClockRegressed) => {
            *clock_regressed_count += 1;
            Ok(OpResponse::err(500, "clock_regressed"))
        }
        MemoryError::Store(other) => Err(backend_err("unexpected storage error", other)),
    }
}

/// Real SQLite storage adapter backed by an isolated per-seed temporary directory,
/// injected monotonic clock, and test-seam `CapacityLimits` (`plan2:P1-3`, `plan2:A2-01`).
pub struct RealSqliteBackend {
    _dir: tempfile::TempDir,
    db_path: PathBuf,
    rt: tokio::runtime::Runtime,
    clock_ms: Arc<AtomicI64>,
    limits: CapacityLimits,
    store: Option<Store>,
    service: Option<HostService>,
    prepare_config: CompleteHostPrepareConfig,
    admin: Context,
    host: Context,
    agent: Context,
    req_counter: u64,
    human_rec_counter: u64,
    step_counter: u64,
    clock_regressed_count: usize,
    run_id_to_request_key: BTreeMap<String, String>,
}

impl RealSqliteBackend {
    /// Open a brand-new isolated SQLite store for one DST seed at `base_clock_ms`.
    pub fn new(
        _seed: u64,
        capacity: CapacityProfile,
        _policy: MemoryPolicy,
        base_clock_ms: i64,
    ) -> Result<Self, BackendError> {
        let dir = tempfile::tempdir().map_err(|e| backend_err("create temp dir", e))?;
        let db_path = dir.path().join("dst.sqlite3");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| backend_err("create tokio runtime", e))?;
        let clock_ms = Arc::new(AtomicI64::new(base_clock_ms));
        let limits = to_capacity_limits(capacity);
        let admin = Context::new(DST_NAMESPACE, DST_ADMIN_ACTOR, Role::Admin)
            .map_err(|e| backend_err("admin context", e))?;
        let host = Context::new(DST_NAMESPACE, DST_HOST_ACTOR, Role::Host)
            .map_err(|e| backend_err("host context", e))?;
        let agent = Context::new(DST_NAMESPACE, DST_AGENT_ACTOR, Role::Agent)
            .map_err(|e| backend_err("agent context", e))?;
        let prepare_config = build_prepare_config()?;

        let (store, service) = rt.block_on(async {
            let store =
                Store::open_with_seams(&db_path, make_injected_clock(clock_ms.clone()), limits)
                    .await
                    .map_err(|e| backend_err("open_with_seams", e))?;
            register_dst_host_surface(&admin, &store).await?;
            let service = HostService::new(store.clone(), host.clone())
                .map_err(|e| backend_err("HostService::new", e))?;
            Ok::<_, BackendError>((store, service))
        })?;

        Ok(Self {
            _dir: dir,
            db_path,
            rt,
            clock_ms,
            limits,
            store: Some(store),
            service: Some(service),
            prepare_config,
            admin,
            host,
            agent,
            req_counter: 0,
            human_rec_counter: 0,
            step_counter: 0,
            clock_regressed_count: 0,
            run_id_to_request_key: BTreeMap::new(),
        })
    }

    fn next_req_key(&mut self, prefix: &str) -> String {
        self.req_counter += 1;
        format!("{prefix}-{:06}", self.req_counter)
    }

    fn store_ref(&self) -> Result<&Store, BackendError> {
        self.store
            .as_ref()
            .ok_or_else(|| BackendError::new("store is closed"))
    }

    fn service_ref(&self) -> Result<&HostService, BackendError> {
        self.service
            .as_ref()
            .ok_or_else(|| BackendError::new("host service is closed"))
    }

    /// Count the actual upstream closure reachable from `record_id` in SQLite's
    /// real `dependencies` table via recursive CTE.
    pub fn actual_sql_upstream_closure_size(&self, record_id: &str) -> Result<usize, BackendError> {
        let db_path = self.db_path.clone();
        let rec_id = record_id.to_string();
        self.rt.block_on(async move {
            let opts = SqliteConnectOptions::new()
                .filename(&db_path)
                .read_only(true);
            let mut conn = SqliteConnection::connect_with(&opts)
                .await
                .map_err(|e| backend_err("connect readonly sqlite", e))?;
            let count: i64 = sqlx::query_scalar(
                "WITH RECURSIVE closure(kind, id) AS (
                   SELECT 'memory_record', ?1
                   UNION
                   SELECT d.dst_kind, d.dst_id
                     FROM closure AS c
                     JOIN dependencies AS d
                       ON d.namespace = ?2 AND d.src_kind = c.kind AND d.src_id = c.id
                 )
                 SELECT COUNT(*) FROM closure",
            )
            .bind(&rec_id)
            .bind(DST_NAMESPACE)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| backend_err("query sql closure", e))?;
            conn.close()
                .await
                .map_err(|e| backend_err("close readonly sqlite", e))?;
            usize::try_from(count).map_err(|e| backend_err("closure count", e))
        })
    }

    /// Close the SQLite store and attempt to reopen with a regressed clock (`-back_ms`)
    /// to verify real `Store::open_with_seams` `Clock::admit_floor` refusal.
    pub fn probe_reopen_with_regressed_clock(&mut self, back_ms: i64) -> Result<(), Error> {
        assert!(back_ms > 0, "back_ms must be positive, got {back_ms}");
        self.service = None;
        let db_path = self.db_path.clone();
        let limits = self.limits;
        let cur = self.clock_ms.load(Ordering::SeqCst);
        let regressed = cur.saturating_sub(back_ms);
        let regressed_clock = make_injected_clock(Arc::new(AtomicI64::new(regressed)));
        let closed_store = self.store.take();
        let result = self.rt.block_on(async move {
            if let Some(store) = closed_store {
                store.close().await;
            }
            Store::open_with_seams(&db_path, regressed_clock, limits).await
        });
        match result {
            Ok(store) => {
                // Unexpectedly admitted; close and restore healthy handle before returning Ok.
                let host = self.host.clone();
                self.service = HostService::new(store.clone(), host).ok();
                self.store = Some(store);
                Ok(())
            }
            Err(err) => {
                // Reopen at valid floor so the backend stays usable after the probe.
                let clock = make_injected_clock(self.clock_ms.clone());
                let db_path = self.db_path.clone();
                let host = self.host.clone();
                if let Ok(reopened) = self
                    .rt
                    .block_on(Store::open_with_seams(&db_path, clock, limits))
                {
                    self.service = HostService::new(reopened.clone(), host).ok();
                    self.store = Some(reopened);
                }
                Err(err)
            }
        }
    }

    /// Return exact row counts of every SQLite table for zero-write refusal checks.
    pub fn sqlite_table_counts(&self) -> Result<BTreeMap<String, i64>, BackendError> {
        let db_path = self.db_path.clone();
        self.rt.block_on(async move {
            let opts = SqliteConnectOptions::new()
                .filename(&db_path)
                .read_only(true);
            let mut conn = SqliteConnection::connect_with(&opts)
                .await
                .map_err(|e| backend_err("connect readonly sqlite", e))?;
            let tables: Vec<String> = sqlx::query_scalar(
                "SELECT name FROM sqlite_master
                 WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
                 ORDER BY name",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("list sqlite tables", e))?;
            let mut counts = BTreeMap::new();
            for table in tables {
                let sql = sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM \"{table}\""));
                let count: i64 = sqlx::query_scalar(sql)
                    .fetch_one(&mut conn)
                    .await
                    .map_err(|e| backend_err("count sqlite table", e))?;
                counts.insert(table, count);
            }
            conn.close()
                .await
                .map_err(|e| backend_err("close readonly sqlite", e))?;
            Ok(counts)
        })
    }

    fn apply_create_run(&mut self, run_id: &str) -> Result<OpResponse, BackendError> {
        self.step_counter += 1;
        let request_key = self
            .run_id_to_request_key
            .get(run_id)
            .cloned()
            .unwrap_or_else(|| run_id.to_string());
        let goal = format!("dst-goal-{request_key}-step-{}", self.step_counter);
        let service = self.service_ref()?.clone();
        let agent = self.agent.clone();
        let cfg = self.prepare_config.clone();
        let req = Prepare {
            request_key: request_key.clone(),
            goal,
            capabilities: vec!["fs_read".into()],
        };
        let meta = ServiceRunMeta {
            host_class: Some(DST_HOST_CLASS.into()),
            ingress: Some(ServiceRunIngress::Http),
            host_registration: Some(HostRegistration::Unregistered),
            session_id: None,
            host_model: None,
            eval_arm_sha256: None,
        };
        let outcome = self
            .rt
            .block_on(service.prepare_complete_with_meta(&agent, req, &cfg, meta));
        match outcome {
            Ok(prepared) => {
                let real_id = prepared.run.id;
                self.run_id_to_request_key
                    .insert(real_id.clone(), request_key);
                Ok(OpResponse::ok(vec![real_id], Vec::new()))
            }
            Err(Error::Capacity(_)) | Err(Error::Conflict(_)) => {
                Ok(OpResponse::err(409, "conflict"))
            }
            Err(Error::ClockRegressed) => {
                self.clock_regressed_count += 1;
                Ok(OpResponse::err(500, "clock_regressed"))
            }
            Err(other) => Err(backend_err("prepare_complete_with_meta", other)),
        }
    }

    fn apply_bank_create(
        &mut self,
        repo_id: &str,
        bank_label: &str,
    ) -> Result<OpResponse, BackendError> {
        let req = CreateBankRequest {
            request_key: self.next_req_key("bank-create"),
            repo_id: repo_id.to_string(),
            bank_label: bank_label.to_string(),
            data_use: DataUse::Development,
        };
        let store = self.store_ref()?.clone();
        let admin = self.admin.clone();
        let outcome = self.rt.block_on(async {
            let mut session = store.session().await.map_err(MemoryError::Store)?;
            let res = session
                .create_memory_bank(&admin, InstanceKind::PersistentDev, &req)
                .await;
            if res.is_ok() {
                session.commit().await.map_err(MemoryError::Store)?;
            }
            res
        });
        match outcome {
            Ok(resp) => Ok(OpResponse::ok_with_status(
                "active",
                Some(resp.bank_epoch_id),
                vec![resp.bank_id],
                Vec::new(),
            )),
            Err(err) => map_memory_error(err, &mut self.clock_regressed_count),
        }
    }

    fn apply_bank_configure(
        &mut self,
        bank_id: &str,
        allow_host_scope_promotion: bool,
        extraction_enabled: bool,
    ) -> Result<OpResponse, BackendError> {
        let req = ConfigureBankRequest {
            request_key: self.next_req_key("bank-cfg"),
            bank_id: bank_id.to_string(),
            allow_host_scope_promotion: Some(allow_host_scope_promotion),
            extraction_enabled: Some(extraction_enabled),
        };
        let store = self.store_ref()?.clone();
        let admin = self.admin.clone();
        let outcome = self.rt.block_on(async {
            let mut session = store.session().await.map_err(MemoryError::Store)?;
            let res = session.configure_memory_bank(&admin, &req).await;
            if res.is_ok() {
                session.commit().await.map_err(MemoryError::Store)?;
            }
            res
        });
        match outcome {
            Ok(resp) => Ok(OpResponse::ok(vec![resp.bank_id], Vec::new())),
            Err(err) => map_memory_error(err, &mut self.clock_regressed_count),
        }
    }

    fn apply_bank_archive(&mut self, bank_id: &str) -> Result<OpResponse, BackendError> {
        let req = ArchiveBankRequest {
            request_key: self.next_req_key("bank-arch"),
            bank_id: bank_id.to_string(),
        };
        let store = self.store_ref()?.clone();
        let admin = self.admin.clone();
        let outcome = self.rt.block_on(async {
            let mut session = store.session().await.map_err(MemoryError::Store)?;
            let res = session.archive_memory_bank(&admin, &req).await;
            if res.is_ok() {
                session.commit().await.map_err(MemoryError::Store)?;
            }
            res
        });
        match outcome {
            Ok(resp) => Ok(OpResponse::ok_with_status(
                "archived",
                None,
                vec![resp.bank_id],
                Vec::new(),
            )),
            Err(err) => map_memory_error(err, &mut self.clock_regressed_count),
        }
    }

    /// Test-only human-origin record seeder against real SQLite tables, preserving
    /// every table CHECK, foreign key, bank counter, diff event, and token posting.
    fn apply_seed_human_record(
        &mut self,
        bank_id: &str,
        scope_id: &str,
        model_lineage_id: &str,
        summary: &str,
        details: &str,
    ) -> Result<OpResponse, BackendError> {
        let now = match self.store_ref()?.now_millis() {
            Ok(ts) => ts,
            Err(Error::ClockRegressed) => {
                self.clock_regressed_count += 1;
                return Ok(OpResponse::err(500, "clock_regressed"));
            }
            Err(other) => return Err(backend_err("store.now_millis", other)),
        };
        let signal = derive_signal_sha256(model_lineage_id);
        let real_lineage = lineage_id(bank_id, scope_id, &signal)
            .map_err(|e| backend_err("derive lineage_id", e))?;
        let own_details_opt = (!details.is_empty()).then_some(details);
        let digest = content_sha256(Some(summary), own_details_opt, None)
            .map_err(|e| backend_err("derive content_sha256", e))?;
        self.human_rec_counter += 1;
        let rec_id = format!("rec_human_{:012}", self.human_rec_counter);
        let db_path = self.db_path.clone();
        let limits = self.limits;
        let bank_id_owned = bank_id.to_string();
        let scope_owned = scope_id.to_string();
        let summary_owned = summary.to_string();
        let own_details_owned = own_details_opt.map(str::to_string);

        self.rt.block_on(async move {
            let opts = SqliteConnectOptions::new()
                .filename(&db_path)
                .foreign_keys(true)
                .busy_timeout(Duration::from_secs(5));
            let mut conn = SqliteConnection::connect_with(&opts)
                .await
                .map_err(|e| backend_err("connect sqlite for seed_human", e))?;
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut conn)
                .await
                .map_err(|e| backend_err("begin immediate", e))?;

            let bank_row = sqlx::query(
                "SELECT state, current_seq, record_count, active_count, session_active_count
                 FROM memory_banks WHERE bank_id=? AND namespace=?",
            )
            .bind(&bank_id_owned)
            .bind(DST_NAMESPACE)
            .fetch_optional(&mut conn)
            .await
            .map_err(|e| backend_err("select bank for seed_human", e))?;

            let Some(bank_row) = bank_row else {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::err(404, "not_found"));
            };

            let state: String = bank_row
                .try_get("state")
                .map_err(|e| backend_err("bank state", e))?;
            if state == "archived" {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::err(409, "bank_archived"));
            }

            let current_seq = bank_row
                .try_get::<i64, _>("current_seq")
                .map_err(|e| backend_err("current_seq", e))? as u64;
            let record_count = bank_row
                .try_get::<i64, _>("record_count")
                .map_err(|e| backend_err("record_count", e))? as u64;
            let active_count = bank_row
                .try_get::<i64, _>("active_count")
                .map_err(|e| backend_err("active_count", e))? as u64;
            let session_active_count = bank_row
                .try_get::<i64, _>("session_active_count")
                .map_err(|e| backend_err("session_active_count", e))?
                as u64;

            let existing_active: Option<(String, String)> = sqlx::query_as(
                "SELECT record_id, scope_id FROM memory_records
                 WHERE bank_id=? AND lineage_id=? AND state='active'",
            )
            .bind(&bank_id_owned)
            .bind(&real_lineage)
            .fetch_optional(&mut conn)
            .await
            .map_err(|e| backend_err("query active lineage", e))?;

            if let Some((_, ref old_scope)) = existing_active
                && old_scope != &scope_owned
            {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::err(409, "conflict"));
            }

            let session = is_session_scope(&scope_owned);
            let active_limit = if session {
                limits.active_session_records
            } else {
                limits.active_shared_records
            };
            let current_bucket = if session {
                session_active_count
            } else {
                active_count.saturating_sub(session_active_count)
            };
            if existing_active.is_none() && current_bucket >= active_limit {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::capacity_err(if session {
                    "active_records_session"
                } else {
                    "active_records_shared"
                }));
            }
            if current_seq + 1 > limits.diff_events {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::capacity_err("diff_events"));
            }
            if record_count + 1 > MAX_MEMORY_RECORDS {
                let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
                let _ = conn.close().await;
                return Ok(OpResponse::capacity_err("records_total"));
            }

            let seq = (current_seq + 1) as i64;
            let active_delta: i64 = if existing_active.is_some() { 0 } else { 1 };
            let session_delta: i64 = if existing_active.is_none() && session {
                1
            } else {
                0
            };

            if let Some((old_id, _)) = &existing_active {
                sqlx::query(
                    "UPDATE memory_records SET state='superseded', ended_seq=?
                     WHERE bank_id=? AND record_id=? AND state='active'",
                )
                .bind(seq)
                .bind(&bank_id_owned)
                .bind(old_id)
                .execute(&mut conn)
                .await
                .map_err(|e| backend_err("supersede active for seed_human", e))?;
            }

            sqlx::query(
                "UPDATE memory_banks
                 SET current_seq=current_seq+1,
                     record_count=record_count+1,
                     active_count=active_count+?,
                     session_active_count=session_active_count+?,
                     updated_at_ms=MAX(updated_at_ms,?)
                 WHERE bank_id=?",
            )
            .bind(active_delta)
            .bind(session_delta)
            .bind(now)
            .bind(&bank_id_owned)
            .execute(&mut conn)
            .await
            .map_err(|e| backend_err("advance bank for seed_human", e))?;

            sqlx::query(
                "INSERT INTO memory_records(
                    record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
                    scope_id,kind,origin,state,narrative_summary,own_details,
                    inherited_details_block,content_sha256,run_id,ingest_id,
                    commit_seq,created_at_ms
                 ) VALUES(?,?,?,?,NULL,?,'working_fact','human','active',?,?,NULL,?,NULL,NULL,?,?)",
            )
            .bind(&rec_id)
            .bind(&bank_id_owned)
            .bind(&real_lineage)
            .bind(&signal)
            .bind(&scope_owned)
            .bind(&summary_owned)
            .bind(&own_details_owned)
            .bind(&digest)
            .bind(seq)
            .bind(now)
            .execute(&mut conn)
            .await
            .map_err(|e| backend_err("insert human record", e))?;

            sqlx::query(
                "INSERT INTO memory_diff_events(
                    bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms
                 ) VALUES(?,?,'correct',?,?,?,?)",
            )
            .bind(&bank_id_owned)
            .bind(seq)
            .bind(&rec_id)
            .bind(DST_ADMIN_ACTOR)
            .bind(&digest)
            .bind(now)
            .execute(&mut conn)
            .await
            .map_err(|e| backend_err("insert correct diff event", e))?;

            let body = match own_details_owned.as_deref() {
                Some(d) => format!("{summary_owned}\n{d}"),
                None => summary_owned.clone(),
            };
            let tokens = memory_tokens_v1(&body);
            for (token, term_freq) in &tokens.terms {
                sqlx::query(
                    "INSERT INTO memory_token_postings(
                        bank_id,token,record_id,term_freq,doc_len,tokenizer_version
                     ) VALUES(?,?,?,?,?,?)",
                )
                .bind(&bank_id_owned)
                .bind(token)
                .bind(&rec_id)
                .bind(term_freq)
                .bind(tokens.doc_len)
                .bind(TOKENIZER_VERSION)
                .execute(&mut conn)
                .await
                .map_err(|e| backend_err("insert human token postings", e))?;
            }

            sqlx::query("COMMIT")
                .execute(&mut conn)
                .await
                .map_err(|e| backend_err("commit seed_human", e))?;
            conn.close()
                .await
                .map_err(|e| backend_err("close sqlite seed_human", e))?;

            Ok(OpResponse::ok(vec![rec_id], Vec::new()))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_ingest_trace(
        &mut self,
        bank_id: &str,
        bank_epoch_id: &str,
        ingest_id: &str,
        run_id: &str,
        scope_id: &str,
        candidates: &[ModelIngestCandidate],
        has_code_patch: bool,
        step_key: &str,
    ) -> Result<OpResponse, BackendError> {
        let payload_sha256 =
            derive_ingest_payload_sha256(run_id, scope_id, candidates, has_code_patch, step_key)?;
        let storage_candidates: Vec<StorageIngestCandidate> = candidates
            .iter()
            .map(|c| StorageIngestCandidate {
                signal_sha256: derive_signal_sha256(&c.lineage_id),
                narrative_summary: c.narrative_summary.clone(),
                own_details: (!c.own_details.is_empty()).then(|| c.own_details.clone()),
            })
            .collect();
        let code_round = if has_code_patch {
            let patch = format!("diff --git a/src.rs b/src.rs\n+// step {step_key}\n");
            let patch_sha = hash(patch.as_bytes());
            Some(CodeRoundInput {
                step_key: step_key.to_string(),
                pre_tree_sha: "0".repeat(40),
                post_tree_sha: "1".repeat(40),
                worktree_side: "none".to_string(),
                worktree_state_sha256: None,
                patch,
                original_patch_sha256: patch_sha,
                redacted_patch_sha256: None,
                exact_replayable: true,
                gap_reasons: Vec::new(),
            })
        } else {
            None
        };
        let input = IngestInput {
            bank_id: bank_id.to_string(),
            bank_epoch_id: bank_epoch_id.to_string(),
            ingest_id: ingest_id.to_string(),
            run_id: run_id.to_string(),
            scope_id: scope_id.to_string(),
            role_tag: "coder".to_string(),
            payload_sha256,
            actor_host: self.host.actor().to_string(),
            actor_host_class: DST_HOST_CLASS.to_string(),
            echo_spans_json: "[]".to_string(),
            echo_spans_truncated: false,
            redactions: BTreeMap::new(),
            gap_reasons: Vec::new(),
            candidates: storage_candidates,
            code_round,
        };

        let store = self.store_ref()?.clone();
        let host = self.host.clone();
        let outcome = self.rt.block_on(async {
            let mut session = store.session().await.map_err(MemoryError::Store)?;
            let res = session
                .ingest_memory_trace(
                    ExtractionPermit::test_only_bypass_kill_switch(),
                    &host,
                    &input,
                )
                .await;
            // Always commit the outer session so savepoint rollback on refusal is
            // proven directly against SQLite durability.
            session.commit().await.map_err(MemoryError::Store)?;
            res
        });
        match outcome {
            Ok(resp) => {
                let status = match resp.status {
                    IngestStatus::Committed => "committed",
                    IngestStatus::NoCandidates => "no_candidates",
                };
                let mut out = OpResponse::ok_with_status(
                    status,
                    Some(resp.bank_epoch_id),
                    resp.records.into_iter().map(|r| r.record_id).collect(),
                    resp.gap_reasons,
                );
                out.replayed = resp.replayed;
                Ok(out)
            }
            Err(err) => map_memory_error(err, &mut self.clock_regressed_count),
        }
    }

    fn apply_source_revoke_mark(&mut self, run_id: &str) -> Result<OpResponse, BackendError> {
        let store = self.store_ref()?.clone();
        let admin = self.admin.clone();
        let now_secs = match store.now() {
            Ok(s) => s,
            Err(Error::ClockRegressed) => {
                self.clock_regressed_count += 1;
                return Ok(OpResponse::err(500, "clock_regressed"));
            }
            Err(other) => return Err(backend_err("store.now", other)),
        };
        let target = TypedObjectRef {
            kind: "artifact".into(),
            id: run_id.to_string(),
        };
        let outcome = self.rt.block_on(LifecycleStore::begin_revoke(
            &admin,
            &store,
            target,
            "dst revoke",
            now_secs,
        ));
        match outcome {
            Ok(_) => Ok(OpResponse::ok(vec![run_id.to_string()], Vec::new())),
            Err(Error::NotFound) => Ok(OpResponse::err(404, "not_found")),
            Err(Error::Conflict(_)) => Ok(OpResponse::err(409, "conflict")),
            Err(Error::ClockRegressed) => {
                self.clock_regressed_count += 1;
                Ok(OpResponse::err(500, "clock_regressed"))
            }
            Err(other) => Err(backend_err("LifecycleStore::begin_revoke", other)),
        }
    }

    fn apply_advance_clock(&mut self, delta_ms: i64) -> Result<OpResponse, BackendError> {
        let cur = self.clock_ms.load(Ordering::SeqCst);
        if delta_ms < 0 {
            let regressed = cur.saturating_add(delta_ms);
            self.clock_ms.store(regressed, Ordering::SeqCst);
            let res = self.store_ref()?.now_millis();
            // Restore floor so subsequent operations keep a clean clock.
            self.clock_ms.store(cur, Ordering::SeqCst);
            return match res {
                Err(Error::ClockRegressed) => {
                    self.clock_regressed_count += 1;
                    Ok(OpResponse::err(500, "clock_regressed"))
                }
                Ok(accepted) => Err(BackendError::new(format!(
                    "injected clock unexpectedly accepted regressed sample {accepted} < {cur}"
                ))),
                Err(other) => Err(backend_err("store.now_millis on negative delta", other)),
            };
        }
        let Some(next) = cur.checked_add(delta_ms) else {
            self.clock_regressed_count += 1;
            return Ok(OpResponse::err(500, "clock_regressed"));
        };
        self.clock_ms.store(next, Ordering::SeqCst);
        match self.store_ref()?.now_millis() {
            Ok(_) => Ok(OpResponse::ok(Vec::new(), Vec::new())),
            Err(Error::ClockRegressed) => {
                self.clock_ms.store(cur, Ordering::SeqCst);
                self.clock_regressed_count += 1;
                Ok(OpResponse::err(500, "clock_regressed"))
            }
            Err(other) => Err(backend_err("store.now_millis", other)),
        }
    }

    fn apply_restart(&mut self) -> Result<OpResponse, BackendError> {
        self.service = None;
        let closed = self.store.take();
        let db_path = self.db_path.clone();
        let clock = make_injected_clock(self.clock_ms.clone());
        let limits = self.limits;
        let host = self.host.clone();
        let (store, service) = self.rt.block_on(async move {
            if let Some(store) = closed {
                store.close().await;
            }
            let reopened = Store::open_with_seams(&db_path, clock, limits)
                .await
                .map_err(|e| backend_err("reopen_with_seams", e))?;
            let service = HostService::new(reopened.clone(), host)
                .map_err(|e| backend_err("HostService::new after restart", e))?;
            Ok::<_, BackendError>((reopened, service))
        })?;
        self.store = Some(store);
        self.service = Some(service);
        Ok(OpResponse::ok(Vec::new(), Vec::new()))
    }
}

impl Drop for RealSqliteBackend {
    fn drop(&mut self) {
        self.service = None;
        if let Some(store) = self.store.take() {
            self.rt.block_on(store.close());
        }
    }
}

impl DstBackend for RealSqliteBackend {
    fn apply(&mut self, op: &A1Operation) -> Result<OpResponse, BackendError> {
        match op {
            A1Operation::CreateRun { run_id } => self.apply_create_run(run_id),
            A1Operation::BankCreate {
                repo_id,
                bank_label,
            } => self.apply_bank_create(repo_id, bank_label),
            A1Operation::BankConfigure {
                bank_id,
                allow_host_scope_promotion,
                extraction_enabled,
            } => {
                self.apply_bank_configure(bank_id, *allow_host_scope_promotion, *extraction_enabled)
            }
            A1Operation::BankArchive { bank_id } => self.apply_bank_archive(bank_id),
            A1Operation::SeedHumanRecord {
                bank_id,
                scope_id,
                lineage_id,
                summary,
                details,
            } => self.apply_seed_human_record(bank_id, scope_id, lineage_id, summary, details),
            A1Operation::IngestTrace {
                bank_id,
                bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                has_code_patch,
                step_key,
            } => self.apply_ingest_trace(
                bank_id,
                bank_epoch_id,
                ingest_id,
                run_id,
                scope_id,
                candidates,
                *has_code_patch,
                step_key,
            ),
            A1Operation::SourceRevokeMark { run_id } => self.apply_source_revoke_mark(run_id),
            A1Operation::AdvanceClock { delta_ms } => self.apply_advance_clock(*delta_ms),
            A1Operation::RestartProcess => self.apply_restart(),
            // Fail closed for the three a1 operations not yet wired on trunk.
            A1Operation::SourceRevokeCleanupPage { .. } => Err(BackendError::new(
                "memory_record revocation cleanup is not yet wired on trunk",
            )),
            A1Operation::RecordsArchive { .. } => Err(BackendError::new(
                "memory.records.archive is not yet wired on trunk",
            )),
            A1Operation::CleanupRun { .. } => Err(BackendError::new(
                "memory.cleanup.run is not yet wired on trunk",
            )),
        }
    }

    fn export_state(&self) -> Result<CanonicalStateSnapshot, BackendError> {
        let now_ms = self.clock_ms.load(Ordering::SeqCst);
        let db_path = self.db_path.clone();

        self.rt.block_on(async move {
            let opts = SqliteConnectOptions::new()
                .filename(&db_path)
                .read_only(true);
            let mut conn = SqliteConnection::connect_with(&opts)
                .await
                .map_err(|e| backend_err("connect sqlite export_state", e))?;

            let revoke_watermark_seq: i64 = sqlx::query_scalar(
                "SELECT COALESCE((SELECT seq FROM revoke_watermark WHERE namespace=?), 0)",
            )
            .bind(DST_NAMESPACE)
            .fetch_one(&mut conn)
            .await
            .map_err(|e| backend_err("export revoke_watermark", e))?;

            // Tombstones for artifact sources (service runs).
            let tombstones: BTreeSet<String> = sqlx::query_scalar(
                "SELECT id FROM objects
                 WHERE namespace=? AND kind='tombstone'
                   AND json_extract(body, '$.source_kind') = 'artifact'",
            )
            .bind(DST_NAMESPACE)
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export tombstones", e))?
            .into_iter()
            .collect();

            let job_rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT source_id, state FROM revoke_cleanup_jobs
                 WHERE namespace=? AND source_kind='artifact'",
            )
            .bind(DST_NAMESPACE)
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export revoke_cleanup_jobs", e))?;
            let mut unfinished_cleanup: BTreeSet<String> = BTreeSet::new();
            let mut complete_cleanup: BTreeSet<String> = BTreeSet::new();
            for (src_id, state) in job_rows {
                if state == "complete" {
                    complete_cleanup.insert(src_id);
                } else {
                    unfinished_cleanup.insert(src_id);
                }
            }

            // Service runs (present form or archived form).
            let run_rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT id, body FROM objects
                 WHERE namespace=? AND kind='artifact'
                   AND (
                     json_extract(body, '$.source') = 'trusted_host_snapshot'
                     OR json_extract(body, '$.schema_version') = 'rsia.service_run_archive.v1'
                   )
                 ORDER BY id",
            )
            .bind(DST_NAMESPACE)
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export service runs", e))?;

            let mut runs = BTreeMap::new();
            for (run_id, raw_body) in run_rows {
                let body: Value = serde_json::from_str(&raw_body)
                    .map_err(|e| backend_err("parse run body", e))?;
                let created_at_secs = body
                    .get("created_at")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| BackendError::new("service run missing created_at"))?;
                let archived = body.get("schema_version").and_then(Value::as_str)
                    == Some("rsia.service_run_archive.v1");
                let revoked = tombstones.contains(&run_id);
                let has_unfinished = unfinished_cleanup.contains(&run_id);
                let cleanup_complete = !has_unfinished && complete_cleanup.contains(&run_id);
                runs.insert(
                    run_id.clone(),
                    RunEntry {
                        run_id,
                        created_at_ms: created_at_secs.saturating_mul(1_000),
                        archived,
                        revoked,
                        has_unfinished_revocation_cleanup: has_unfinished,
                        cleanup_complete,
                    },
                );
            }

            // Banks.
            let bank_rows = sqlx::query(
                "SELECT bank_id, repo_id, bank_label, bank_epoch_id, state,
                        allow_host_scope_promotion, extraction_enabled,
                        current_seq, record_count, active_count, session_active_count,
                        created_at_ms, updated_at_ms
                 FROM memory_banks WHERE namespace=? ORDER BY bank_id",
            )
            .bind(DST_NAMESPACE)
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export memory_banks", e))?;

            let mut banks = BTreeMap::new();
            let mut diff_events: BTreeMap<String, Vec<DiffEvent>> = BTreeMap::new();
            for row in bank_rows {
                let bank_id: String = row
                    .try_get("bank_id")
                    .map_err(|e| backend_err("bank_id", e))?;
                let state_str: String = row
                    .try_get("state")
                    .map_err(|e| backend_err("bank state", e))?;
                let state = match state_str.as_str() {
                    "active" => BankState::Active,
                    "archived" => BankState::Archived,
                    other => {
                        return Err(BackendError::new(format!("unknown bank state: {other}")));
                    }
                };
                let bank = MemoryBank {
                    bank_id: bank_id.clone(),
                    repo_id: row
                        .try_get("repo_id")
                        .map_err(|e| backend_err("repo_id", e))?,
                    bank_label: row
                        .try_get("bank_label")
                        .map_err(|e| backend_err("bank_label", e))?,
                    bank_epoch_id: row
                        .try_get("bank_epoch_id")
                        .map_err(|e| backend_err("bank_epoch_id", e))?,
                    state,
                    allow_host_scope_promotion: row
                        .try_get::<bool, _>("allow_host_scope_promotion")
                        .map_err(|e| backend_err("allow_host_scope_promotion", e))?,
                    extraction_enabled: row
                        .try_get::<bool, _>("extraction_enabled")
                        .map_err(|e| backend_err("extraction_enabled", e))?,
                    current_seq: row
                        .try_get::<i64, _>("current_seq")
                        .map_err(|e| backend_err("current_seq", e))?
                        as u64,
                    record_count: row
                        .try_get::<i64, _>("record_count")
                        .map_err(|e| backend_err("record_count", e))?
                        as usize,
                    active_count: row
                        .try_get::<i64, _>("active_count")
                        .map_err(|e| backend_err("active_count", e))?
                        as usize,
                    session_active_count: row
                        .try_get::<i64, _>("session_active_count")
                        .map_err(|e| backend_err("session_active_count", e))?
                        as usize,
                    created_at_ms: row
                        .try_get("created_at_ms")
                        .map_err(|e| backend_err("created_at_ms", e))?,
                    updated_at_ms: row
                        .try_get("updated_at_ms")
                        .map_err(|e| backend_err("updated_at_ms", e))?,
                };
                banks.insert(bank_id.clone(), bank);
                diff_events.insert(bank_id, Vec::new());
            }

            // Code rounds attached to records (record_id -> (thread_id, round_seq)).
            let round_attach_rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT record_id, thread_id, round_seq FROM code_rounds
                 WHERE record_id IS NOT NULL ORDER BY round_seq",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export code_rounds record attachment", e))?;
            let mut round_by_record: BTreeMap<String, (String, u64)> = BTreeMap::new();
            for (rec_id, thr_id, rseq) in round_attach_rows {
                round_by_record
                    .entry(rec_id)
                    .or_insert((thr_id, rseq as u64));
            }

            // Records.
            let rec_rows = sqlx::query(
                "SELECT record_id, bank_id, lineage_id, scope_id, run_id, origin, state,
                        parent_record_id, narrative_summary, own_details,
                        inherited_details_block, commit_seq, ended_seq, created_at_ms
                 FROM memory_records ORDER BY record_id",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export memory_records", e))?;

            let mut records = BTreeMap::new();
            for row in rec_rows {
                let record_id: String = row
                    .try_get("record_id")
                    .map_err(|e| backend_err("record_id", e))?;
                let origin_str: String = row
                    .try_get("origin")
                    .map_err(|e| backend_err("origin", e))?;
                let origin = match origin_str.as_str() {
                    "extracted" => RecordOrigin::Extracted,
                    "human" => RecordOrigin::Human,
                    other => {
                        return Err(BackendError::new(format!("unknown record origin: {other}")));
                    }
                };
                let state_str: String = row
                    .try_get("state")
                    .map_err(|e| backend_err("record state", e))?;
                let state = match state_str.as_str() {
                    "active" => RecordState::Active,
                    "superseded" => RecordState::Superseded,
                    "archived" => RecordState::Archived,
                    "revoked" => RecordState::Redacted,
                    other => {
                        return Err(BackendError::new(format!("unknown record state: {other}")));
                    }
                };
                let attached = round_by_record.get(&record_id);
                let rec = MemoryRecord {
                    record_id: record_id.clone(),
                    bank_id: row
                        .try_get("bank_id")
                        .map_err(|e| backend_err("rec bank_id", e))?,
                    lineage_id: row
                        .try_get("lineage_id")
                        .map_err(|e| backend_err("rec lineage_id", e))?,
                    scope_id: row
                        .try_get("scope_id")
                        .map_err(|e| backend_err("rec scope_id", e))?,
                    run_id: row
                        .try_get("run_id")
                        .map_err(|e| backend_err("rec run_id", e))?,
                    origin,
                    state,
                    parent_record_id: row
                        .try_get("parent_record_id")
                        .map_err(|e| backend_err("parent_record_id", e))?,
                    narrative_summary: row
                        .try_get::<Option<String>, _>("narrative_summary")
                        .map_err(|e| backend_err("narrative_summary", e))?
                        .unwrap_or_default(),
                    own_details: row
                        .try_get::<Option<String>, _>("own_details")
                        .map_err(|e| backend_err("own_details", e))?
                        .unwrap_or_default(),
                    inherited_details_block: row
                        .try_get("inherited_details_block")
                        .map_err(|e| backend_err("inherited_details_block", e))?,
                    thread_id: attached.map(|(t, _)| t.clone()),
                    round_seq: attached.map(|(_, s)| *s),
                    commit_seq: row
                        .try_get::<i64, _>("commit_seq")
                        .map_err(|e| backend_err("commit_seq", e))?
                        as u64,
                    ended_seq: row
                        .try_get::<Option<i64>, _>("ended_seq")
                        .map_err(|e| backend_err("ended_seq", e))?
                        .map(|v| v as u64),
                    created_at_ms: row
                        .try_get("created_at_ms")
                        .map_err(|e| backend_err("rec created_at_ms", e))?,
                };
                records.insert(record_id, rec);
            }

            // Diff events.
            let ev_rows = sqlx::query(
                "SELECT bank_id, commit_seq, op, record_id, occurred_at_ms
                 FROM memory_diff_events ORDER BY bank_id, commit_seq",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export memory_diff_events", e))?;
            for row in ev_rows {
                let bank_id: String = row
                    .try_get("bank_id")
                    .map_err(|e| backend_err("ev bank_id", e))?;
                let op_str: String = row.try_get("op").map_err(|e| backend_err("ev op", e))?;
                let kind = match op_str.as_str() {
                    "add" => EventKind::Add,
                    "update" => EventKind::Update,
                    "archive" => EventKind::Archive,
                    "cleanup" => EventKind::Cleanup,
                    "revoke" => EventKind::Revoke,
                    "correct" => EventKind::Correct,
                    other => {
                        return Err(BackendError::new(format!(
                            "unexpected diff event op in a1_trunk: {other}"
                        )));
                    }
                };
                diff_events
                    .entry(bank_id.clone())
                    .or_default()
                    .push(DiffEvent {
                        bank_id,
                        commit_seq: row
                            .try_get::<i64, _>("commit_seq")
                            .map_err(|e| backend_err("ev commit_seq", e))?
                            as u64,
                        record_id: row
                            .try_get("record_id")
                            .map_err(|e| backend_err("ev record_id", e))?,
                        kind,
                        occurred_at_ms: row
                            .try_get("occurred_at_ms")
                            .map_err(|e| backend_err("ev occurred_at_ms", e))?,
                    });
            }

            // Stored ingests.
            let ing_rows = sqlx::query(
                "SELECT bank_id, bank_epoch_id, ingest_id, payload_sha256, run_id,
                        status, first_response_json
                 FROM memory_ingests ORDER BY bank_id, bank_epoch_id, ingest_id",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export memory_ingests", e))?;
            let mut ingests = BTreeMap::new();
            for row in ing_rows {
                let bank_id: String = row
                    .try_get("bank_id")
                    .map_err(|e| backend_err("ing bank_id", e))?;
                let bank_epoch_id: String = row
                    .try_get("bank_epoch_id")
                    .map_err(|e| backend_err("ing bank_epoch_id", e))?;
                let ingest_id: String = row
                    .try_get("ingest_id")
                    .map_err(|e| backend_err("ing ingest_id", e))?;
                let first_json: String = row
                    .try_get("first_response_json")
                    .map_err(|e| backend_err("ing first_response_json", e))?;
                let first_resp: IngestResponse = serde_json::from_str(&first_json)
                    .map_err(|e| backend_err("parse first_response_json", e))?;
                let key = format!("{bank_id}\u{001f}{bank_epoch_id}\u{001f}{ingest_id}");
                ingests.insert(
                    key,
                    StoredIngest {
                        bank_id,
                        bank_epoch_id,
                        ingest_id,
                        payload_fingerprint: row
                            .try_get("payload_sha256")
                            .map_err(|e| backend_err("ing payload_sha256", e))?,
                        run_id: row
                            .try_get("run_id")
                            .map_err(|e| backend_err("ing run_id", e))?,
                        status: row
                            .try_get("status")
                            .map_err(|e| backend_err("ing status", e))?,
                        created_ids: first_resp
                            .records
                            .into_iter()
                            .map(|r| r.record_id)
                            .collect(),
                        skip_codes: first_resp.gap_reasons,
                        redacted: false,
                    },
                );
            }

            // Prepare idempotency rows.
            let idem_rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT subject_id, response, redacted FROM idempotency
                 WHERE namespace=? AND operation='service.prepare' ORDER BY subject_id",
            )
            .bind(DST_NAMESPACE)
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export service.prepare idempotency", e))?;
            let mut idempotency_rows = BTreeMap::new();
            for (subject_id, response, redacted_int) in idem_rows {
                let redacted = redacted_int != 0;
                let cached_response_body = if redacted && response == "{}" {
                    None
                } else {
                    Some(response)
                };
                let key = format!("prepare:{subject_id}");
                idempotency_rows.insert(
                    key.clone(),
                    IdempotencyRow {
                        key,
                        subject_id,
                        cached_response_body,
                        redacted,
                    },
                );
            }

            // Code threads & rounds per bank.
            let thread_rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT bank_id, thread_id FROM code_threads ORDER BY bank_id, thread_id",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export code_threads", e))?;
            let mut code_threads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (bid, tid) in thread_rows {
                code_threads.entry(bid).or_default().insert(tid);
            }

            let round_count_rows: Vec<(String, i64)> = sqlx::query_as(
                "SELECT bank_id, COUNT(*) FROM code_rounds GROUP BY bank_id ORDER BY bank_id",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| backend_err("export code_rounds counts", e))?;
            let mut code_rounds: BTreeMap<String, usize> = BTreeMap::new();
            for (bid, cnt) in round_count_rows {
                code_rounds.insert(bid, cnt as usize);
            }

            conn.close()
                .await
                .map_err(|e| backend_err("close sqlite export_state", e))?;

            Ok(CanonicalStateSnapshot {
                now_ms,
                revoke_watermark_seq: revoke_watermark_seq as u64,
                runs,
                banks,
                records,
                diff_events,
                ingests,
                idempotency_rows,
                code_threads,
                code_rounds,
            })
        })
    }

    fn clock_regressed_errors(&self) -> usize {
        self.clock_regressed_count
    }
}
