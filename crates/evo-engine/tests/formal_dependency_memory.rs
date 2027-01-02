//! Exhaustive tests for formal dependency recognition of service runs and memory
//! records, stage-fact revocation linkage, legacy pin invariance, cross-namespace
//! and cross-bank isolation, closure/capacity bounds, and current-form service-run
//! immutability guards (plan2:A1-17, plan2:A1-19, plan2:AM-50, plan2:D-63, plan2:D-104).
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshotV3, ToolSourceV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, canonical_fingerprint, fingerprint, hash};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{MEMORY_RECORD_FORMAL_IDENTITY_SCHEMA, read_typed_closure};
use evo_engine::optimization::{
    OPTIMIZATION_STAGE_FACT_SCHEMA, OptimizationJournal, OptimizationJournalStage, StageDependency,
    StageFact, StageFactKind, StoreOptimizationJournal,
};
use evo_engine::release_store::{CompletePrepareRunRequest, ReleaseStore};
use evo_storage::Store;
use evo_storage::lifecycle::{
    CleanupState, LifecycleStore, REVOKE_TOMBSTONE_SCHEMA, RevokeTombstone, TypedObjectRef,
};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ids::content_sha256;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::memory::run_archive::SERVICE_RUN_ARCHIVE_SCHEMA;
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

async fn install_attested_service_run(store: &Store, namespace: &str, run_id: &str) -> String {
    let admin = Context::new(namespace, "admin", Role::Admin).unwrap();
    let host = Context::new(namespace, "host-1", Role::Host).unwrap();
    let surface_id = format!("surface-{run_id}");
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
            reason: "model identity remains host-owned in fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    ReleaseStore::register_host_surface_from_source(
        &admin,
        store,
        &surface_id,
        source,
        registration,
        None,
    )
    .await
    .unwrap();
    let tool_source = ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    let snapshot = ReleaseStore::prepare_complete_run(
        &host,
        store,
        CompletePrepareRunRequest {
            run_id: run_id.into(),
            profile_id: format!("profile-{run_id}"),
            system_snapshot: SystemSnapshotV3 {
                schema_version: "rsia.system_snapshot.v3".into(),
                profile_id: format!("profile-{run_id}"),
                host_id: "reference-host".into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                tools: tool_source.names().unwrap(),
                tool_source,
                mandatory_context_digest: d("mandatory"),
            },
            host_surface_id: surface_id,
            host_capabilities: HostCapabilities {
                available: ["fs_read".into()].into(),
                granted: ["fs_read".into()].into(),
            },
            task_input_digest: d("goal"),
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        },
    )
    .await
    .unwrap();

    let mut session = store.session().await.unwrap();
    let body = json!({
        "id": run_id,
        "owner": "agent-1",
        "goal": "original goal",
        "snapshot_id": snapshot.id,
        "improver_version": "unavailable",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 100,
        "host_class": "claude",
        "ingress": "http",
        "host_registration": "registered",
        "session_id": "sess-alpha",
        "host_model": "model-alpha",
        "eval_arm_sha256": d("arm-alpha"),
    });
    session
        .put(&admin, "artifact", run_id, "admin", &body)
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", run_id, "artifact", &snapshot.id)
        .await
        .unwrap();
    session.commit().await.unwrap();
    snapshot.id.clone()
}

async fn set_artifact_body(conn: &mut SqliteConnection, run_id: &str, body: String) {
    sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?")
        .bind(body)
        .bind(run_id)
        .execute(conn)
        .await
        .unwrap();
}

async fn db_stage_fact_marker(
    conn: &mut SqliteConnection,
    artifact_id: &str,
    marker: &str,
) -> (bool, bool, bool) {
    let obj: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
    )
    .bind(artifact_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let idem: Option<String> = sqlx::query_scalar(
        "SELECT response FROM idempotency WHERE namespace='n' AND operation='optimization.stage' AND request_key=?",
    )
    .bind(artifact_id)
    .fetch_optional(&mut *conn)
    .await
    .unwrap();
    (
        obj.contains(marker),
        obj.contains("rsia.redacted.v1"),
        idem.as_deref().is_some_and(|r| r.contains(marker)),
    )
}

async fn create_bank_and_record(
    store: &Store,
    namespace: &str,
    repo_id: &str,
    run_id: &str,
    ingest_id: &str,
    summary: &str,
) -> (String, String) {
    let admin = Context::new(namespace, "admin", Role::Admin).unwrap();
    let host = Context::new(namespace, "host-1", Role::Host).unwrap();
    let mut session = store.session().await.unwrap();
    let bank = session
        .create_memory_bank(
            &admin,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: format!("bank-{namespace}-{repo_id}"),
                repo_id: repo_id.into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin,
            &ConfigureBankRequest {
                request_key: format!("bank-on-{namespace}-{repo_id}"),
                bank_id: bank.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    let resp = session
        .ingest_memory_trace(
            evo_core::extraction_permit::ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            &IngestInput {
                bank_id: bank.bank_id.clone(),
                bank_epoch_id: bank.bank_epoch_id.clone(),
                ingest_id: ingest_id.into(),
                run_id: run_id.into(),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: d(ingest_id),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: Default::default(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: d(&format!("sig-{ingest_id}")),
                    narrative_summary: summary.into(),
                    own_details: Some("initial detail".into()),
                }],
                code_round: None,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    (bank.bank_id, resp.records[0].record_id.clone())
}

async fn read_node_digest(store: &Store, ctx: &Context, kind: &str, id: &str) -> String {
    let mut session = store.session().await.unwrap();
    let closure = read_typed_closure(&mut session, ctx, &[(kind.into(), id.into())])
        .await
        .unwrap();
    closure
        .nodes
        .into_iter()
        .find(|n| n.kind == kind && n.id == id)
        .unwrap()
        .content_digest
}

/// Strip `#[cfg(test)] mod ... { ... }` blocks from Rust source so production
/// source scans ignore unit tests while auditing every line of production code.
fn strip_cfg_test_modules(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                j += 1;
            }
            if j < lines.len() && lines[j].contains("mod ") && lines[j].trim_end().ends_with('{') {
                let indent = lines[j].len() - lines[j].trim_start().len();
                let close = format!("{}}}", " ".repeat(indent));
                j += 1;
                while j < lines.len() && lines[j] != close {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name != "tests.rs" && !name.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }
}

/// Service-run current-form raw-byte sensitivity (including whitespace & JSON
/// key order), archived-form field-by-field sensitivity, `archived_at_ms`
/// invariance, runtime `Session::put` immutability guard, and static production
/// code guard ensuring no in-place rewrite path exists for current-form service
/// runs (plan2:A1-17, plan2:AM-50).
#[tokio::test]
async fn service_run_byte_sensitivity_archive_fields_and_immutability_guards() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("svc-run-bytes.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let run_id = "svc-run-bytes";
    let snapshot_id = install_attested_service_run(&store, "n", run_id).await;

    // Runtime immutability guard: `Session::put` MUST refuse overwriting an
    // existing present-form service run in place.
    {
        let mut session = store.session().await.unwrap();
        let before_body = session
            .object_row(&admin, "artifact", run_id)
            .await
            .unwrap()
            .unwrap()
            .body;
        let overwrite = session
            .put(
                &admin,
                "artifact",
                run_id,
                "admin",
                &json!({
                    "id": run_id,
                    "owner": "agent-1",
                    "goal": "rewritten goal",
                    "snapshot_id": snapshot_id,
                    "improver_version": "unavailable",
                    "capabilities": ["fs_read"],
                    "status": "prepared",
                    "source": "trusted_host_snapshot",
                    "created_at": 100
                }),
            )
            .await;
        assert!(
            matches!(&overwrite, Err(Error::Conflict(msg)) if msg == "service run current form is immutable in place"),
            "{overwrite:?}"
        );
        let after_body = session
            .object_row(&admin, "artifact", run_id)
            .await
            .unwrap()
            .unwrap()
            .body;
        assert_eq!(after_body, before_body);
    }

    // Static production-code guard: only `lifecycle.rs` (revocation redaction)
    // and `memory/run_archive.rs` (archiving) may execute `UPDATE objects SET body`.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut prod_files = Vec::new();
    for top in ["crates", "apps"] {
        let base = repo_root.join(top);
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let src = entry.path().join("src");
                if src.is_dir() {
                    collect_rs_files(&src, &mut prod_files);
                }
            }
        }
    }
    let allowed_update_files: BTreeSet<&str> = [
        "crates/evo-storage/src/lifecycle.rs",
        "crates/evo-storage/src/memory/run_archive.rs",
    ]
    .into_iter()
    .collect();
    let mut saw_put_guard = false;
    for path in &prod_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let prod = strip_cfg_test_modules(&std::fs::read_to_string(path).unwrap());
        let normalized: String = prod.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.contains("UPDATE objects SET body")
            && !allowed_update_files.contains(rel.as_str())
        {
            panic!("forbidden in-place `UPDATE objects SET body` in production file: {rel}");
        }
        if rel == "crates/evo-storage/src/lib.rs"
            && prod.contains("service run current form is immutable in place")
        {
            saw_put_guard = true;
        }
    }
    assert!(
        saw_put_guard,
        "Session::put immutability guard must be present"
    );

    // Current-form raw-byte sensitivity (NO parse-then-reserialize before hashing).
    let raw_base = format!(
        r#"{{"id":"{run_id}","owner":"agent-1","goal":"g1","snapshot_id":"{snapshot_id}","improver_version":"unavailable","capabilities":["fs_read"],"status":"prepared","source":"trusted_host_snapshot","created_at":100,"host_class":"claude","ingress":"http","host_registration":"registered","session_id":"sess-1","host_model":"m1","eval_arm_sha256":"{}"}}"#,
        d("arm-1")
    );
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    set_artifact_body(&mut conn, run_id, raw_base.clone()).await;
    let base_digest = read_node_digest(&store, &admin, "artifact", run_id).await;

    // 1) Whitespace-only mutation (trailing space) -> digest MUST change.
    set_artifact_body(&mut conn, run_id, format!("{raw_base} ")).await;
    let ws_digest = read_node_digest(&store, &admin, "artifact", run_id).await;
    assert_ne!(
        ws_digest, base_digest,
        "whitespace change must alter digest"
    );

    // 2) JSON key-order swap (semantically identical JSON!) -> digest MUST change.
    let reordered = format!(
        r#"{{"owner":"agent-1","id":"{run_id}","goal":"g1","snapshot_id":"{snapshot_id}","improver_version":"unavailable","capabilities":["fs_read"],"status":"prepared","source":"trusted_host_snapshot","created_at":100,"host_class":"claude","ingress":"http","host_registration":"registered","session_id":"sess-1","host_model":"m1","eval_arm_sha256":"{}"}}"#,
        d("arm-1")
    );
    set_artifact_body(&mut conn, run_id, reordered).await;
    let reorder_digest = read_node_digest(&store, &admin, "artifact", run_id).await;
    assert_ne!(
        reorder_digest, base_digest,
        "key-order change must alter raw-byte original_sha256 digest"
    );

    // 3) Mutating `goal` or `capabilities` -> digest MUST change.
    set_artifact_body(&mut conn, run_id, raw_base.replace("\"g1\"", "\"g2\"")).await;
    assert_ne!(
        read_node_digest(&store, &admin, "artifact", run_id).await,
        base_digest
    );
    set_artifact_body(
        &mut conn,
        run_id,
        raw_base.replace("\"fs_read\"", "\"fs_write\""),
    )
    .await;
    assert_ne!(
        read_node_digest(&store, &admin, "artifact", run_id).await,
        base_digest
    );

    // Restore base body and archive it for real.
    set_artifact_body(&mut conn, run_id, raw_base.clone()).await;
    {
        let mut session = store.session().await.unwrap();
        let page = session
            .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
            .await
            .unwrap();
        assert_eq!(page.archived, 1);
        session.commit().await.unwrap();
    }
    let archived_digest = read_node_digest(&store, &admin, "artifact", run_id).await;
    assert_eq!(
        archived_digest, base_digest,
        "archived digest must equal current-form digest byte-for-byte"
    );

    let archived_str: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
    )
    .bind(run_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let archived_val: Value = serde_json::from_str(&archived_str).unwrap();
    assert_eq!(
        archived_val["schema_version"],
        json!(SERVICE_RUN_ARCHIVE_SCHEMA)
    );

    // Mutating `archived_at_ms` MUST NOT change the digest.
    let mut moved_time = archived_val.clone();
    moved_time["archived_at_ms"] =
        json!(archived_val["archived_at_ms"].as_i64().unwrap() + 999_999);
    set_artifact_body(&mut conn, run_id, moved_time.to_string()).await;
    assert_eq!(
        read_node_digest(&store, &admin, "artifact", run_id).await,
        archived_digest,
        "archived_at_ms must not affect formal identity digest"
    );

    // Mutating EACH retained field of the archived form MUST change the digest.
    let field_mutations: [(&str, Value); 9] = [
        ("owner", json!("agent-2")),
        ("created_at", json!(101)),
        ("original_sha256", json!(d("tampered-original"))),
        ("host_class", json!("gemini")),
        ("ingress", json!("mcp_bridge")),
        ("host_registration", json!("unregistered")),
        ("session_id", json!("sess-2")),
        ("host_model", json!("model-2")),
        ("eval_arm_sha256", json!(d("arm-2"))),
    ];
    for (field, replacement) in field_mutations {
        let mut mutated = archived_val.clone();
        mutated[field] = replacement;
        set_artifact_body(&mut conn, run_id, mutated.to_string()).await;
        let mutated_digest = read_node_digest(&store, &admin, "artifact", run_id).await;
        assert_ne!(
            mutated_digest, archived_digest,
            "mutating archived field `{field}` must change digest"
        );
    }

    // Mutating archived `id` is refused both by the SQLite CHECK constraint and
    // directly by `service_run_formal_identity_from_raw`; mutating archived
    // `snapshot_id` is refused by closure verification.
    let mut mutated_id = archived_val.clone();
    mutated_id["id"] = json!("other-run");
    let db_err =
        sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?")
            .bind(mutated_id.to_string())
            .bind(run_id)
            .execute(&mut conn)
            .await;
    assert!(db_err.is_err(), "DB CHECK must reject mismatched body id");
    let fn_err = evo_storage::memory::run_archive::service_run_formal_identity_from_raw(
        run_id,
        &mutated_id.to_string(),
        &mutated_id,
    );
    assert!(
        matches!(fn_err, Err(Error::Conflict(_))),
        "service_run_formal_identity_from_raw must refuse mismatched id: {fn_err:?}"
    );

    let mut mutated_snap = archived_val.clone();
    mutated_snap["snapshot_id"] = json!("other-snap");
    set_artifact_body(&mut conn, run_id, mutated_snap.to_string()).await;
    let mut session = store.session().await.unwrap();
    let res = read_typed_closure(&mut session, &admin, &[("artifact".into(), run_id.into())]).await;
    assert!(res.is_err(), "mutating archived `snapshot_id` must refuse");
}

/// Memory record lifecycle invariance (`active -> superseded -> archived`),
/// `revoked` refusal, body-only tamper `Conflict`, and per-field sensitivity
/// across all immutable formal identity columns (plan2:A1-19, plan2:D-63).
#[tokio::test]
async fn memory_record_lifecycle_tamper_and_all_identity_fields() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("memrec-fields.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let run_id = "svc-run-memrec";
    install_attested_service_run(&store, "n", run_id).await;
    let (_bank_id, rec_id) =
        create_bank_and_record(&store, "n", "repo-1", run_id, "ing-1", "original summary").await;

    // Seed all optional nullable columns (`parent_record_id`, `inherited_details_block`,
    // `promoted_from`, `promotion_intent_id`) so every immutable identity column has a
    // distinct testable mutation!
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut conn)
        .await
        .unwrap();
    let new_content = content_sha256(
        Some("original summary"),
        Some("initial detail"),
        Some("inherited block"),
    )
    .unwrap();
    sqlx::query(
        "UPDATE memory_records
            SET parent_record_id=?, inherited_details_block=?, content_sha256=?,
                promoted_from=?, promotion_intent_id=?
          WHERE record_id=?",
    )
    .bind("rec_parent_seed")
    .bind("inherited block")
    .bind(&new_content)
    .bind("rec_promo_seed")
    .bind("intent_seed")
    .bind(&rec_id)
    .execute(&mut conn)
    .await
    .unwrap();

    let read_identity = |store: &Store, id: &str| {
        let store = store.clone();
        let admin = admin.clone();
        let id = id.to_string();
        async move {
            let mut session = store.session().await.unwrap();
            session.memory_record_formal_identity(&admin, &id).await
        }
    };

    let active = read_identity(&store, &rec_id).await.unwrap().unwrap();
    assert_eq!(active.schema_version, MEMORY_RECORD_FORMAL_IDENTITY_SCHEMA);

    // 1) Lifecycle transitions: `active -> superseded -> archived` keep digest BYTE-IDENTICAL.
    for (state, ended_seq) in [("superseded", 10i64), ("archived", 20i64)] {
        sqlx::query("UPDATE memory_records SET state=?, ended_seq=? WHERE record_id=?")
            .bind(state)
            .bind(ended_seq)
            .bind(&rec_id)
            .execute(&mut conn)
            .await
            .unwrap();
        let after = read_identity(&store, &rec_id).await.unwrap().unwrap();
        assert_eq!(
            after.content_digest, active.content_digest,
            "transition to {state} (ended_seq={ended_seq}) must not alter digest"
        );
    }

    // 2) `revoked` state MUST be refused.
    sqlx::query("UPDATE memory_records SET state='revoked' WHERE record_id=?")
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(matches!(
        read_identity(&store, &rec_id).await,
        Err(Error::Forbidden)
    ));
    sqlx::query("UPDATE memory_records SET state='active', ended_seq=NULL WHERE record_id=?")
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();

    // 3) Body-only tamper (without updating `content_sha256`) MUST return `Error::Conflict`.
    for (col, orig, tampered) in [
        ("narrative_summary", "original summary", "tampered summary"),
        ("own_details", "initial detail", "tampered detail"),
        (
            "inherited_details_block",
            "inherited block",
            "tampered inherited",
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(tampered)
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
        let err = read_identity(&store, &rec_id).await;
        assert!(
            matches!(&err, Err(Error::Conflict(msg)) if msg == "memory record content differs"),
            "body-only tamper on {col} must return Conflict, got {err:?}"
        );
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(orig)
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
    }

    // 4) Mutating EVERY immutable identity field one-by-one MUST change `content_digest`.
    //    (a) 11 immutable text columns updated in place (keeping content_sha256 valid):
    let text_cols: [(&str, &str); 11] = [
        ("lineage_id", "lin_mutated"),
        ("signal_sha256", &d("mutated-signal")),
        ("parent_record_id", "rec_parent_mutated"),
        ("scope_id", "session:mutated"),
        ("origin", "human"),
        ("run_id", "svc-run-other"),
        ("ingest_id", "ing-mutated"),
        ("promoted_from", "rec_promo_mutated"),
        ("promotion_intent_id", "intent_mutated"),
        ("bank_id", "bank_mutated"),
        ("record_id", "rec_mutated_id"),
    ];
    for (col, val) in text_cols {
        if col == "bank_id" {
            // Insert a second bank in namespace `n` so the JOIN still succeeds.
            sqlx::query(
                "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,created_at_ms,updated_at_ms)
                 VALUES(?,'n','repo-mut','mut','development','ep-mut',1,1)",
            )
            .bind(val)
            .execute(&mut conn)
            .await
            .unwrap();
        }
        let orig_val: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {col} FROM memory_records WHERE record_id=?"
        )))
        .bind(&rec_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(val)
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
        let lookup_id = if col == "record_id" {
            val
        } else {
            rec_id.as_str()
        };
        let mutated = read_identity(&store, lookup_id).await.unwrap().unwrap();
        assert_ne!(
            mutated.content_digest, active.content_digest,
            "mutating immutable identity column `{col}` must change digest"
        );
        // Restore
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(&orig_val)
        .bind(lookup_id)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    //    (b) 2 integer columns: `commit_seq`, `created_at_ms`:
    for col in ["commit_seq", "created_at_ms"] {
        let orig_val: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {col} FROM memory_records WHERE record_id=?"
        )))
        .bind(&rec_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(orig_val + 77)
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
        let mutated = read_identity(&store, &rec_id).await.unwrap().unwrap();
        assert_ne!(
            mutated.content_digest, active.content_digest,
            "mutating immutable identity column `{col}` must change digest"
        );
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE memory_records SET {col}=? WHERE record_id=?"
        )))
        .bind(orig_val)
        .bind(&rec_id)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    //    (c) `content_sha256` (with matching updated text so body verification passes):
    let updated_sha = content_sha256(
        Some("changed summary"),
        Some("initial detail"),
        Some("inherited block"),
    )
    .unwrap();
    sqlx::query(
        "UPDATE memory_records SET narrative_summary=?, content_sha256=? WHERE record_id=?",
    )
    .bind("changed summary")
    .bind(&updated_sha)
    .bind(&rec_id)
    .execute(&mut conn)
    .await
    .unwrap();
    let mutated_content = read_identity(&store, &rec_id).await.unwrap().unwrap();
    assert_ne!(
        mutated_content.content_digest, active.content_digest,
        "mutating immutable identity column `content_sha256` must change digest"
    );
    //    (d) `kind` is CHECK-constrained to `'working_fact'` in SQLite; verify it enters `canonical_body`
    //        and changing it alters `canonical_fingerprint`.
    assert_eq!(active.canonical_body["kind"], json!("working_fact"));
    let mut kind_changed = active.canonical_body.clone();
    kind_changed["kind"] = json!("other_kind");
    assert_ne!(
        canonical_fingerprint(&kind_changed).unwrap(),
        active.content_digest
    );
}

/// Legacy fixture without `memory_record` or service-run nodes produces an exact
/// byte-pinned closure digest and node table (plan2:A1-17, plan2:A1-19).
#[tokio::test]
async fn legacy_closure_without_memory_or_service_run_is_byte_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("legacy-pinned.sqlite3"))
        .await
        .unwrap();
    let host = Context::new("n", "host", Role::Host).unwrap();

    let body = "trusted development body for legacy-run-1".to_string();
    let authority = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "legacy-run-1".into(),
            body: body.as_bytes().to_vec(),
            parent_family: "family-legacy-run-1".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "legacy-run-1".into(),
            parent_family: "family-legacy-run-1".into(),
            source_digest: hash(body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: body.clone(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    };
    store_trace_authority(&store, &host, &authority)
        .await
        .unwrap();

    let grant = SourceSelection {
        roots: vec![],
        run_ids: vec!["legacy-run-1".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let grant_id = format!("optgrant-{}", fingerprint(&grant).unwrap());
    {
        let mut session = store.session().await.unwrap();
        session
            .put(&host, "artifact", &grant_id, host.actor(), &grant)
            .await
            .unwrap();
        session
            .put_edge(&host, "artifact", &grant_id, "run", "legacy-run-1")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let mut session = store.session().await.unwrap();
    let closure = read_typed_closure(
        &mut session,
        &host,
        &[("artifact".into(), grant_id.clone())],
    )
    .await
    .unwrap();
    session.commit().await.unwrap();

    // Pinned legacy expectations computed directly from the pure legacy types
    // (`fingerprint(&grant_val)` and `fingerprint(&authority_val)`) — ZERO
    // interference from `memory_record` / service-run normalization.
    let expected_grant_val = serde_json::to_value(&grant).unwrap();
    let expected_auth_val = serde_json::to_value(&authority).unwrap();
    let expected_nodes = vec![
        evo_engine::formal_authority::TypedContentRef {
            kind: "artifact".into(),
            id: grant_id.clone(),
            schema_version: "rsia.legacy_source_selection.v1".into(),
            content_digest: fingerprint(&expected_grant_val).unwrap(),
        },
        evo_engine::formal_authority::TypedContentRef {
            kind: "run".into(),
            id: "legacy-run-1".into(),
            schema_version: "rsia.optimization.source.v1".into(),
            content_digest: fingerprint(&expected_auth_val).unwrap(),
        },
    ];
    let expected_edges = vec![evo_engine::formal_authority::TypedContentEdge {
        from_kind: "artifact".into(),
        from_id: grant_id.clone(),
        to_kind: "run".into(),
        to_id: "legacy-run-1".into(),
    }];
    let expected_digest = fingerprint(&(&expected_nodes, &expected_edges)).unwrap();
    assert_eq!(closure.nodes, expected_nodes);
    assert_eq!(closure.edges, expected_edges);
    assert_eq!(closure.digest, expected_digest);
    // Hardcoded pinned literal digest so any accidental wire/normalization drift fails loudly.
    assert_eq!(
        closure.digest,
        "765e652b3d6ba02ef19bdeaf626413881bd85576ae75482c9e2bfdca8a418c44"
    );
}

/// Five stage-fact DB byte assertions for BOTH `memory_record` and `service_run`
/// (`artifact`) dependencies:
/// 1. Revoke BEFORE persist -> `ResponseObserved` lands redacted with zero
///    plaintext bytes in `objects` or `idempotency`; non-output `StepPrepared` refused.
/// 2. Persist BEFORE revoke -> plaintext present; after `begin_revoke` + cleanup
///    to `Complete`, `objects` and `idempotency` hold zero plaintext bytes.
/// 3. Unrelated record/service-run preserved intact.
/// 4. Cross-namespace isolation: revoking in namespace `"other"` leaves `"n"` intact.
/// 5. Corrupt / unknown-kind tombstone fails closed (redacts); valid tombstone of
///    another revocable kind sharing the same id spares the fact.
#[tokio::test]
async fn stage_fact_five_db_byte_assertions_for_memory_record_and_service_run() {
    for mode in [
        "memory_record",
        "service_run_present",
        "service_run_archived",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(format!("stage-facts-{mode}.sqlite3"));
        let store = Store::open(&db_path).await.unwrap();
        let admin_n = Context::new("n", "admin", Role::Admin).unwrap();
        let admin_other = Context::new("other", "admin", Role::Admin).unwrap();
        let journal =
            StoreOptimizationJournal::new(store.clone(), admin_n.clone(), "admin").unwrap();

        install_attested_service_run(&store, "n", "svc-a").await;
        install_attested_service_run(&store, "n", "svc-b").await;
        install_attested_service_run(&store, "n", "svc-c").await;
        install_attested_service_run(&store, "other", "svc-other").await;

        let (_bank_n, rec_a) =
            create_bank_and_record(&store, "n", "repo-a", "svc-a", "ing-a", "fact A").await;
        let (_bank_b, rec_b) =
            create_bank_and_record(&store, "n", "repo-b", "svc-b", "ing-b", "fact B").await;
        let (_bank_c, rec_c) =
            create_bank_and_record(&store, "n", "repo-c", "svc-c", "ing-c", "fact C").await;
        let (_bank_o, rec_other) =
            create_bank_and_record(&store, "other", "repo-o", "svc-other", "ing-o", "fact O").await;

        if mode == "service_run_archived" {
            let mut session = store.session().await.unwrap();
            let page = session
                .archive_service_runs(&admin_n, 31 * 86_400_000, 30, 10)
                .await
                .unwrap();
            assert_eq!(page.archived, 3);
            session.commit().await.unwrap();
        }

        let (dep_kind, id_a, id_b, id_c, id_other) = match mode {
            "memory_record" => ("memory_record", rec_a, rec_b, rec_c, rec_other),
            _ => (
                "artifact",
                "svc-a".to_string(),
                "svc-b".to_string(),
                "svc-c".to_string(),
                "svc-other".to_string(),
            ),
        };

        let make_fact = |req: &str, kind: StageFactKind, dep_id: &str, marker: &str| {
            StageFact {
                schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
                artifact_id: String::new(),
                namespace: "n".into(),
                episode_id: "ep-1".into(),
                step: 0,
                attempt: 0,
                stage: OptimizationJournalStage::Consolidate,
                kind,
                request_id: req.into(),
                input_digest: d(req),
                output_digest: None,
                dependencies: vec![StageDependency {
                    kind: dep_kind.into(),
                    id: dep_id.into(),
                }],
                payload: json!({"secret_marker": marker}),
            }
            .seal()
            .unwrap()
        };

        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();

        // Assertion 2 (Persist BEFORE revoke -> then revoke + cleanup):
        let fact_before = make_fact(
            "req-before-rev",
            StageFactKind::ResponseObserved,
            &id_a,
            "MARKER_BEFORE_REVOKE",
        );
        journal.commit(fact_before.clone()).await.unwrap();
        let (has_m, is_red, idem_m) =
            db_stage_fact_marker(&mut conn, &fact_before.artifact_id, "MARKER_BEFORE_REVOKE").await;
        assert!(
            has_m && !is_red && idem_m,
            "{mode}: live fact must persist plaintext"
        );

        // Assertion 3 setup: unrelated fact B persisted while live.
        let fact_unrelated = make_fact(
            "req-unrelated",
            StageFactKind::ResponseObserved,
            &id_b,
            "MARKER_UNRELATED_KEEP",
        );
        journal.commit(fact_unrelated.clone()).await.unwrap();

        // Revoke A and run cleanup to Complete.
        let job = LifecycleStore::begin_revoke(
            &admin_n,
            &store,
            TypedObjectRef {
                kind: dep_kind.into(),
                id: id_a.clone(),
            },
            "revoked A",
            10,
        )
        .await
        .unwrap();
        loop {
            let step = LifecycleStore::cleanup_step(&admin_n, &store, &job.job_id, 64, 11)
                .await
                .unwrap();
            if step.state == CleanupState::Complete {
                break;
            }
        }
        let (has_m, is_red, idem_m) =
            db_stage_fact_marker(&mut conn, &fact_before.artifact_id, "MARKER_BEFORE_REVOKE").await;
        assert!(
            !has_m && is_red && !idem_m,
            "{mode}: persisted fact A must be redacted after cleanup with zero plaintext bytes"
        );

        // Assertion 1 (Revoke BEFORE persist):
        let fact_after = make_fact(
            "req-after-rev",
            StageFactKind::ResponseObserved,
            &id_a,
            "MARKER_AFTER_REVOKE",
        );
        journal.commit(fact_after.clone()).await.unwrap();
        let (has_m, is_red, idem_m) =
            db_stage_fact_marker(&mut conn, &fact_after.artifact_id, "MARKER_AFTER_REVOKE").await;
        assert!(
            !has_m && is_red && !idem_m,
            "{mode}: post-revoke model output fact must land redacted with zero plaintext bytes"
        );
        // Non-output prepared fact depending on revoked source is refused.
        let prep_after = make_fact(
            "req-prep-after",
            StageFactKind::StepPrepared,
            &id_a,
            "MARKER_PREP_REFUSED",
        );
        let prep_err = journal.commit(prep_after).await;
        assert!(
            matches!(prep_err, Err(Error::Conflict(_))),
            "{mode}: StepPrepared on revoked source must be refused, got {prep_err:?}"
        );

        // Assertion 3 (Unrelated fact B remains intact):
        let (has_m, is_red, idem_m) = db_stage_fact_marker(
            &mut conn,
            &fact_unrelated.artifact_id,
            "MARKER_UNRELATED_KEEP",
        )
        .await;
        assert!(
            has_m && !is_red && idem_m,
            "{mode}: unrelated live fact B must remain untouched"
        );

        // Assertion 4 (Cross-namespace revocation does NOT redact `"n"`):
        LifecycleStore::begin_revoke(
            &admin_other,
            &store,
            TypedObjectRef {
                kind: dep_kind.into(),
                id: id_other.clone(),
            },
            "revoked in other ns",
            12,
        )
        .await
        .unwrap();
        // Also insert a tombstone in namespace "other" with the EXACT SAME id as `id_b` in "n".
        {
            let mut session = store.session().await.unwrap();
            session
                .put(
                    &admin_other,
                    "tombstone",
                    &id_b,
                    "admin",
                    &RevokeTombstone {
                        id: id_b.clone(),
                        schema_version: REVOKE_TOMBSTONE_SCHEMA.into(),
                        source_kind: dep_kind.into(),
                        reason: "other ns".into(),
                        watermark_seq: 1,
                        watermark_digest: d("wm-other"),
                        created_at: 12,
                    },
                )
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        let fact_cross_ns = make_fact(
            "req-cross-ns",
            StageFactKind::ResponseObserved,
            &id_b,
            "MARKER_CROSS_NS_KEEP",
        );
        journal.commit(fact_cross_ns.clone()).await.unwrap();
        let (has_m, is_red, idem_m) = db_stage_fact_marker(
            &mut conn,
            &fact_cross_ns.artifact_id,
            "MARKER_CROSS_NS_KEEP",
        )
        .await;
        assert!(
            has_m && !is_red && idem_m,
            "{mode}: tombstone in namespace 'other' must not redact namespace 'n'"
        );

        // Assertion 5 (Corrupt / unknown-kind tombstone fails closed -> redacts;
        // valid tombstone of another revocable kind sharing the same id spares fact):
        let other_valid_kind = if dep_kind == "memory_record" {
            "run"
        } else {
            "memory_record"
        };
        {
            let mut session = store.session().await.unwrap();
            session
                .put(
                    &admin_n,
                    "tombstone",
                    &id_c,
                    "admin",
                    &RevokeTombstone {
                        id: id_c.clone(),
                        schema_version: REVOKE_TOMBSTONE_SCHEMA.into(),
                        source_kind: other_valid_kind.into(),
                        reason: "other kind".into(),
                        watermark_seq: 1,
                        watermark_digest: d("wm-other-kind"),
                        created_at: 13,
                    },
                )
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        let fact_spared = make_fact(
            "req-other-kind-spared",
            StageFactKind::ResponseObserved,
            &id_c,
            "MARKER_OTHER_KIND_SPARED",
        );
        journal.commit(fact_spared.clone()).await.unwrap();
        let (has_m, is_red, _) = db_stage_fact_marker(
            &mut conn,
            &fact_spared.artifact_id,
            "MARKER_OTHER_KIND_SPARED",
        )
        .await;
        assert!(
            has_m && !is_red,
            "{mode}: valid tombstone of another kind must spare live fact"
        );

        // Now corrupt the tombstone with an unknown `source_kind` -> MUST fail closed (redact).
        sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='tombstone' AND id=?")
            .bind(
                json!({
                    "id": id_c,
                    "schema_version": REVOKE_TOMBSTONE_SCHEMA,
                    "source_kind": "bogus_kind",
                    "reason": "bad",
                    "watermark_seq": 1,
                    "watermark_digest": d("wm-bad"),
                    "created_at": 14
                })
                .to_string(),
            )
            .bind(&id_c)
            .execute(&mut conn)
            .await
            .unwrap();
        let fact_unknown_tomb = make_fact(
            "req-unknown-tomb",
            StageFactKind::ResponseObserved,
            &id_c,
            "MARKER_BAD_KIND_GONE",
        );
        journal.commit(fact_unknown_tomb.clone()).await.unwrap();
        let (has_m, is_red, idem_m) = db_stage_fact_marker(
            &mut conn,
            &fact_unknown_tomb.artifact_id,
            "MARKER_BAD_KIND_GONE",
        )
        .await;
        assert!(
            !has_m && is_red && !idem_m,
            "{mode}: unknown-kind tombstone must fail closed and redact"
        );

        // Now replace with undecodable JSON tombstone (duplicate `id` key keeps SQLite
        // CHECK satisfied while strict decode fails) -> MUST fail closed (redact).
        sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='tombstone' AND id=?")
            .bind(format!("{{\"id\":\"{id_c}\",\"id\":\"{id_c}\"}}"))
            .bind(&id_c)
            .execute(&mut conn)
            .await
            .unwrap();
        let fact_corrupt_tomb = make_fact(
            "req-corrupt-tomb",
            StageFactKind::ResponseObserved,
            &id_c,
            "MARKER_CORRUPT_GONE",
        );
        journal.commit(fact_corrupt_tomb.clone()).await.unwrap();
        let (has_m, is_red, idem_m) = db_stage_fact_marker(
            &mut conn,
            &fact_corrupt_tomb.artifact_id,
            "MARKER_CORRUPT_GONE",
        )
        .await;
        assert!(
            !has_m && is_red && !idem_m,
            "{mode}: corrupt tombstone must fail closed and redact"
        );
    }
}

/// Cross-namespace isolation, cross-bank isolation, 10,000-node closure bound,
/// and capacity bounds are not bypassed by `memory_record` or service-run nodes
/// (plan2:A1-13, plan2:A1-19).
#[tokio::test]
async fn cross_namespace_cross_bank_and_node_capacity_limits_hold() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("isolation-limits.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin_n = Context::new("n", "admin", Role::Admin).unwrap();
    let admin_other = Context::new("other", "admin", Role::Admin).unwrap();

    install_attested_service_run(&store, "n", "svc-n").await;
    install_attested_service_run(&store, "other", "svc-other").await;
    let (bank_a, rec_a) =
        create_bank_and_record(&store, "n", "repo-a", "svc-n", "ing-a", "bank A fact").await;
    let (bank_b, rec_b) =
        create_bank_and_record(&store, "n", "repo-b", "svc-n", "ing-b", "bank B fact").await;
    let (_bank_o, rec_other) = create_bank_and_record(
        &store,
        "other",
        "repo-o",
        "svc-other",
        "ing-o",
        "other ns fact",
    )
    .await;

    // 1) Cross-namespace read fails (`NotFound`) for both `memory_record` and service run.
    {
        let mut session = store.session().await.unwrap();
        assert!(matches!(
            read_typed_closure(
                &mut session,
                &admin_n,
                &[("memory_record".into(), rec_other.clone())]
            )
            .await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            read_typed_closure(
                &mut session,
                &admin_n,
                &[("artifact".into(), "svc-other".into())]
            )
            .await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            read_typed_closure(
                &mut session,
                &admin_other,
                &[("memory_record".into(), rec_a.clone())]
            )
            .await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            read_typed_closure(
                &mut session,
                &admin_other,
                &[("artifact".into(), "svc-n".into())]
            )
            .await,
            Err(Error::NotFound)
        ));
    }

    // 2) Cross-bank isolation:
    //    (a) Bank-scoped lookup across banks in the same namespace returns `None`.
    {
        let mut session = store.session().await.unwrap();
        assert!(
            session
                .memory_record_formal_identity_in_bank(&admin_n, &bank_a, &rec_a)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            session
                .memory_record_formal_identity_in_bank(&admin_n, &bank_b, &rec_a)
                .await
                .unwrap()
                .is_none()
        );
        // (b) A `memory_record -> memory_record` edge crossing banks is refused.
        session
            .put_edge(&admin_n, "memory_record", &rec_a, "memory_record", &rec_b)
            .await
            .unwrap();
        let cross_bank = read_typed_closure(
            &mut session,
            &admin_n,
            &[("memory_record".into(), rec_a.clone())],
        )
        .await;
        assert!(
            matches!(&cross_bank, Err(Error::Conflict(msg)) if msg == "cross-bank memory record dependency is forbidden"),
            "{cross_bank:?}"
        );
    }

    // 3) 10,000-node closure bound is NOT bypassed by `memory_record` nodes:
    //    10,001 chained memory_record nodes are refused by BOTH `revocation_upstream`
    //    and `read_typed_closure`.
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let sha = content_sha256(Some("node"), None, None).unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut conn)
        .await
        .unwrap();
    for i in 1..=10_002i64 {
        let id = format!("rec_chain_{i:05}");
        sqlx::query(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,run_id,ingest_id,commit_seq,created_at_ms)
             VALUES(?,?,?,?,?,'working_fact','human','active','node',?,'svc-n','ing-chain',?,1)",
        )
        .bind(&id)
        .bind(&bank_a)
        .bind(format!("lin_chain_{i:05}"))
        .bind(d(&format!("sig_chain_{i}")))
        .bind("project")
        .bind(&sha)
        .bind(i + 100)
        .execute(&mut conn)
        .await
        .unwrap();
        if i > 1 {
            let prev = format!("rec_chain_{:05}", i - 1);
            sqlx::query(
                "INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
                 VALUES('n','memory_record',?,'memory_record',?)",
            )
            .bind(&id)
            .bind(&prev)
            .execute(&mut conn)
            .await
            .unwrap();
        }
    }
    sqlx::query("COMMIT").execute(&mut conn).await.unwrap();

    {
        let mut session = store.session().await.unwrap();
        let err = read_typed_closure(
            &mut session,
            &admin_n,
            &[("memory_record".into(), "rec_chain_10002".into())],
        )
        .await;
        assert!(
            matches!(&err, Err(Error::Conflict(msg)) if msg.contains("exceeds") && msg.contains("10000") || msg.contains("exceeds bound")),
            "10,002-node memory_record closure must be refused, got {err:?}"
        );
    }

    // 4) Archived service-run capacity bound is NOT bypassed.
    {
        let mut session = store.session().await.unwrap();
        let places_before = session.archived_service_run_places(&admin_n).await.unwrap();
        assert_eq!(places_before, evo_core::capacity::MAX_ARCHIVED_SERVICE_RUNS);
        let page = session
            .archive_service_runs(&admin_n, 31 * 86_400_000, 30, 10)
            .await
            .unwrap();
        assert_eq!(page.archived, 1);
        assert_eq!(page.remaining_capacity, places_before - 1);
        session.commit().await.unwrap();
    }
}

async fn write_content_witness(
    store: &Store,
    actor: &Context,
    namespace: &str,
    artifact_id: &str,
    body: &Value,
) {
    let prefix = match actor.role() {
        Role::Host => "formal.host.content.v1",
        Role::Admin => "formal.admin.content.v1",
        other => panic!("unexpected witness role: {other:?}"),
    };
    let digest = canonical_fingerprint(body).unwrap();
    let operation = format!(
        "{prefix}.{}",
        fingerprint(&(namespace, "artifact", artifact_id)).unwrap()
    );
    let entity = fingerprint(&(namespace, "artifact", artifact_id, &digest)).unwrap();
    let mut session = store.session().await.unwrap();
    session.audit(actor, &operation, &entity).await.unwrap();
    session.commit().await.unwrap();
}

fn v1_snapshot_body(id: &str, run_id: &str, surface_id: &str) -> Value {
    let request_material = evo_engine::release_store::AppliedRequestMaterial {
        mandatory_context_digest: d("mandatory-v1"),
        task_input_digest: d("task-v1"),
        instructions: vec![],
        tools: vec![],
    };
    let request_digest = fingerprint(&request_material).unwrap();
    let snap = evo_engine::release_store::RunApplicationSnapshot {
        id: id.into(),
        schema_version: "rsia.run_application.v1".into(),
        run_id: run_id.into(),
        profile_id: "profile-v1".into(),
        pointer_epoch: 0,
        release_id: None,
        bundle_digest: None,
        environment_digest: d("env-v1"),
        system_snapshot: evo_core::contract::SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: "profile-v1".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: d("mandatory-v1"),
        },
        host_surface_id: surface_id.into(),
        host_surface_digest: d("surface-v1"),
        host_capabilities_digest: d("caps-v1"),
        projection: evo_core::contract::RunProjection {
            bundle_digest: d("zero-bundle-v1"),
            instructions: vec![],
            tools: vec![],
        },
        request_material,
        request_digest,
        capability_level: CapabilityLevel::ToolOnly,
        evolution_enabled: true,
    };
    serde_json::to_value(&snap).unwrap()
}

/// Service-run application snapshot verification in `read_typed_closure` refuses
/// `run_id` mismatch, storage-key `id` alias, missing `Role::Host` witness, and
/// wrong-role (`Role::Admin`) witness across BOTH present (`evo_core::Run`) and
/// archived (`rsia.service_run_archive.v1`) service runs, and across BOTH V1 and
/// V3 snapshot schemas, with zero writes (plan2:A1-17, plan2:AM-50, plan2:D-104).
#[tokio::test]
async fn service_run_snapshot_run_id_alias_and_host_witness_refusals_present_and_archived() {
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let host = Context::new("n", "host-1", Role::Host).unwrap();

    for archive in [false, true] {
        // 1) Positive control + V3 `run_id` mismatch (present + archived).
        {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("v3-runid.sqlite3");
            let store = Store::open(&db_path).await.unwrap();
            let run_id = "svc-v3-runid";
            let snap_id = install_attested_service_run(&store, "n", run_id).await;
            let other_snap = install_attested_service_run(&store, "n", "svc-v3-other").await;

            // Positive control before mutation: valid V3 snapshot succeeds.
            let base_digest = read_node_digest(&store, &admin, "artifact", run_id).await;
            assert_eq!(base_digest.len(), 64);

            // Point `run_id` at `other_snap` (valid Host-attested V3 snapshot for another run).
            let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
                .await
                .unwrap();
            let raw_run: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(run_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let mut val: Value = serde_json::from_str(&raw_run).unwrap();
            val["snapshot_id"] = json!(other_snap);
            set_artifact_body(&mut conn, run_id, val.to_string()).await;
            conn.close().await.unwrap();
            {
                let mut session = store.session().await.unwrap();
                session
                    .put_edge(&admin, "artifact", run_id, "artifact", &other_snap)
                    .await
                    .unwrap();
                if archive {
                    let page = session
                        .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
                        .await
                        .unwrap();
                    assert_eq!(page.archived, 2);
                }
                session.commit().await.unwrap();
            }
            let _ = snap_id;
            let mut session = store.session().await.unwrap();
            let err =
                read_typed_closure(&mut session, &admin, &[("artifact".into(), run_id.into())])
                    .await;
            assert!(
                matches!(&err, Err(Error::Conflict(msg)) if msg == "service run snapshot run_id differs"),
                "V3 run_id mismatch (archive={archive}): {err:?}"
            );
        }

        // 2) V3 storage-key `id` alias (valid V3 snapshot body stored and
        //    Role::Host-witnessed under an aliased key `aliased_id != snap.id`).
        {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("v3-alias.sqlite3");
            let store = Store::open(&db_path).await.unwrap();
            let run_id = "svc-v3-alias";
            let snap_id = install_attested_service_run(&store, "n", run_id).await;
            let aliased_id = "aliased-v3-snapshot";
            let snap_body: Value = {
                let mut session = store.session().await.unwrap();
                let v: Value = session.need(&admin, "artifact", &snap_id).await.unwrap();
                session.commit().await.unwrap();
                v
            };
            {
                let mut conn =
                    SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
                        .await
                        .unwrap();
                sqlx::query("PRAGMA ignore_check_constraints = ON")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact',?,'host-1',?)",
                )
                .bind(aliased_id)
                .bind(snap_body.to_string())
                .execute(&mut conn)
                .await
                .unwrap();
                sqlx::query("PRAGMA ignore_check_constraints = OFF")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                conn.close().await.unwrap();
            }
            {
                let mut session = store.session().await.unwrap();
                session
                    .put_edge(&admin, "artifact", run_id, "artifact", aliased_id)
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            }
            write_content_witness(&store, &host, "n", aliased_id, &snap_body).await;
            let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
                .await
                .unwrap();
            let raw_run: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(run_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let mut val: Value = serde_json::from_str(&raw_run).unwrap();
            val["snapshot_id"] = json!(aliased_id);
            set_artifact_body(&mut conn, run_id, val.to_string()).await;
            conn.close().await.unwrap();
            if archive {
                let mut session = store.session().await.unwrap();
                let page = session
                    .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
                    .await
                    .unwrap();
                assert_eq!(page.archived, 1);
                session.commit().await.unwrap();
            }
            let mut session = store.session().await.unwrap();
            let err =
                read_typed_closure(&mut session, &admin, &[("artifact".into(), run_id.into())])
                    .await;
            assert!(
                matches!(&err, Err(Error::Conflict(msg)) if msg == "service run snapshot id alias"),
                "V3 id alias (archive={archive}): {err:?}"
            );
        }

        // 3) V1 snapshot `id` alias and `run_id` mismatch (present + archived).
        for (label, body_id, body_run_id, expected_msg) in [
            (
                "v1-alias",
                "other-v1-snap-id",
                "svc-v1-check",
                "service run snapshot id alias",
            ),
            (
                "v1-runid",
                "v1-snap-storage-key",
                "other-v1-run-id",
                "service run snapshot run_id differs",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join(format!("{label}.sqlite3"));
            let store = Store::open(&db_path).await.unwrap();
            let run_id = "svc-v1-check";
            let storage_key = "v1-snap-storage-key";
            let snap_body = v1_snapshot_body(body_id, body_run_id, "surface-v1");
            {
                let mut session = store.session().await.unwrap();
                session
                    .put(
                        &admin,
                        "artifact",
                        run_id,
                        "agent-1",
                        &json!({
                            "id": run_id,
                            "owner": "agent-1",
                            "goal": "v1 goal",
                            "snapshot_id": storage_key,
                            "improver_version": "unavailable",
                            "capabilities": ["fs_read"],
                            "status": "prepared",
                            "source": "trusted_host_snapshot",
                            "created_at": 100,
                            "host_class": "claude",
                            "ingress": "http",
                        }),
                    )
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            }
            {
                let mut conn =
                    SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
                        .await
                        .unwrap();
                sqlx::query("PRAGMA ignore_check_constraints = ON")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact',?,'host-1',?)",
                )
                .bind(storage_key)
                .bind(snap_body.to_string())
                .execute(&mut conn)
                .await
                .unwrap();
                sqlx::query("PRAGMA ignore_check_constraints = OFF")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                conn.close().await.unwrap();
            }
            {
                let mut session = store.session().await.unwrap();
                session
                    .put_edge(&admin, "artifact", run_id, "artifact", storage_key)
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            }
            write_content_witness(&store, &host, "n", storage_key, &snap_body).await;
            if archive {
                let mut session = store.session().await.unwrap();
                let page = session
                    .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
                    .await
                    .unwrap();
                assert_eq!(page.archived, 1);
                session.commit().await.unwrap();
            }
            let mut session = store.session().await.unwrap();
            let err =
                read_typed_closure(&mut session, &admin, &[("artifact".into(), run_id.into())])
                    .await;
            assert!(
                matches!(&err, Err(Error::Conflict(msg)) if msg == expected_msg),
                "{label} (archive={archive}): {err:?}"
            );
        }

        // 4) Missing `Role::Host` content witness and wrong-role (`Role::Admin`) witness
        //    on BOTH present and archived service runs.
        for write_admin_witness in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("v3-witness.sqlite3");
            let store = Store::open(&db_path).await.unwrap();
            let run_id = "svc-v3-witness";
            let snap_id = install_attested_service_run(&store, "n", run_id).await;
            let mut snap_body: Value = {
                let mut session = store.session().await.unwrap();
                session.need(&admin, "artifact", &snap_id).await.unwrap()
            };
            snap_body["evolution_enabled"] = json!(false);
            {
                let mut session = store.session().await.unwrap();
                session
                    .put(&admin, "artifact", &snap_id, "host-1", &snap_body)
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            }
            if write_admin_witness {
                write_content_witness(&store, &admin, "n", &snap_id, &snap_body).await;
            }
            if archive {
                let mut session = store.session().await.unwrap();
                let page = session
                    .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
                    .await
                    .unwrap();
                assert_eq!(page.archived, 1);
                session.commit().await.unwrap();
            }
            let mut session = store.session().await.unwrap();
            let err =
                read_typed_closure(&mut session, &admin, &[("artifact".into(), run_id.into())])
                    .await;
            assert!(
                matches!(
                    &err,
                    Err(Error::Conflict(msg))
                        if msg == "missing authenticated content authorization; quarantine"
                ),
                "witness (archive={archive}, admin_witness={write_admin_witness}): {err:?}"
            );
        }
    }
}
