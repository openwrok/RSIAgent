use evo_core::contract::{MODEL_TOOLS, TOOL_SOURCE_SCHEMA, ToolSourceV1};
use evo_core::model_protocol::registered_chat_wire_v1_tool_source;
use evo_core::{canonical_fingerprint, fingerprint, hash};
use evo_storage::upgrade_scan::{
    PHASE1_JSON_COLUMN_AUDIT, UpgradeConfirmationItem, UpgradeScanOptions,
    confirmation_list_digest, scan_upgrade_directory_at, scan_upgrade_directory_with_options,
};
use serde_json::{Value, json};
use sqlx::{ConnectOptions, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const FIXED_NOW_MS: i64 = 1_760_000_000_000;
const FIXED_TS_S: i64 = 1_759_000_000;

struct Phase1Fixture {
    dir: TempDir,
}

impl Phase1Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod dir");
        }
        let db_path = dir.path().join("rsia.sqlite3");
        let mut conn = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .connect()
            .await
            .expect("create phase1 db");
        sqlx::query("PRAGMA journal_mode = WAL;")
            .execute(&mut conn)
            .await
            .expect("wal");
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&mut conn)
            .await
            .expect("fk");

        let migrator = sqlx::migrate!("./migrations");
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            );",
        )
        .execute(&mut conn)
        .await
        .expect("create _sqlx_migrations");

        for migration in migrator.iter().filter(|m| m.version <= 8) {
            sqlx::raw_sql(sqlx::AssertSqlSafe(migration.sql.as_ref().to_owned()))
                .execute(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("apply migration {}: {e}", migration.version));
            sqlx::query(
                "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time)
                 VALUES(?, ?, 1, ?, 1)",
            )
            .bind(migration.version)
            .bind(migration.description.as_ref())
            .bind(migration.checksum.as_ref())
            .execute(&mut conn)
            .await
            .expect("record migration");
        }

        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        let _ = fs::remove_file(dir.path().join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(dir.path().join("rsia.sqlite3-shm"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("chmod db");
        }
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn db_path(&self) -> PathBuf {
        self.dir.path().join("rsia.sqlite3")
    }

    async fn open_rw(&self) -> SqliteConnection {
        let mut conn = SqliteConnectOptions::new()
            .filename(self.db_path())
            .create_if_missing(false)
            .connect()
            .await
            .expect("open rw");
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&mut conn)
            .await
            .expect("fk");
        conn
    }

    async fn close_clean(&self, mut conn: SqliteConnection) {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        let _ = fs::remove_file(self.dir.path().join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(self.dir.path().join("rsia.sqlite3-shm"));
    }

    async fn insert_watermark(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        seq: i64,
        digest: &str,
    ) {
        sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, ?, ?)")
            .bind(ns)
            .bind(seq)
            .bind(digest)
            .execute(&mut *conn)
            .await
            .expect("insert watermark");
    }

    async fn insert_object(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        kind: &str,
        id: &str,
        body: &Value,
    ) {
        let text = serde_json::to_string(body).expect("json");
        sqlx::query(
            "INSERT INTO objects(namespace, kind, id, owner, body) VALUES(?, ?, ?, 'admin', ?)",
        )
        .bind(ns)
        .bind(kind)
        .bind(id)
        .bind(text)
        .execute(&mut *conn)
        .await
        .expect("insert object");
    }

    async fn insert_idempotency(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        actor: &str,
        operation: &str,
        request_key: &str,
        response: &Value,
    ) {
        let text = serde_json::to_string(response).expect("json");
        sqlx::query(
            "INSERT INTO idempotency(namespace, actor, operation, request_key, payload_hash, subject_id, response, redacted)
             VALUES(?, ?, ?, ?, ?, 'subj-1', ?, 0)",
        )
        .bind(ns)
        .bind(actor)
        .bind(operation)
        .bind(request_key)
        .bind("a".repeat(64))
        .bind(text)
        .execute(&mut *conn)
        .await
        .expect("insert idempotency");
    }
}

fn directory_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_file() {
            out.insert(name, fs::read(&path).expect("read file"));
        }
    }
    out
}

fn e05_id(record_kind: &str, logical_id: &str) -> String {
    format!(
        "e05-{}",
        fingerprint(&(record_kind, logical_id)).expect("fingerprint")
    )
}

fn envelope(record_kind: &str, logical_id: &str, payload: Value) -> (String, Value) {
    let id = e05_id(record_kind, logical_id);
    let body = json!({
        "schema_version": "rsia.typed_artifact_envelope.v1",
        "id": id,
        "record_kind": record_kind,
        "payload": payload,
    });
    (id, body)
}

fn sample_ticket(
    schema_version: &str,
    ticket_id: &str,
    lifecycle: &str,
    candidate_id: &str,
    bundle_digest: &str,
    nodes: Option<Value>,
) -> (String, Value) {
    let mut payload = json!({
        "schema_version": schema_version,
        "id": ticket_id,
        "lifecycle": lifecycle,
        "candidate_digest": candidate_id,
        "candidate_bundle_digest": bundle_digest,
        "issued_at_unix_seconds": FIXED_TS_S,
    });
    if let Some(nodes) = nodes {
        payload["candidate_dependency_binding"] = json!({
            "schema_version": "rsia.formal_candidate_dependency_binding.v1",
            "candidate_id": candidate_id,
            "nodes": nodes,
        });
    } else {
        payload["candidate_dependency_binding"] = json!({
            "schema_version": "rsia.formal_candidate_dependency_binding.v1",
            "candidate_id": candidate_id,
            "nodes": [],
        });
    }
    envelope("evaluation_ticket_v2", ticket_id, payload)
}

fn sample_formal_report_v3(
    ticket_id: &str,
    variant: &str,
    verdict: &str,
    bundle_digest: &str,
    stored_nodes: Option<Value>,
) -> (String, Value) {
    let mut result = match variant {
        "complete_batch" => json!({
            "variant": "complete_batch",
            "evidence_scope": "registered_external_host",
            "cost_evidence_scope": "fixture",
            "ticket_id": ticket_id,
            "ticket_digest": "b".repeat(64),
            "manifest_digest": "c".repeat(64),
            "candidate_bundle_digest": bundle_digest,
            "baseline_bundle_digest": "d".repeat(64),
            "environment_digest": "e".repeat(64),
            "verdict": verdict,
            "report": {},
            "anchor_evidence_digest": "f".repeat(64),
            "resource_evidence_digest": "1".repeat(64),
        }),
        "early_stopped" => json!({
            "variant": "early_stopped",
            "evidence_scope": "registered_external_host",
            "ticket_id": ticket_id,
            "ticket_digest": "b".repeat(64),
            "certificate": {},
        }),
        _ => json!({
            "variant": "invalid",
            "evidence_scope": "registered_external_host",
            "ticket_id": ticket_id,
            "ticket_digest": "b".repeat(64),
            "reasons": ["cancelled"],
        }),
    };
    if let Some(nodes) = stored_nodes {
        result["stored_dependency_binding"] = json!({
            "schema_version": "rsia.formal_stored_dependency_binding.v1",
            "ticket_id": ticket_id,
            "nodes": nodes,
        });
    }
    envelope(
        "formal_evaluation_v2",
        ticket_id,
        json!({
            "schema_version": "rsia.formal_evaluation.v3",
            "decision_version": "rsia.fixed_sample_regression.v1",
            "result": result,
        }),
    )
}

fn sample_formal_report_legacy(ticket_id: &str, bundle_digest: &str) -> (String, Value) {
    envelope(
        "formal_evaluation_v2",
        ticket_id,
        json!({
            "variant": "complete_batch",
            "evidence_scope": "registered_external_host",
            "cost_evidence_scope": "fixture",
            "ticket_id": ticket_id,
            "ticket_digest": "b".repeat(64),
            "manifest_digest": "c".repeat(64),
            "candidate_bundle_digest": bundle_digest,
            "baseline_bundle_digest": "d".repeat(64),
            "environment_digest": "e".repeat(64),
            "verdict": "noninferior",
            "report": {},
            "anchor_evidence_digest": "f".repeat(64),
            "resource_evidence_digest": "1".repeat(64),
        }),
    )
}

fn http_tool_source(prepare_schema_tag: &str) -> ToolSourceV1 {
    let paths = [
        "/v1/tools/prepare",
        "/v1/tools/feedback",
        "/v1/tools/propose",
        "/v1/tools/inspect",
    ];
    let definitions = MODEL_TOOLS
        .into_iter()
        .zip(paths)
        .map(|(name, path)| {
            let schema = if name == "evo_prepare" {
                json!({"type": "object", "title": prepare_schema_tag})
            } else {
                json!({"type": "object", "title": name})
            };
            json!({"name": name, "path": path, "method": "POST", "input_schema": schema})
        })
        .collect();
    ToolSourceV1 {
        schema_version: TOOL_SOURCE_SCHEMA.into(),
        domain: "http_protocol".into(),
        producer_id: "evo-http.typed_routes".into(),
        producer_version: "rsia.http_typed_routes.v1".into(),
        definitions,
    }
}

fn mcp_tool_source(prepare_description: &str) -> ToolSourceV1 {
    let definitions = MODEL_TOOLS
        .into_iter()
        .map(|name| {
            let desc = if name == "evo_prepare" {
                prepare_description
            } else {
                name
            };
            json!({"name": name, "description": desc, "inputSchema": {"type": "object"}})
        })
        .collect();
    ToolSourceV1 {
        schema_version: TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.9.0".into(),
        definitions,
    }
}

#[tokio::test]
async fn category6_null_watermark_scans_objects_and_idempotency_recursively_and_audits_all_columns()
{
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;

    // Missing-watermark namespace: positive triggers in objects.body
    fix.insert_object(
        &mut conn,
        "ns_null",
        "artifact",
        "obj-top",
        &json!({"watermark": null, "ok": true}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_null",
        "artifact",
        "obj-deep",
        &json!({"a": {"b": [{"revoke_watermark": null}]}}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_null",
        "artifact",
        "obj-embedded-str",
        &json!({"raw": "{\"inner\":{\"watermark\":null}}"}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_null",
        "artifact",
        "obj-double-str",
        &json!({"raw": "\"{\\\"revoke_watermark\\\":null}\""}),
    )
    .await;
    // Missing-watermark namespace: negative controls in objects.body
    fix.insert_object(
        &mut conn,
        "ns_null",
        "artifact",
        "obj-non-null",
        &json!({
            "watermark": 0,
            "revoke_watermark": [0, "0".repeat(64)],
            "as_string_null": {"watermark": "null"},
            "other_watermark": null,
            "plain_str": "not json {watermark: null}"
        }),
    )
    .await;

    // Missing-watermark namespace: positive & negative triggers in idempotency.response
    fix.insert_idempotency(
        &mut conn,
        "ns_null",
        "admin-a",
        "op.one",
        "rk-1",
        &json!({"revoke_watermark": null}),
    )
    .await;
    fix.insert_idempotency(
        &mut conn,
        "ns_null",
        "admin-a",
        "op.two",
        "rk-2",
        &json!({"envelope": "{\"nested\":{\"watermark\":null}}"}),
    )
    .await;
    fix.insert_idempotency(
        &mut conn,
        "ns_null",
        "admin-a",
        "op.clean",
        "rk-3",
        &json!({"watermark": 0, "revoke_watermark": 1}),
    )
    .await;

    // Existing-watermark namespace: null watermark must NOT trigger Category 6
    fix.insert_watermark(&mut conn, "ns_has_wm", 0, &"0".repeat(64))
        .await;
    fix.insert_object(
        &mut conn,
        "ns_has_wm",
        "artifact",
        "obj-ignored",
        &json!({"watermark": null, "revoke_watermark": null}),
    )
    .await;
    fix.insert_idempotency(
        &mut conn,
        "ns_has_wm",
        "admin-b",
        "op.ignored",
        "rk-4",
        &json!({"watermark": null}),
    )
    .await;
    fix.close_clean(conn).await;

    let before = directory_snapshot(fix.path());
    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    let after = directory_snapshot(fix.path());
    assert_eq!(before, after, "scan must be strictly read-only");
    assert!(report.hard_blockers.is_empty(), "{report:?}");

    let hits: Vec<(&str, &str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::NullWatermarkRecord {
                namespace,
                source_table,
                record_ref,
                ..
            } => Some((
                namespace.as_str(),
                source_table.as_str(),
                record_ref.as_str(),
            )),
            _ => None,
        })
        .collect();

    assert_eq!(
        hits,
        vec![
            ("ns_null", "idempotency", "admin-a:op.one:rk-1"),
            ("ns_null", "idempotency", "admin-a:op.two:rk-2"),
            ("ns_null", "objects", "artifact:obj-deep"),
            ("ns_null", "objects", "artifact:obj-double-str"),
            ("ns_null", "objects", "artifact:obj-embedded-str"),
            ("ns_null", "objects", "artifact:obj-top"),
        ],
        "{report:?}"
    );
    assert!(report.confirmation_list_sha256.is_some());

    // Verify audited JSON column inventory covers EVERY `json_valid(...)` column
    // across Phase-1 migrations (versions <= 8) plus `blobs` and `root_budget_calls` bodies.
    let audited: BTreeMap<(&str, &str), bool> = PHASE1_JSON_COLUMN_AUDIT
        .iter()
        .map(|entry| {
            assert!(!entry.rationale.trim().is_empty(), "{entry:?}");
            ((entry.table, entry.column), entry.checked)
        })
        .collect();
    assert_eq!(report.json_column_audit, PHASE1_JSON_COLUMN_AUDIT);
    assert_eq!(audited.get(&("objects", "body")), Some(&true));
    assert_eq!(audited.get(&("idempotency", "response")), Some(&true));
    assert_eq!(audited.get(&("blobs", "<part>/<sha256>")), Some(&false));
    for col in [
        "request_artifact_body",
        "transport_artifact_body",
        "response_artifact_body",
    ] {
        assert_eq!(
            audited.get(&("root_budget_calls", col)),
            Some(&false),
            "root_budget_calls.{col} must be explicitly audited"
        );
    }

    // Cross-check directly against Phase-1 SQL migration DDL so no `json_valid` column is omitted.
    let mut sql_json_cols = BTreeSet::new();
    let migrator = sqlx::migrate!("./migrations");
    for m in migrator.iter().filter(|m| m.version <= 8) {
        let mut current_table = String::new();
        for line in m.sql.as_ref().lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("CREATE TABLE ") {
                let name = rest
                    .trim_start_matches("IF NOT EXISTS ")
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    current_table = if name == "objects_formal_parent" {
                        "objects".to_owned()
                    } else {
                        name.to_owned()
                    };
                }
            } else if trimmed.contains("json_valid(") {
                for part in trimmed.split("json_valid(").skip(1) {
                    if let Some(col) = part.split(')').next() {
                        sql_json_cols.insert((current_table.clone(), col.trim().to_owned()));
                    }
                }
            }
        }
    }
    assert!(
        !sql_json_cols.is_empty(),
        "expected json_valid columns in Phase-1 migrations"
    );
    for (tbl, col) in &sql_json_cols {
        assert!(
            audited.contains_key(&(tbl.as_str(), col.as_str())),
            "Phase-1 JSON column {tbl}.{col} missing from PHASE1_JSON_COLUMN_AUDIT"
        );
    }
}

#[tokio::test]
async fn categories_1_to_4_tickets_candidates_releases_and_active_releases() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // Category 1 positives: running v4 ticket, reserved v2 ticket, complete_batch v3 without report
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-running",
        "running",
        "cand-run",
        &"1".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v2",
        "t-reserved",
        "reserved",
        "cand-res",
        &"2".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v3",
        "t-cb-noreport",
        "complete_batch",
        "cand-cb-nr",
        &"3".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    // Category 1 negatives: early_stopped + report, invalid + report, redacted ticket
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-early",
        "early_stopped",
        "cand-early",
        &"4".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_v3("t-early", "early_stopped", "", &"4".repeat(64), None);
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-inv",
        "invalid",
        "cand-inv",
        &"5".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_v3("t-inv", "invalid", "", &"5".repeat(64), None);
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        &e05_id("evaluation_ticket_v2", "t-redacted"),
        &json!({"schema_version": "rsia.redacted.v1"}),
    )
    .await;

    // Category 2 positives: unapproved candidate with V3 CompleteBatch report & legacy V2 report
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-unapproved-v3",
        &json!({
            "id": "cand-unapproved-v3",
            "schema_version": "rsia.release_candidate.v2",
            "bundle_digest": "6".repeat(64),
        }),
    )
    .await;
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-unapproved-v3",
        "complete_batch",
        "cand-unapproved-v3",
        &"6".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_v3(
        "t-unapproved-v3",
        "complete_batch",
        "improved",
        &"6".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-unapproved-legacy",
        &json!({
            "id": "cand-unapproved-legacy",
            "schema_version": "rsia.release_candidate.v1",
            "bundle_digest": "7".repeat(64),
        }),
    )
    .await;
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v2",
        "t-unapproved-legacy",
        "complete_batch",
        "cand-unapproved-legacy",
        &"7".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_legacy("t-unapproved-legacy", &"7".repeat(64));
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    // Category 2 negative (redacted candidate with report)
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-redacted",
        &json!({"schema_version": "rsia.redacted.v1"}),
    )
    .await;
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-cand-redacted",
        "complete_batch",
        "cand-redacted",
        &"8".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_v3(
        "t-cand-redacted",
        "complete_batch",
        "improved",
        &"8".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    // Category 2 negative + Category 3 positives: approved & canary releases
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-approved",
        &json!({
            "id": "cand-approved",
            "schema_version": "rsia.release_candidate.v2",
            "bundle_digest": "9".repeat(64),
        }),
    )
    .await;
    let (id, body) = sample_ticket(
        "rsia.evaluation_ticket.v4",
        "t-approved",
        "complete_batch",
        "cand-approved",
        &"9".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;
    let (id, body) = sample_formal_report_v3(
        "t-approved",
        "complete_batch",
        "improved",
        &"9".repeat(64),
        None,
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id, &body)
        .await;

    for (rel_id, cand_id, prof_id, state) in [
        ("rel-approved", "cand-approved", "prof-1", "approved"),
        ("rel-canary", "cand-canary", "prof-2", "canary"),
        ("rel-active", "cand-active", "prof-3", "active"),
        ("rel-active-nopointer", "cand-active-np", "prof-4", "active"),
        ("rel-superseded", "cand-old", "prof-3", "superseded"),
        ("rel-rolled", "cand-rb", "prof-3", "rolled_back"),
        ("rel-revoked", "cand-rv", "prof-3", "revoked"),
    ] {
        fix.insert_object(
            &mut conn,
            "ns_a",
            "release",
            rel_id,
            &json!({
                "id": rel_id,
                "schema_version": "rsia.persistent_release.v1",
                "candidate_id": cand_id,
                "profile_id": prof_id,
                "bundle_digest": "a".repeat(64),
                "environment_digest": "b".repeat(64),
                "report_id": format!("rep-{rel_id}"),
                "state": state,
            }),
        )
        .await;
    }
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-prof-3",
        &json!({
            "id": "profile-pointer-prof-3",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "prof-3",
            "active_release_id": "rel-active",
            "active_bundle_digest": "a".repeat(64),
            "epoch": 2,
        }),
    )
    .await;
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    assert!(report.hard_blockers.is_empty(), "{report:?}");

    let cat1: Vec<(&str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::IssuedEvaluationTicketIncomplete {
                ticket_id,
                consequence,
                ..
            } => Some((ticket_id.as_str(), consequence.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        cat1.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec!["t-cb-noreport", "t-reserved", "t-running"],
        "{report:?}"
    );
    for (_, note) in &cat1 {
        let low = note.to_lowercase();
        assert!(low.contains("registration version append"), "{note}");
        assert!(
            low.contains("re-evaluated") && low.contains("re-approved"),
            "{note}"
        );
    }

    let cat2: Vec<(&str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::ReportedCandidateUnapproved {
                candidate_id,
                consequence,
                ..
            } => Some((candidate_id.as_str(), consequence.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        cat2.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec!["cand-unapproved-legacy", "cand-unapproved-v3"],
        "{report:?}"
    );
    for (_, note) in &cat2 {
        let low = note.to_lowercase();
        assert!(low.contains("registration version append"), "{note}");
        assert!(
            low.contains("re-evaluated") && low.contains("re-approved"),
            "{note}"
        );
    }

    let cat3: Vec<(&str, &str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::ReleaseUnactivated {
                release_id,
                state,
                consequence,
                ..
            } => Some((release_id.as_str(), state.as_str(), consequence.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        cat3.iter().map(|(id, s, _)| (*id, *s)).collect::<Vec<_>>(),
        vec![("rel-approved", "approved"), ("rel-canary", "canary")],
        "{report:?}"
    );
    for (_, _, note) in &cat3 {
        let low = note.to_lowercase();
        assert!(low.contains("registration version append"), "{note}");
        assert!(
            low.contains("re-evaluated") && low.contains("re-approved"),
            "{note}"
        );
    }

    let cat4: Vec<(&str, Option<&str>, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::ActiveFormalRelease {
                release_id,
                pointer_id,
                consequence,
                ..
            } => Some((
                release_id.as_str(),
                pointer_id.as_deref(),
                consequence.as_str(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(cat4.len(), 2, "{report:?}");
    assert_eq!(cat4[0].0, "rel-active");
    assert_eq!(cat4[0].1, Some("profile-pointer-prof-3"));
    assert!(cat4[0].2.to_lowercase().contains("roll back"));
    assert_eq!(cat4[1].0, "rel-active-nopointer");
    assert_eq!(cat4[1].1, None);
    assert!(cat4[1].2.to_lowercase().contains("roll back"));
}

#[tokio::test]
async fn category5_tool_definition_changed_detects_drift_and_passes_when_unchanged() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    let current_http = http_tool_source("PrepareV2");
    let old_http = http_tool_source("PrepareV1");
    let current_mcp = mcp_tool_source("v2 prepare descriptor");
    let old_mcp = mcp_tool_source("v1 prepare descriptor");
    let current_chat = registered_chat_wire_v1_tool_source();

    // Pointer 1: HTTP tool_source drifted (resolved via authenticated_bundle.v3)
    let b1 = "1".repeat(64);
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-http-old",
        &json!({
            "id": "profile-pointer-p-http-old",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-http-old",
            "active_release_id": "rel-http-old",
            "active_bundle_digest": b1,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-http-old",
        &json!({
            "id": "rel-http-old",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-1",
            "profile_id": "p-http-old",
            "bundle_digest": b1,
            "environment_digest": "a".repeat(64),
            "state": "active",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "auth-bundle-1",
        &json!({
            "id": "auth-bundle-1",
            "schema_version": "rsia.authenticated_bundle.v3",
            "bundle": {"digest": b1},
            "original_baseline": {
                "profile_id": "p-http-old",
                "environment_digest": "a".repeat(64),
                "system_snapshot": {
                    "schema_version": "rsia.system_snapshot.v3",
                    "tool_source": old_http,
                }
            }
        }),
    )
    .await;

    // Pointer 2: MCP tool_source drifted (resolved via formal_profile_selection -> frozen_compiler_profile.v2)
    let b2 = "2".repeat(64);
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-mcp-old",
        &json!({
            "id": "profile-pointer-p-mcp-old",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-mcp-old",
            "active_release_id": "rel-mcp-old",
            "active_bundle_digest": b2,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-mcp-old",
        &json!({
            "id": "rel-mcp-old",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-2",
            "profile_id": "p-mcp-old",
            "bundle_digest": b2,
            "environment_digest": "b".repeat(64),
            "state": "active",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "formal-profile-p-mcp-old",
        &json!({
            "id": "formal-profile-p-mcp-old",
            "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": "p-mcp-old",
            "registration_id": "fprof-mcp-old",
            "registration_digest": "c".repeat(64),
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-mcp-old",
        &json!({
            "id": "fprof-mcp-old",
            "schema_version": "rsia.frozen_compiler_profile.v2",
            "profile_id": "p-mcp-old",
            "environment_digest": "b".repeat(64),
            "system_snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "tool_source": old_mcp,
            }
        }),
    )
    .await;

    // Pointer 3: HTTP tool_source UNCHANGED (negative control)
    let b3 = "3".repeat(64);
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-http-same",
        &json!({
            "id": "profile-pointer-p-http-same",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-http-same",
            "active_release_id": "rel-http-same",
            "active_bundle_digest": b3,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-http-same",
        &json!({
            "id": "rel-http-same",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-3",
            "profile_id": "p-http-same",
            "bundle_digest": b3,
            "environment_digest": "d".repeat(64),
            "state": "active",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "formal-profile-p-http-same",
        &json!({
            "id": "formal-profile-p-http-same",
            "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": "p-http-same",
            "registration_id": "fprof-http-same",
            "registration_digest": "e".repeat(64),
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-http-same",
        &json!({
            "id": "fprof-http-same",
            "schema_version": "rsia.frozen_compiler_profile.v2",
            "profile_id": "p-http-same",
            "environment_digest": "d".repeat(64),
            "system_snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "tool_source": current_http,
            }
        }),
    )
    .await;

    // Pointer 4: Chat wire tool_source UNCHANGED (negative control)
    let b4 = "4".repeat(64);
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-chat-same",
        &json!({
            "id": "profile-pointer-p-chat-same",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-chat-same",
            "active_release_id": "rel-chat-same",
            "active_bundle_digest": b4,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-chat-same",
        &json!({
            "id": "rel-chat-same",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-4",
            "profile_id": "p-chat-same",
            "bundle_digest": b4,
            "environment_digest": "f".repeat(64),
            "state": "active",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-chat-same",
        &json!({
            "id": "fprof-chat-same",
            "schema_version": "rsia.frozen_compiler_profile.v2",
            "profile_id": "p-chat-same",
            "environment_digest": "f".repeat(64),
            "system_snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "tool_source": current_chat,
            }
        }),
    )
    .await;

    // Pointer 5: inactive pointer with old profile (negative control)
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-inactive",
        &json!({
            "id": "profile-pointer-p-inactive",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-inactive",
            "active_release_id": null,
            "active_bundle_digest": null,
            "epoch": 0,
        }),
    )
    .await;
    fix.close_clean(conn).await;

    let options = UpgradeScanOptions {
        now_ms: Some(FIXED_NOW_MS),
        current_tool_sources: vec![current_http, current_mcp, current_chat],
    };
    let report = scan_upgrade_directory_with_options(fix.path(), &options).await;
    assert!(report.hard_blockers.is_empty(), "{report:?}");

    let changed: Vec<(&str, &str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::ToolDefinitionChanged {
                pointer_id,
                domain,
                consequence,
                ..
            } => Some((pointer_id.as_str(), domain.as_str(), consequence.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        changed.iter().map(|(p, d, _)| (*p, *d)).collect::<Vec<_>>(),
        vec![
            ("profile-pointer-p-http-old", "http_protocol"),
            ("profile-pointer-p-mcp-old", "mcp_protocol"),
        ],
        "{report:?}"
    );
    for (_, _, note) in &changed {
        let low = note.to_lowercase();
        assert!(
            low.contains("re-promoted") && low.contains("roll back"),
            "{note}"
        );
    }
}

#[tokio::test]
async fn pinned_source_run_out_edges_zero_and_nonzero_fixtures() {
    // 1. Zero fixture: closure with non-run edges and node table with run outgoing_edge_count == 0
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
            .await;
        fix.insert_object(
            &mut conn,
            "ns_a",
            "artifact",
            "binding-clean",
            &json!({
                "schema_version": "rsia.persisted_compiler_binding.v2",
                "closure": {
                    "nodes": [
                        {"kind": "artifact", "id": "a1", "schema_version": "s", "content_digest": "a".repeat(64)},
                        {"kind": "run", "id": "r1", "schema_version": "s", "content_digest": "b".repeat(64)}
                    ],
                    "edges": [
                        {"from_kind": "artifact", "from_id": "a1", "to_kind": "run", "to_id": "r1"}
                    ],
                    "digest": "c".repeat(64)
                }
            }),
        )
        .await;
        let (tid, tbody) = sample_ticket(
            "rsia.evaluation_ticket.v4",
            "t-clean-nodes",
            "early_stopped",
            "cand-z",
            &"1".repeat(64),
            Some(json!([
                {"kind": "run", "id": "r1", "schema_version": "s", "logical_id": "r1", "content_digest": "b".repeat(64), "outgoing_edge_digest": "d".repeat(64), "outgoing_edge_count": 0},
                {"kind": "artifact", "id": "a1", "schema_version": "s", "logical_id": "a1", "content_digest": "a".repeat(64), "outgoing_edge_digest": "e".repeat(64), "outgoing_edge_count": 2}
            ])),
        );
        fix.insert_object(&mut conn, "ns_a", "artifact", &tid, &tbody)
            .await;
        let (rid, rbody) =
            sample_formal_report_v3("t-clean-nodes", "early_stopped", "", &"1".repeat(64), None);
        fix.insert_object(&mut conn, "ns_a", "artifact", &rid, &rbody)
            .await;
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.is_empty(), "{report:?}");
        assert!(report.confirmation_list.is_empty(), "{report:?}");
        assert!(report.confirmation_list_sha256.is_none());
        let notice = report.source_run_out_edge_downgrade_notice.to_lowercase();
        assert!(
            notice.contains("phase-1 kernel") && notice.contains("outgoing edge"),
            "{}",
            report.source_run_out_edge_downgrade_notice
        );
    }

    // 2. Non-zero fixture: closure edge from_kind=run + ticket node table + report node table; redacted ignored
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
            .await;

        fix.insert_object(
            &mut conn,
            "ns_a",
            "artifact",
            "auth-bundle-pinned",
            &json!({
                "schema_version": "rsia.authenticated_bundle.v3",
                "binding": {
                    "closure": {
                        "nodes": [],
                        "edges": [
                            {"from_kind": "run", "from_id": "run-pinned-1", "to_kind": "artifact", "to_id": "svc-run-1"},
                            {"from_kind": "artifact", "from_id": "a1", "to_kind": "run", "to_id": "run-pinned-1"}
                        ],
                        "digest": "c".repeat(64)
                    }
                }
            }),
        )
        .await;
        // Redacted closure must NOT trigger
        fix.insert_object(
            &mut conn,
            "ns_a",
            "artifact",
            "redacted-closure",
            &json!({
                "schema_version": "rsia.redacted.v1",
                "closure": {
                    "nodes": [],
                    "edges": [{"from_kind": "run", "from_id": "run-gone", "to_kind": "artifact", "to_id": "svc-gone"}],
                    "digest": "c".repeat(64)
                }
            }),
        )
        .await;

        let (tid, tbody) = sample_ticket(
            "rsia.evaluation_ticket.v4",
            "t-pinned",
            "early_stopped",
            "cand-p",
            &"1".repeat(64),
            Some(json!([
                {"kind": "run", "id": "run-pinned-2", "schema_version": "s", "logical_id": "run-pinned-2", "content_digest": "b".repeat(64), "outgoing_edge_digest": "d".repeat(64), "outgoing_edge_count": 2}
            ])),
        );
        fix.insert_object(&mut conn, "ns_a", "artifact", &tid, &tbody)
            .await;

        let (rid, rbody) = sample_formal_report_v3(
            "t-pinned",
            "early_stopped",
            "",
            &"1".repeat(64),
            Some(json!([
                {"kind": "run", "id": "run-pinned-3", "schema_version": "s", "logical_id": "run-pinned-3", "content_digest": "b".repeat(64), "outgoing_edge_digest": "d".repeat(64), "outgoing_edge_count": 1}
            ])),
        );
        fix.insert_object(&mut conn, "ns_a", "artifact", &rid, &rbody)
            .await;
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.is_empty(), "{report:?}");

        let edges: Vec<(&str, &str, Option<&str>, Option<u64>)> = report
            .confirmation_list
            .iter()
            .filter_map(|item| match item {
                UpgradeConfirmationItem::PinnedSourceRunOutEdge {
                    source,
                    run_id,
                    target,
                    outgoing_edge_count,
                    ..
                } => Some((
                    source.as_str(),
                    run_id.as_str(),
                    target.as_deref(),
                    *outgoing_edge_count,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(edges.len(), 3, "{report:?}");
        assert!(edges.contains(&(
            "typed_closure_edge",
            "run-pinned-1",
            Some("artifact:svc-run-1"),
            None
        )));
        assert!(edges.contains(&("ticket_node_table", "run-pinned-2", None, Some(2))));
        assert!(edges.contains(&("report_node_table", "run-pinned-3", None, Some(1))));
        assert!(report.confirmation_list_sha256.is_some());
    }
}

#[tokio::test]
async fn confirmation_list_sha256_is_deterministic_and_enforces_exact_accept_listed() {
    let build_all = |reverse: bool| async move {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        let current_http = http_tool_source("PrepareV2");
        let old_http = http_tool_source("PrepareV1");

        let mut ops: Vec<(&str, &str, &str, Value)> = vec![
            ("ns_null", "artifact", "n-null", json!({"watermark": null})),
            (
                "ns_a",
                "release",
                "rel-approved",
                json!({
                    "id": "rel-approved",
                    "schema_version": "rsia.persistent_release.v1",
                    "candidate_id": "cand-ok",
                    "profile_id": "p-app",
                    "state": "approved",
                }),
            ),
            (
                "ns_a",
                "release",
                "rel-act",
                json!({
                    "id": "rel-act",
                    "schema_version": "rsia.persistent_release.v1",
                    "candidate_id": "cand-act",
                    "profile_id": "p-act",
                    "bundle_digest": "1".repeat(64),
                    "environment_digest": "2".repeat(64),
                    "state": "active",
                }),
            ),
            (
                "ns_a",
                "pointer",
                "profile-pointer-p-act",
                json!({
                    "id": "profile-pointer-p-act",
                    "schema_version": "rsia.profile_pointer.v1",
                    "profile_id": "p-act",
                    "active_release_id": "rel-act",
                    "active_bundle_digest": "1".repeat(64),
                    "epoch": 1,
                }),
            ),
            (
                "ns_a",
                "artifact",
                "fprof-act",
                json!({
                    "id": "fprof-act",
                    "schema_version": "rsia.frozen_compiler_profile.v2",
                    "profile_id": "p-act",
                    "environment_digest": "2".repeat(64),
                    "system_snapshot": {
                        "schema_version": "rsia.system_snapshot.v3",
                        "tool_source": old_http,
                    }
                }),
            ),
            (
                "ns_a",
                "artifact",
                "pinned-closure",
                json!({
                    "closure": {
                        "nodes": [],
                        "edges": [{"from_kind": "run", "from_id": "r-edge", "to_kind": "artifact", "to_id": "svc-1"}],
                        "digest": "9".repeat(64)
                    }
                }),
            ),
        ];
        let (tid1, tbody1) = sample_ticket(
            "rsia.evaluation_ticket.v4",
            "t-open",
            "running",
            "cand-open",
            &"3".repeat(64),
            None,
        );
        let (tid2, tbody2) = sample_ticket(
            "rsia.evaluation_ticket.v4",
            "t-rep",
            "complete_batch",
            "cand-rep",
            &"4".repeat(64),
            None,
        );
        let (rid2, rbody2) =
            sample_formal_report_v3("t-rep", "complete_batch", "improved", &"4".repeat(64), None);

        fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
            .await;
        if reverse {
            ops.reverse();
        }
        for (ns, kind, id, body) in &ops {
            fix.insert_object(&mut conn, ns, kind, id, body).await;
        }
        fix.insert_object(&mut conn, "ns_a", "artifact", &tid1, &tbody1)
            .await;
        fix.insert_object(&mut conn, "ns_a", "artifact", &tid2, &tbody2)
            .await;
        fix.insert_object(&mut conn, "ns_a", "artifact", &rid2, &rbody2)
            .await;
        fix.close_clean(conn).await;

        let options = UpgradeScanOptions {
            now_ms: Some(FIXED_NOW_MS),
            current_tool_sources: vec![current_http],
        };
        let report = scan_upgrade_directory_with_options(fix.path(), &options).await;
        (fix, report)
    };

    let (fix_a, report_a) = build_all(false).await;
    let (_fix_b, report_b) = build_all(true).await;

    assert!(report_a.hard_blockers.is_empty(), "{report_a:?}");
    assert_eq!(report_a.confirmation_list.len(), 7, "{report_a:?}");
    assert_eq!(report_a.confirmation_list, report_b.confirmation_list);
    assert_eq!(
        report_a.confirmation_list_sha256,
        report_b.confirmation_list_sha256
    );

    let sha = report_a
        .confirmation_list_sha256
        .as_deref()
        .expect("list sha256");
    assert_eq!(sha.len(), 64);
    assert!(
        sha.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        confirmation_list_digest(&report_a.confirmation_list).unwrap(),
        Some(sha.to_owned())
    );
    assert_eq!(
        canonical_fingerprint(&report_a.confirmation_list).unwrap(),
        sha
    );

    // Exact acceptance matching
    assert!(report_a.has_confirmation_items());
    assert!(!report_a.confirmation_accepted(None));
    assert!(!report_a.confirmation_accepted(Some("")));
    assert!(!report_a.confirmation_accepted(Some(&"0".repeat(64))));
    assert!(report_a.confirmation_accepted(Some(sha)));

    // Mutating one item changes the confirmation_list_sha256
    let mut conn = fix_a.open_rw().await;
    fix_a
        .insert_object(
            &mut conn,
            "ns_null",
            "artifact",
            "n-null-2",
            &json!({"revoke_watermark": null}),
        )
        .await;
    fix_a.close_clean(conn).await;

    let options = UpgradeScanOptions {
        now_ms: Some(FIXED_NOW_MS),
        current_tool_sources: vec![http_tool_source("PrepareV2")],
    };
    let report_mutated = scan_upgrade_directory_with_options(fix_a.path(), &options).await;
    assert_ne!(
        report_mutated.confirmation_list_sha256.as_deref(),
        Some(sha)
    );
    assert!(!report_mutated.confirmation_accepted(Some(sha)));

    // Empty confirmation list accepts None
    let clean = Phase1Fixture::new().await;
    let clean_report = scan_upgrade_directory_at(clean.path(), FIXED_NOW_MS).await;
    assert!(!clean_report.has_confirmation_items());
    assert!(clean_report.confirmation_list_sha256.is_none());
    assert!(clean_report.confirmation_accepted(None));
    let _ = hash(b"ok");
}

#[tokio::test]
async fn duplicate_key_strict_parse_failures_hard_block_instead_of_dropping_confirmations() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // Exact review repro: approved release with duplicate "state":"approved" key
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'release', 'rel-dup', 'admin',
           '{\"id\":\"rel-dup\",\"schema_version\":\"rsia.persistent_release.v1\",\"candidate_id\":\"c1\",\"profile_id\":\"p1\",\"state\":\"approved\",\"state\":\"approved\"}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key release");

    // Duplicate-key JSON in artifact, candidate, pointer, and run (out-edge scan)
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'artifact', 'art-dup', 'admin', '{\"id\":\"art-dup\",\"k\":1,\"k\":2}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key artifact");
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'candidate', 'cand-dup', 'admin', '{\"id\":\"cand-dup\",\"k\":1,\"k\":2}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key candidate");
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'pointer', 'ptr-dup', 'admin', '{\"id\":\"ptr-dup\",\"k\":1,\"k\":2}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key pointer");
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'run', 'run-dup', 'admin', '{\"id\":\"run-dup\",\"k\":1,\"k\":2}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key run");
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    let serialized = serde_json::to_value(&report).expect("serialize");
    let blockers = serialized["hard_blockers"].as_array().expect("blockers");

    for (kind, id) in [
        ("release", "rel-dup"),
        ("artifact", "art-dup"),
        ("candidate", "cand-dup"),
        ("pointer", "ptr-dup"),
        ("run", "run-dup"),
    ] {
        assert!(
            blockers.iter().any(|b| {
                b["code"] == "unparseable_object_record"
                    && b["namespace"] == "ns_a"
                    && b["kind"] == kind
                    && b["id"] == id
            }),
            "duplicate-key {kind}/{id} must hard-block instead of skipping: {serialized}"
        );
    }
}

#[tokio::test]
async fn unresolved_pointer_tool_source_and_pointer_active_backfill_are_listed() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // 1. Pointer whose release exists with state != "active" (tests :1909 backfill branch!)
    //    AND whose tool_source is completely absent (tests unresolved source listing!).
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-backfill-active",
        &json!({
            "id": "rel-backfill-active",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-bf",
            "profile_id": "p-bf",
            "bundle_digest": "a".repeat(64),
            "environment_digest": "b".repeat(64),
            "state": "approved",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-bf",
        &json!({
            "id": "profile-pointer-p-bf",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-bf",
            "active_release_id": "rel-backfill-active",
            "active_bundle_digest": "a".repeat(64),
            "epoch": 1,
        }),
    )
    .await;

    // 2. Active pointer whose stored tool_source has a domain NOT in current_tool_sources
    let b_unknown = "c".repeat(64);
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-unknown-dom",
        &json!({
            "id": "rel-unknown-dom",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "cand-ud",
            "profile_id": "p-ud",
            "bundle_digest": b_unknown,
            "environment_digest": "d".repeat(64),
            "state": "active",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-ud",
        &json!({
            "id": "profile-pointer-p-ud",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-ud",
            "active_release_id": "rel-unknown-dom",
            "active_bundle_digest": b_unknown,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-ud",
        &json!({
            "id": "fprof-ud",
            "schema_version": "rsia.frozen_compiler_profile.v2",
            "profile_id": "p-ud",
            "environment_digest": "d".repeat(64),
            "system_snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "tool_source": {
                    "schema_version": TOOL_SOURCE_SCHEMA,
                    "domain": "custom_retired_domain",
                    "producer_id": "custom",
                    "producer_version": "v1",
                    "definitions": []
                }
            }
        }),
    )
    .await;

    // 3. Pointer referencing a redacted release must NOT emit ActiveFormalRelease or ToolDefinitionChanged
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-redacted",
        &json!({"id": "rel-redacted", "schema_version": "rsia.redacted.v1"}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p-red",
        &json!({
            "id": "profile-pointer-p-red",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-red",
            "active_release_id": "rel-redacted",
            "active_bundle_digest": "e".repeat(64),
            "epoch": 1,
        }),
    )
    .await;
    fix.close_clean(conn).await;

    let options = UpgradeScanOptions {
        now_ms: Some(FIXED_NOW_MS),
        current_tool_sources: vec![
            http_tool_source("PrepareV2"),
            mcp_tool_source("v2 prepare"),
            registered_chat_wire_v1_tool_source(),
        ],
    };
    let report = scan_upgrade_directory_with_options(fix.path(), &options).await;
    assert!(report.hard_blockers.is_empty(), "{report:?}");

    // Pointer backfill active check (:1909)
    assert!(
        report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ActiveFormalRelease { release_id, pointer_id, .. }
            if release_id == "rel-backfill-active"
                && pointer_id.as_deref() == Some("profile-pointer-p-bf")
        )),
        "pointer pointing to non-active release must backfill ActiveFormalRelease: {report:?}"
    );
    assert!(
        !report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ActiveFormalRelease { release_id, .. }
            if release_id == "rel-redacted"
        )),
        "redacted release must not emit ActiveFormalRelease: {report:?}"
    );

    // Unresolved tool source (missing profile/bundle)
    assert!(
        report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ToolDefinitionChanged { pointer_id, consequence, .. }
            if pointer_id == "profile-pointer-p-bf"
                && consequence.to_lowercase().contains("could not be resolved")
        )),
        "missing tool source on active pointer must be listed: {report:?}"
    );

    // Unresolved tool source (domain not in current_tool_sources)
    assert!(
        report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ToolDefinitionChanged { pointer_id, domain, consequence, .. }
            if pointer_id == "profile-pointer-p-ud"
                && domain == "custom_retired_domain"
                && consequence.to_lowercase().contains("could not be resolved")
        )),
        "domain absent from current_tool_sources must be listed: {report:?}"
    );

    // Redacted release pointer must not emit ToolDefinitionChanged
    assert!(
        !report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ToolDefinitionChanged { pointer_id, .. }
            if pointer_id == "profile-pointer-p-red"
        )),
        "{report:?}"
    );
}

#[tokio::test]
async fn body_response_and_payload_scans_stream_without_fetch_all() {
    // 1. Source-level guard: no SQL query reading body, response, or payload in
    //    upgrade_scan.rs may use `.fetch_all(`.
    let source = include_str!("../src/upgrade_scan.rs");
    let code_only: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut cursor = 0usize;
    while let Some(rel) = code_only[cursor..].find(".fetch_all(") {
        let pos = cursor + rel;
        let window_start = code_only[..pos]
            .rfind("sqlx::query")
            .unwrap_or(pos.saturating_sub(400));
        let snippet = &code_only[window_start..pos];
        for forbidden_col in ["body", "response", "payload"] {
            assert!(
                !snippet.contains(forbidden_col),
                "upgrade_scan.rs must not use fetch_all on {forbidden_col} column:\n{snippet}"
            );
        }
        cursor = pos + ".fetch_all(".len();
    }

    // 2. Functional streaming verification across multiple large objects,
    //    idempotency responses, and audit rows.
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    let pad = "p".repeat(128 * 1024);
    for i in 0..4 {
        fix.insert_object(
            &mut conn,
            "ns_stream",
            "artifact",
            &format!("big-{i}"),
            &json!({
                "id": format!("big-{i}"),
                "pad": pad,
                "watermark": if i == 2 { Value::Null } else { json!(0) },
            }),
        )
        .await;
    }
    fix.insert_idempotency(
        &mut conn,
        "ns_stream",
        "admin-s",
        "op.big",
        "rk-big",
        &json!({"pad": pad, "revoke_watermark": null}),
    )
    .await;
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    assert!(report.hard_blockers.is_empty(), "{report:?}");
    let null_refs: Vec<(&str, &str)> = report
        .confirmation_list
        .iter()
        .filter_map(|item| match item {
            UpgradeConfirmationItem::NullWatermarkRecord {
                source_table,
                record_ref,
                ..
            } => Some((source_table.as_str(), record_ref.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        null_refs,
        vec![
            ("idempotency", "admin-s:op.big:rk-big"),
            ("objects", "artifact:big-2"),
        ],
        "{report:?}"
    );
}

#[tokio::test]
async fn malformed_confirmation_family_rows_hard_block_while_unrelated_artifacts_skip() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // 1. Ticket family: missing id, unrecognized version (v9), unrecognized lifecycle,
    //    unrecognized envelope record_kind, bare un-enveloped ticket schema.
    let (id_t_noid, body_t_noid) = envelope(
        "evaluation_ticket_v2",
        "t-missing-id",
        json!({
            "schema_version": "rsia.evaluation_ticket.v4",
            "lifecycle": "running",
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_t_noid, &body_t_noid)
        .await;

    let (id_t_v9, body_t_v9) = envelope(
        "evaluation_ticket_v2",
        "t-v9",
        json!({
            "schema_version": "rsia.evaluation_ticket.v9_SECRET_VER",
            "id": "t-v9",
            "lifecycle": "running",
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_t_v9, &body_t_v9)
        .await;

    let (id_t_lc, body_t_lc) = envelope(
        "evaluation_ticket_v2",
        "t-bad-lc",
        json!({
            "schema_version": "rsia.evaluation_ticket.v4",
            "id": "t-bad-lc",
            "lifecycle": "SECRET_BOGUS_LIFECYCLE",
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_t_lc, &body_t_lc)
        .await;

    let (id_t_rk, body_t_rk) = envelope(
        "evaluation_ticket_v9",
        "t-rk-v9",
        json!({
            "schema_version": "rsia.evaluation_ticket.v4",
            "id": "t-rk-v9",
            "lifecycle": "running",
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_t_rk, &body_t_rk)
        .await;

    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "t-bare-v9",
        &json!({
            "schema_version": "rsia.evaluation_ticket.v9",
            "id": "t-bare-v9",
            "lifecycle": "running",
        }),
    )
    .await;

    // 2. Formal report family: missing variant (V3 & legacy), bad variant type,
    //    unrecognized payload schema_version (v9), missing record_kind on envelope.
    let (id_r_novar, body_r_novar) = envelope(
        "formal_evaluation_v2",
        "rep-no-variant",
        json!({
            "schema_version": "rsia.formal_evaluation.v3",
            "result": {
                "ticket_id": "t-1",
            },
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_r_novar, &body_r_novar)
        .await;

    let (id_r_legacy_novar, body_r_legacy_novar) = envelope(
        "formal_evaluation_v2",
        "rep-legacy-no-variant",
        json!({
            "ticket_id": "t-2",
        }),
    );
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        &id_r_legacy_novar,
        &body_r_legacy_novar,
    )
    .await;

    let (id_r_badvar, body_r_badvar) = envelope(
        "formal_evaluation_v2",
        "rep-bad-variant",
        json!({
            "schema_version": "rsia.formal_evaluation.v3",
            "result": {
                "ticket_id": "t-3",
                "variant": "SECRET_BOGUS_VARIANT",
            },
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_r_badvar, &body_r_badvar)
        .await;

    let (id_r_v9, body_r_v9) = envelope(
        "formal_evaluation_v2",
        "rep-v9",
        json!({
            "schema_version": "rsia.formal_evaluation.v9_SECRET_REP",
            "result": {
                "ticket_id": "t-4",
                "variant": "complete_batch",
            },
        }),
    );
    fix.insert_object(&mut conn, "ns_a", "artifact", &id_r_v9, &body_r_v9)
        .await;

    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "env-missing-rk",
        &json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "id": "env-missing-rk",
            "payload": {},
        }),
    )
    .await;

    // 3. Release family: missing state, state=7, state=bogus, missing profile_id,
    //    unrecognized schema_version (v9).
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-no-state",
        &json!({
            "id": "rel-no-state",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "c1",
            "profile_id": "p1",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-state-int",
        &json!({
            "id": "rel-state-int",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "c2",
            "profile_id": "p1",
            "state": 7,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-state-bogus",
        &json!({
            "id": "rel-state-bogus",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "c3",
            "profile_id": "p1",
            "state": "SECRET_BOGUS_STATE",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-no-profile",
        &json!({
            "id": "rel-no-profile",
            "schema_version": "rsia.persistent_release.v1",
            "candidate_id": "c4",
            "state": "approved",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "release",
        "rel-v9",
        &json!({
            "id": "rel-v9",
            "schema_version": "rsia.persistent_release.v9_SECRET_REL",
            "candidate_id": "c5",
            "profile_id": "p1",
            "state": "approved",
        }),
    )
    .await;

    // 4. Pointer family: missing profile_id, active_release_id wrong type (7),
    //    missing active_release_id, unrecognized schema_version (v9).
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "ptr-no-profile",
        &json!({
            "id": "ptr-no-profile",
            "schema_version": "rsia.profile_pointer.v1",
            "active_release_id": "rel-1",
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "ptr-bad-active",
        &json!({
            "id": "ptr-bad-active",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p1",
            "active_release_id": 7,
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "ptr-no-active",
        &json!({
            "id": "ptr-no-active",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p1",
            "epoch": 1,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "ptr-v9",
        &json!({
            "id": "ptr-v9",
            "schema_version": "rsia.profile_pointer.v9_SECRET_PTR",
            "profile_id": "p1",
            "active_release_id": "rel-1",
            "epoch": 1,
        }),
    )
    .await;

    // 5. Candidate family: missing bundle_digest, wrong-type bundle_digest,
    //    unrecognized schema_version (v9), kind='candidate' missing schema_version.
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-no-digest",
        &json!({
            "id": "cand-no-digest",
            "schema_version": "rsia.release_candidate.v2",
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-bad-digest",
        &json!({
            "id": "cand-bad-digest",
            "schema_version": "rsia.release_candidate.v2",
            "bundle_digest": 77,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cand-v9",
        &json!({
            "id": "cand-v9",
            "schema_version": "rsia.release_candidate.v9_SECRET_CAND",
            "bundle_digest": "a".repeat(64),
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "candidate",
        "cand-no-schema",
        &json!({
            "id": "cand-no-schema",
            "bundle_digest": "b".repeat(64),
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "candidate",
        "cand-proposal-non-object",
        &json!({
            "id": "cand-proposal-non-object",
            "proposal": 7,
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "candidate",
        "cand-unknown-schema-with-proposal",
        &json!({
            "id": "cand-unknown-schema-with-proposal",
            "schema_version": "rsia.unknown_candidate.v9_SECRET_CAND2",
            "proposal": {"kind": "skill"},
        }),
    )
    .await;

    // Counterexamples (must NEVER hard-block!): ordinary Phase-1 skill proposal
    // (`kind='candidate'`, no `schema_version`, `proposal` object), evaluation
    // ticket issue receipt envelope (`evaluation_ticket_issue_receipt_v1`),
    // unrelated artifacts, unrelated typed_artifact_envelope record_kind, valid
    // inactive pointer (active_release_id: null), and redacted rows across all
    // families.
    fix.insert_object(
        &mut conn,
        "ns_a",
        "candidate",
        "ordinary-skill-proposal",
        &json!({
            "id": "ordinary-skill-proposal",
            "owner": "agent-a",
            "digest": "c".repeat(64),
            "proposal": {
                "request_key": "prop-1",
                "run_id": "run-1",
                "kind": "skill",
                "parent_snapshot": "snap-1",
                "hypothesis": "narrow hypothesis",
                "applicability": "reference host",
                "counterexample": "other hosts",
                "content": "read higher priority config first",
                "evidence_refs": [],
                "dependencies": [],
            },
            "state": "proposed",
            "improver_version": "unavailable",
            "evaluation_id": null,
            "approved_by": null,
            "created_at": 1,
        }),
    )
    .await;
    let (id_ticket_receipt, body_ticket_receipt) = envelope(
        "evaluation_ticket_issue_receipt_v1",
        "t-receipt-1",
        json!({
            "schema_version": "rsia.evaluation_ticket_issue_receipt.v1",
            "ticket_id": "t-1",
        }),
    );
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        &id_ticket_receipt,
        &body_ticket_receipt,
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "unrelated-plain",
        &json!({"id": "unrelated-plain", "note": "arbitrary payload", "count": 7}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "unrelated-schema",
        &json!({
            "id": "unrelated-schema",
            "schema_version": "rsia.unrelated_custom_artifact.v1",
            "anything": 42,
        }),
    )
    .await;
    let (id_other_env, body_other_env) = envelope(
        "evaluation_resource_evidence_v1",
        "res-ev-1",
        json!({"unrelated_field": true}),
    );
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        &id_other_env,
        &body_other_env,
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "ptr-valid-inactive",
        &json!({
            "id": "ptr-valid-inactive",
            "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p-inactive",
            "active_release_id": null,
            "active_bundle_digest": null,
            "epoch": 0,
        }),
    )
    .await;
    for (red_kind, red_id) in [
        ("artifact", "red-art"),
        ("candidate", "red-cand"),
        ("release", "red-rel"),
        ("pointer", "red-ptr"),
    ] {
        fix.insert_object(
            &mut conn,
            "ns_a",
            red_kind,
            red_id,
            &json!({"id": red_id, "schema_version": "rsia.redacted.v1"}),
        )
        .await;
    }
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    let serialized = serde_json::to_value(&report).expect("serialize");
    let blockers = serialized["hard_blockers"].as_array().expect("blockers");

    let expected_cases: &[(&str, &str, &str)] = &[
        ("artifact", &id_t_noid, "payload.id"),
        ("artifact", &id_t_v9, "payload.schema_version"),
        ("artifact", &id_t_lc, "payload.lifecycle"),
        ("artifact", &id_t_rk, "record_kind"),
        ("artifact", "t-bare-v9", "schema_version"),
        ("artifact", &id_r_novar, "payload.result.variant"),
        ("artifact", &id_r_legacy_novar, "payload.variant"),
        ("artifact", &id_r_badvar, "payload.result.variant"),
        ("artifact", &id_r_v9, "payload.schema_version"),
        ("artifact", "env-missing-rk", "record_kind"),
        ("release", "rel-no-state", "state"),
        ("release", "rel-state-int", "state"),
        ("release", "rel-state-bogus", "state"),
        ("release", "rel-no-profile", "profile_id"),
        ("release", "rel-v9", "schema_version"),
        ("pointer", "ptr-no-profile", "profile_id"),
        ("pointer", "ptr-bad-active", "active_release_id"),
        ("pointer", "ptr-no-active", "active_release_id"),
        ("pointer", "ptr-v9", "schema_version"),
        ("artifact", "cand-no-digest", "bundle_digest"),
        ("artifact", "cand-bad-digest", "bundle_digest"),
        ("artifact", "cand-v9", "schema_version"),
        ("candidate", "cand-no-schema", "schema_version"),
        ("candidate", "cand-proposal-non-object", "proposal"),
        (
            "candidate",
            "cand-unknown-schema-with-proposal",
            "schema_version",
        ),
    ];

    for &(exp_kind, exp_id, exp_field) in expected_cases {
        assert!(
            blockers.iter().any(|b| {
                b["code"] == "unparseable_object_record"
                    && b["namespace"] == "ns_a"
                    && b["kind"] == exp_kind
                    && b["id"] == exp_id
                    && b["detail"].as_str().is_some_and(|d| d.contains(exp_field))
            }),
            "expected UnparseableObjectRecord for ({exp_kind}, {exp_id}) naming `{exp_field}`: {serialized}"
        );
    }

    // Counterexamples must NOT produce any hard blocker (and ordinary skill
    // proposals must not enter confirmation_list either).
    for skip_id in [
        "ordinary-skill-proposal",
        id_ticket_receipt.as_str(),
        "unrelated-plain",
        "unrelated-schema",
        id_other_env.as_str(),
        "ptr-valid-inactive",
        "red-art",
        "red-cand",
        "red-rel",
        "red-ptr",
    ] {
        assert!(
            !blockers.iter().any(|b| b["id"] == skip_id),
            "non-family/redacted row `{skip_id}` must be skipped, not hard-blocked: {serialized}"
        );
    }
    assert!(
        !serde_json::to_string(&report.confirmation_list)
            .unwrap()
            .contains("ordinary-skill-proposal"),
        "ordinary skill proposal must not enter confirmation_list: {serialized}"
    );

    // No field values may ever leak into detail strings.
    let serialized_text = serialized.to_string();
    for secret in [
        "SECRET_VER",
        "SECRET_BOGUS_LIFECYCLE",
        "SECRET_BOGUS_VARIANT",
        "SECRET_REP",
        "SECRET_BOGUS_STATE",
        "SECRET_REL",
        "SECRET_PTR",
        "SECRET_CAND",
        "SECRET_CAND2",
    ] {
        assert!(
            !serialized_text.contains(secret),
            "field value `{secret}` leaked into scan report: {serialized_text}"
        );
    }
}
