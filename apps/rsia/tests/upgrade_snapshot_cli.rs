//! End-to-end real-binary integration tests for `rsia upgrade-snapshot`
//! (`plan2:AM-59`, `plan2:D-119`, `plan2:A1-21`).

use evo_core::contract::{MODEL_TOOLS, TOOL_SOURCE_SCHEMA, ToolSourceV1};
use evo_core::{fingerprint, hash};
use evo_engine::data_directory_lock::DataDirectoryLock;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const FIXED_TS_S: i64 = 1_759_000_000;
static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("apps")
        .parent()
        .expect("repo")
        .to_path_buf()
}

struct Phase1Fixture {
    root: PathBuf,
}

impl Phase1Fixture {
    fn new(label: &str) -> Self {
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp_dir");
        let root = base.join(format!(
            "rsia-upgsnap-cli-{label}-{}-{seq}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("mkdir fixture");
        #[cfg(unix)]
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod dir");

        let db_path = root.join("rsia.sqlite3");
        let mig_dir = repo_root().join("crates/evo-storage/migrations");
        run_python(
            r#"
import hashlib, pathlib, sqlite3, sys
db_path = pathlib.Path(sys.argv[1])
mig_dir = pathlib.Path(sys.argv[2])
con = sqlite3.connect(db_path)
con.execute("PRAGMA journal_mode = WAL;")
con.execute("PRAGMA foreign_keys = ON;")
con.execute("""CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
)""")
for sql_file in sorted(mig_dir.glob("*.sql")):
    ver_str, desc = sql_file.stem.split("_", 1)
    ver = int(ver_str)
    if ver > 8:
        continue
    raw = sql_file.read_bytes()
    checksum = hashlib.sha384(raw).digest()
    con.executescript(raw.decode("utf-8"))
    con.execute(
        "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time) VALUES(?, ?, 1, ?, 1)",
        (ver, desc.replace("_", " "), sqlite3.Binary(checksum)),
    )
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
con.close()
"#,
            &[db_path.to_str().unwrap(), mig_dir.to_str().unwrap()],
        );
        let _ = fs::remove_file(root.join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(root.join("rsia.sqlite3-shm"));
        #[cfg(unix)]
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("chmod db");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("rsia.sqlite3")
    }

    fn exec_sql(&self, sql: &str, params: &[Value]) {
        let params_json = serde_json::to_string(params).expect("params json");
        run_python(
            r#"
import json, pathlib, sqlite3, sys
db_path, sql, params_raw = sys.argv[1], sys.argv[2], sys.argv[3]
con = sqlite3.connect(db_path)
con.execute("PRAGMA foreign_keys = ON;")
con.execute(sql, json.loads(params_raw))
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
con.close()
for suffix in ("-wal", "-shm"):
    p = pathlib.Path(db_path + suffix)
    if p.exists():
        p.unlink()
"#,
            &[self.db_path().to_str().unwrap(), sql, &params_json],
        );
    }

    fn query_scalar_text(&self, sql: &str) -> String {
        run_python(
            r#"
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
row = con.execute(sys.argv[2]).fetchone()
con.close()
print("" if row is None or row[0] is None else str(row[0]), end="")
"#,
            &[self.db_path().to_str().unwrap(), sql],
        )
    }

    fn insert_object(&self, ns: &str, kind: &str, id: &str, body: &Value) {
        let text = serde_json::to_string(body).expect("json");
        self.exec_sql(
            "INSERT INTO objects(namespace, kind, id, owner, body) VALUES(?, ?, ?, 'admin', ?)",
            &[json!(ns), json!(kind), json!(id), json!(text)],
        );
    }

    fn insert_watermark(&self, ns: &str, seq: i64, digest: &str) {
        self.exec_sql(
            "INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, ?, ?)",
            &[json!(ns), json!(seq), json!(digest)],
        );
    }

    fn insert_idempotency(&self, ns: &str, actor: &str, op: &str, key: &str, response: &Value) {
        let text = serde_json::to_string(response).expect("json");
        self.exec_sql(
            "INSERT INTO idempotency(namespace, actor, operation, request_key, payload_hash, subject_id, response, redacted)
             VALUES(?, ?, ?, ?, ?, 'subj-1', ?, 0)",
            &[
                json!(ns),
                json!(actor),
                json!(op),
                json!(key),
                json!("a".repeat(64)),
                json!(text),
            ],
        );
    }
}

impl Drop for Phase1Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_python(script: &str, args: &[&str]) -> String {
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .args(args)
        .output()
        .expect("run python3");
    assert!(
        out.status.success(),
        "python3 helper failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

fn rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(rsia_bin())
        .arg("upgrade-snapshot")
        .args(args)
        .output()
        .expect("run rsia upgrade-snapshot")
}

fn parse_single_line_json(output: &Output) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("utf8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must be exactly one JSON line; got stdout={stdout:?} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(lines[0]).expect("stdout must be valid JSON")
}

fn db_and_backups_digest(dir: &Path) -> (String, BTreeMap<String, Vec<u8>>) {
    let db_sha = hash(&fs::read(dir.join("rsia.sqlite3")).expect("read db"));
    let mut backups = BTreeMap::new();
    let backups_dir = dir.join("backups");
    if backups_dir.exists() {
        for entry in fs::read_dir(&backups_dir).expect("read backups") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let data = if entry.path().is_file() {
                fs::read(entry.path()).unwrap_or_default()
            } else {
                b"<dir>".to_vec()
            };
            backups.insert(name, data);
        }
    }
    (db_sha, backups)
}

#[test]
fn cli_normal_path_check_mode_capacity_full_and_arg_errors() {
    // 1. Parameter errors exit 2
    for bad_args in [
        vec!["--data-dir", "/tmp/nonexistent"],
        vec!["--data-dir", "/tmp/nonexistent", "--name", "../escape"],
        vec![
            "--data-dir",
            "/tmp/nonexistent",
            "--name",
            "ok",
            "--accept-listed",
            "not-hex",
        ],
    ] {
        let out = run_cli(&bad_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={bad_args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Missing data-dir refuses with exit 1 and creates nothing
    let missing_dir = std::env::temp_dir().join(format!(
        "rsia-upgsnap-missing-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let out = run_cli(&[
        "--data-dir",
        missing_dir.to_str().unwrap(),
        "--name",
        "snap-1",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!missing_dir.exists(), "must not create missing data-dir");

    // 3. Clean DB + Event cap: --check exits 0 with zero writes; real run exits 0
    let fix = Phase1Fixture::new("normal-event-cap");
    fix.insert_object("ns_clean", "artifact", "a1", &json!({"ok": true}));
    fix.insert_object(
        "ns_clean",
        "artifact",
        "imp-1",
        &json!({
            "schema_version": "rsia.e16.import_result.v3",
            "payload": { "aggregate_summary": { "total_events": 10000 } }
        }),
    );

    let before = db_and_backups_digest(fix.path());
    let check_out = run_cli(&[
        "--data-dir",
        fix.path().to_str().unwrap(),
        "--name",
        "snap-clean",
        "--check",
    ]);
    assert_eq!(check_out.status.code(), Some(0));
    let check_json = parse_single_line_json(&check_out);
    assert_eq!(check_json["check_only"], true);
    assert_eq!(check_json["exit_code"], 0);
    let cap_adv = check_json["capacity_full_advisories"].as_array().unwrap();
    assert_eq!(cap_adv.len(), 1);
    assert_eq!(cap_adv[0]["item"], "Event");
    assert!(
        cap_adv[0]["upgrade_effect"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("new runs")
    );
    assert_eq!(before, db_and_backups_digest(fix.path()));

    let run_out = run_cli(&[
        "--data-dir",
        fix.path().to_str().unwrap(),
        "--name",
        "snap-clean",
    ]);
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json = parse_single_line_json(&run_out);
    assert_eq!(run_json["exit_code"], 0);
    assert_eq!(run_json["backfilled_namespaces"], json!(["ns_clean"]));
    assert!(
        fix.path()
            .join("backups/snap-clean/backup-manifest.json")
            .exists()
    );
    assert!(
        fix.path()
            .join("backups/snap-clean.revoke-delta.json")
            .exists()
    );

    // 4. Skill cap advisory on --check also keeps exit code 0
    let fix_skill = Phase1Fixture::new("skill-cap");
    run_python(
        r#"
import json, pathlib, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
digest = "e" * 64
con.executemany(
    "INSERT INTO objects(namespace, kind, id, owner, body) VALUES('ns_s', 'artifact', ?, 'admin', ?)",
    [(f"rc-{i}", json.dumps({"id": f"rc-{i}", "schema_version": "rsia.release_candidate.v2", "bundle_digest": digest})) for i in range(1000)],
)
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
con.close()
for s in ("-wal", "-shm"):
    p = pathlib.Path(sys.argv[1] + s)
    if p.exists(): p.unlink()
"#,
        &[fix_skill.db_path().to_str().unwrap()],
    );
    let sk_out = run_cli(&[
        "--data-dir",
        fix_skill.path().to_str().unwrap(),
        "--name",
        "snap-skill",
        "--check",
    ]);
    assert_eq!(sk_out.status.code(), Some(0));
    let sk_json = parse_single_line_json(&sk_out);
    let sk_adv = sk_json["capacity_full_advisories"].as_array().unwrap();
    assert_eq!(sk_adv.len(), 1);
    assert_eq!(sk_adv[0]["item"], "Skill");
}

#[test]
fn cli_refuses_hard_blockers_preconditions_lock_restore_and_enforces_confirmation_sha256() {
    // 1. Live .rsia.lock held refuses with exit 1, zero writes
    {
        let fix = Phase1Fixture::new("locked");
        fix.insert_object("ns_l", "artifact", "o1", &json!({"k": 1}));
        let before = db_and_backups_digest(fix.path());
        let _lock = DataDirectoryLock::acquire(&fix.db_path()).expect("acquire lock");
        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-locked",
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(before, db_and_backups_digest(fix.path()));
    }

    // 2. Unadmitted restored directory refuses with exit 1, zero writes
    {
        let fix = Phase1Fixture::new("unadmitted");
        fix.insert_object("ns_r", "artifact", "o1", &json!({"k": 1}));
        let restore_path = fix.path().join("restore.json");
        fs::write(
            &restore_path,
            r#"{"schema_version":"rsia.restore_receipt.v2"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&restore_path, fs::Permissions::from_mode(0o600)).unwrap();
        let before = db_and_backups_digest(fix.path());
        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-restored",
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(before, db_and_backups_digest(fix.path()));
    }

    // 3. Migration ledger mismatch refuses exit 1, zero writes
    {
        let fix = Phase1Fixture::new("mig-mismatch");
        fix.insert_object("ns_m", "artifact", "o1", &json!({"k": 1}));
        fix.exec_sql("DELETE FROM _sqlx_migrations WHERE version = 8", &[]);
        let before = db_and_backups_digest(fix.path());
        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-mig",
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(before, db_and_backups_digest(fix.path()));
    }

    // 4. Hard blocker (tombstone in missing-watermark ns) refuses exit 1 EVEN WITH --accept-listed
    {
        let fix = Phase1Fixture::new("hard-tombstone");
        fix.insert_object(
            "ns_bad",
            "tombstone",
            "t1",
            &json!({"schema_version": "rsia.revoke_tombstone.v1"}),
        );
        let before = db_and_backups_digest(fix.path());
        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-hard",
            "--accept-listed",
            &"0".repeat(64),
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(before, db_and_backups_digest(fix.path()));
    }

    // 5. Upgrade precondition: trusted run + service run same-id collision refuses exit 1, then passes after cleanup
    {
        let fix = Phase1Fixture::new("run-collision");
        fix.insert_watermark("ns_c", 0, &"0".repeat(64));
        fix.insert_object("ns_c", "artifact", "snap-1", &json!({"id": "snap-1"}));
        fix.insert_object(
            "ns_c",
            "run",
            "same-id-1",
            &json!({
                "schema_version": "rsia.optimization.source.v1",
                "record": {
                    "id": "same-id-1",
                    "body": b"same-id-1",
                    "parent_family": "fam-1",
                    "task_origin": "trusted_run",
                    "execution_attestation": "trusted_host",
                    "purpose": "development"
                },
                "trace": {
                    "run_id": "same-id-1",
                    "parent_family": "fam-1",
                    "source_digest": hash(b"same-id-1"),
                    "purpose": "development",
                    "outcome": "success",
                    "diagnosis": null,
                    "excerpt": "same-id-1",
                    "seed": 1
                },
                "excerpt_start": 0,
                "excerpt_end": 9
            }),
        );
        fix.insert_object(
            "ns_c",
            "artifact",
            "same-id-1",
            &json!({
                "id": "same-id-1",
                "owner": "http-agent",
                "goal": "g",
                "snapshot_id": "snap-1",
                "improver_version": "0.2.0",
                "capabilities": ["fs_read"],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": FIXED_TS_S
            }),
        );
        fix.exec_sql(
            "INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('ns_c', 'artifact', 'same-id-1', 'artifact', 'snap-1')",
            &[],
        );

        let before = db_and_backups_digest(fix.path());
        let out_bad = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-coll",
        ]);
        assert_eq!(out_bad.status.code(), Some(1));
        assert_eq!(before, db_and_backups_digest(fix.path()));
        let bad_json = parse_single_line_json(&out_bad);
        assert!(
            bad_json["hard_blockers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["code"] == "run_service_run_id_collision" && b["id"] == "same-id-1"),
            "{bad_json}"
        );

        // Redact the trusted run (simulating revoke + cleanup complete) -> re-run succeeds!
        fix.exec_sql(
            "UPDATE objects SET body=? WHERE namespace='ns_c' AND kind='run' AND id='same-id-1'",
            &[json!(
                json!({"schema_version": "rsia.redacted.v1", "id": "same-id-1"}).to_string()
            )],
        );
        let out_ok = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-coll",
        ]);
        assert_eq!(
            out_ok.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
    }

    // 6. All 6 confirmation categories + pinned source-run out-edge: exit 3 -> mismatch exit 3 -> exact sha exit 0
    {
        let fix = Phase1Fixture::new("confirm-all");
        fix.insert_object("ns_null", "artifact", "o-null", &json!({"watermark": null}));
        fix.insert_idempotency(
            "ns_null",
            "admin-a",
            "op.a",
            "rk-1",
            &json!({"revoke_watermark": null}),
        );

        fix.insert_watermark("ns_a", 0, &"0".repeat(64));
        let t_open_id = format!(
            "e05-{}",
            fingerprint(&("evaluation_ticket_v2", "t-open")).unwrap()
        );
        fix.insert_object(
            "ns_a",
            "artifact",
            &t_open_id,
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": t_open_id,
                "record_kind": "evaluation_ticket_v2",
                "payload": {
                    "schema_version": "rsia.evaluation_ticket.v4",
                    "id": "t-open",
                    "lifecycle": "running",
                    "candidate_digest": "cand-open",
                    "issued_at_unix_seconds": FIXED_TS_S,
                }
            }),
        );
        let t_rep_id = format!(
            "e05-{}",
            fingerprint(&("evaluation_ticket_v2", "t-rep")).unwrap()
        );
        let r_rep_id = format!(
            "e05-{}",
            fingerprint(&("formal_evaluation_v2", "t-rep")).unwrap()
        );
        fix.insert_object(
            "ns_a",
            "artifact",
            &t_rep_id,
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": t_rep_id,
                "record_kind": "evaluation_ticket_v2",
                "payload": {
                    "schema_version": "rsia.evaluation_ticket.v4",
                    "id": "t-rep",
                    "lifecycle": "complete_batch",
                    "candidate_digest": "cand-rep",
                    "issued_at_unix_seconds": FIXED_TS_S,
                }
            }),
        );
        fix.insert_object(
            "ns_a",
            "artifact",
            &r_rep_id,
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": r_rep_id,
                "record_kind": "formal_evaluation_v2",
                "payload": {
                    "schema_version": "rsia.formal_evaluation.v3",
                    "decision_version": "rsia.fixed_sample_regression.v1",
                    "result": {
                        "variant": "complete_batch",
                        "evidence_scope": "registered_external_host",
                        "cost_evidence_scope": "fixture",
                        "ticket_id": "t-rep",
                        "verdict": "improved"
                    }
                }
            }),
        );
        fix.insert_object(
            "ns_a",
            "release",
            "rel-app",
            &json!({
                "id": "rel-app",
                "schema_version": "rsia.persistent_release.v1",
                "candidate_id": "cand-app",
                "profile_id": "p-app",
                "state": "approved",
            }),
        );
        let old_http = ToolSourceV1 {
            schema_version: TOOL_SOURCE_SCHEMA.into(),
            domain: "http_protocol".into(),
            producer_id: "evo-http.typed_routes".into(),
            producer_version: "rsia.http_typed_routes.v1".into(),
            definitions: MODEL_TOOLS
                .into_iter()
                .map(|name| json!({"name": name, "path": "/old", "method": "POST", "input_schema": {}}))
                .collect(),
        };
        fix.insert_object(
            "ns_a",
            "release",
            "rel-act",
            &json!({
                "id": "rel-act",
                "schema_version": "rsia.persistent_release.v1",
                "candidate_id": "cand-act",
                "profile_id": "p-act",
                "bundle_digest": "1".repeat(64),
                "environment_digest": "2".repeat(64),
                "state": "active",
            }),
        );
        fix.insert_object(
            "ns_a",
            "pointer",
            "profile-pointer-p-act",
            &json!({
                "id": "profile-pointer-p-act",
                "schema_version": "rsia.profile_pointer.v1",
                "profile_id": "p-act",
                "active_release_id": "rel-act",
                "active_bundle_digest": "1".repeat(64),
                "epoch": 1,
            }),
        );
        fix.insert_object(
            "ns_a",
            "artifact",
            "fprof-act",
            &json!({
                "id": "fprof-act",
                "schema_version": "rsia.frozen_compiler_profile.v2",
                "profile_id": "p-act",
                "environment_digest": "2".repeat(64),
                "system_snapshot": {
                    "schema_version": "rsia.system_snapshot.v3",
                    "tool_source": old_http,
                }
            }),
        );
        fix.insert_object(
            "ns_a",
            "artifact",
            "closure-pinned",
            &json!({
                "closure": {
                    "nodes": [],
                    "edges": [{"from_kind": "run", "from_id": "r-1", "to_kind": "artifact", "to_id": "svc-1"}],
                    "digest": "9".repeat(64)
                }
            }),
        );

        let before = db_and_backups_digest(fix.path());

        let out3 = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-confirm",
        ]);
        assert_eq!(out3.status.code(), Some(3));
        assert_eq!(before, db_and_backups_digest(fix.path()));
        let body3 = parse_single_line_json(&out3);
        let list = body3["confirmation_list"].as_array().unwrap();
        assert_eq!(list.len(), 8, "{body3}");
        let sha = body3["confirmation_list_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(sha.len(), 64);

        let out_wrong = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-confirm",
            "--accept-listed",
            &"f".repeat(64),
        ]);
        assert_eq!(out_wrong.status.code(), Some(3));
        assert_eq!(before, db_and_backups_digest(fix.path()));

        let out_ok = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-confirm",
            "--accept-listed",
            &sha,
        ]);
        assert_eq!(
            out_ok.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let body_ok = parse_single_line_json(&out_ok);
        assert_eq!(body_ok["exit_code"], 0);
        assert!(
            fix.path()
                .join("backups/snap-confirm/backup-manifest.json")
                .exists()
        );
        assert!(
            fix.path()
                .join("backups/snap-confirm.revoke-delta.json")
                .exists()
        );

        let payload_str = fix.query_scalar_text(
            "SELECT payload FROM audit WHERE namespace='ns_null' ORDER BY seq DESC LIMIT 1",
        );
        let payload: Value = serde_json::from_str(&payload_str).unwrap();
        assert_eq!(payload["entity"], sha);
        assert_eq!(payload["role"], "admin");
        assert_eq!(payload["operation"], "upgrade.snapshot.level0_watermark");
    }
}

#[test]
fn cli_prewrite_env_checks_check_mode_interrupted_publish_phase2_and_tool_sources() {
    // 1. Already-upgraded Phase-2 database (migration >= 9): exit 1, zero writes, explicit Phase-2 guidance
    {
        let fix = Phase1Fixture::new("phase2-db");
        fix.insert_object("ns_p2", "artifact", "a1", &json!({"ok": true}));
        fix.exec_sql(
            "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time) VALUES(9, 'phase2 views', 1, X'01', 1)",
            &[],
        );
        let before = db_and_backups_digest(fix.path());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec!["--data-dir", fix.path().to_str().unwrap(), "--name", "s-p2"];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before, db_and_backups_digest(fix.path()));
            let body = parse_single_line_json(&out);
            let err_text = format!(
                "{} {}",
                body["error"].as_str().unwrap_or(""),
                serde_json::to_string(&body["hard_blockers"]).unwrap_or_default()
            )
            .to_lowercase();
            assert!(
                err_text.contains("phase 2")
                    && err_text.contains("phase-1")
                    && err_text.contains("backup.create"),
                "expected Phase-2 guidance, got {body}"
            );
        }
    }

    // 2a. Empty DB (no watermark rows and no active namespaces): --check and normal exit 1, zero writes, full path
    {
        let fix = Phase1Fixture::new("empty-wm");
        let before = db_and_backups_digest(fix.path());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec![
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s-empty",
            ];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(before, db_and_backups_digest(fix.path()));
            let body = parse_single_line_json(&out);
            let msg = body["error"].as_str().unwrap_or("");
            assert!(
                msg.contains(fix.db_path().to_str().unwrap()),
                "error must include full db path: {msg}"
            );
            assert!(!fix.path().join("backups").exists());
        }
    }

    // 2b & Item 6. Destination exists (both exist; dir-only interrupted; delta-only interrupted; symlink):
    // both --check and normal exit 1, ZERO level-0 rows written, full path & interrupted remediation, no auto-delete.
    {
        let fix = Phase1Fixture::new("dest-and-interrupted");
        fix.insert_object("ns_dest", "artifact", "a1", &json!({"k": 1}));
        let backups_dir = fix.path().join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&backups_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Both exist
        let both_dir = backups_dir.join("snap-both");
        let both_delta = backups_dir.join("snap-both.revoke-delta.json");
        fs::create_dir_all(&both_dir).unwrap();
        fs::write(&both_delta, "{}").unwrap();
        let before = db_and_backups_digest(fix.path());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec![
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "snap-both",
            ];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert_eq!(
                fix.query_scalar_text("SELECT COUNT(*) FROM revoke_watermark"),
                "0",
                "must write zero level-0 rows when destination exists"
            );
            let msg = parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            assert!(msg.contains(both_dir.to_str().unwrap()), "{msg}");
        }

        // Interrupted publish: dir exists without delta
        let dir_only = backups_dir.join("snap-dir-only");
        fs::create_dir_all(&dir_only).unwrap();
        let before = db_and_backups_digest(fix.path());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec![
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "snap-dir-only",
            ];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert!(dir_only.exists(), "must NOT auto-delete interrupted dir");
            let msg = parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            assert!(
                msg.contains("interrupted")
                    && msg.contains("cannot be used for restore")
                    && msg.contains(dir_only.to_str().unwrap())
                    && msg.contains("--name"),
                "unexpected interrupted-dir message: {msg}"
            );
        }

        // Interrupted publish: delta exists without dir
        let delta_only = backups_dir.join("snap-delta-only.revoke-delta.json");
        fs::write(&delta_only, "{}").unwrap();
        let before = db_and_backups_digest(fix.path());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec![
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "snap-delta-only",
            ];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert!(
                delta_only.exists(),
                "must NOT auto-delete interrupted delta"
            );
            let msg = parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            assert!(
                msg.contains("interrupted")
                    && msg.contains("cannot be used for restore")
                    && msg.contains(delta_only.to_str().unwrap())
                    && msg.contains("--name"),
                "unexpected interrupted-delta message: {msg}"
            );
        }

        // Symlink at destination
        #[cfg(unix)]
        {
            let link_dest = backups_dir.join("snap-link");
            std::os::unix::fs::symlink(fix.path(), &link_dest).unwrap();
            let before = db_and_backups_digest(fix.path());
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "snap-link",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before, db_and_backups_digest(fix.path()));
            let msg = parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            assert!(msg.contains(link_dest.to_str().unwrap()), "{msg}");
        }
    }

    // 2c. backups/ validation (symlink, regular file, 0755, 0500) + non-writable data_dir when backups/ absent + --check does NOT create backups/
    #[cfg(unix)]
    {
        // backups/ is a regular file
        let fix = Phase1Fixture::new("backups-file");
        fix.insert_object("ns_bf", "artifact", "a1", &json!({"k": 1}));
        let backups_path = fix.path().join("backups");
        fs::write(&backups_path, "not-a-dir").unwrap();
        let before_sha = hash(&fs::read(fix.db_path()).unwrap());
        for extra in [vec!["--check"], vec![]] {
            let mut args = vec!["--data-dir", fix.path().to_str().unwrap(), "--name", "s1"];
            args.extend(extra);
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(before_sha, hash(&fs::read(fix.db_path()).unwrap()));
            let msg = parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            assert!(msg.contains(backups_path.to_str().unwrap()), "{msg}");
        }

        // backups/ is a symlink
        let fix = Phase1Fixture::new("backups-symlink");
        fix.insert_object("ns_bs", "artifact", "a1", &json!({"k": 1}));
        let target = fix.path().join("real-backups");
        fs::create_dir_all(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let backups_link = fix.path().join("backups");
        std::os::unix::fs::symlink(&target, &backups_link).unwrap();
        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "s1",
            "--check",
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            parse_single_line_json(&out)["error"]
                .as_str()
                .unwrap_or("")
                .contains(backups_link.to_str().unwrap())
        );

        // backups/ has mode 0755 (group/other accessible) and 0500 (not writable)
        for bad_mode in [0o755u32, 0o500u32] {
            let fix = Phase1Fixture::new(&format!("backups-mode-{bad_mode:o}"));
            fix.insert_object("ns_bm", "artifact", "a1", &json!({"k": 1}));
            let backups_path = fix.path().join("backups");
            fs::create_dir_all(&backups_path).unwrap();
            fs::set_permissions(&backups_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let before_sha = hash(&fs::read(fix.db_path()).unwrap());
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            fs::set_permissions(&backups_path, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(out.status.code(), Some(1), "mode={bad_mode:o}");
            assert_eq!(before_sha, hash(&fs::read(fix.db_path()).unwrap()));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(backups_path.to_str().unwrap())
            );
        }

        // backups/ absent and data_dir non-writable (0500) with pre-existing .rsia.lock so mount_gate acquires lock and 2c catches it
        {
            let fix = Phase1Fixture::new("datadir-ro");
            fix.insert_object("ns_ro", "artifact", "a1", &json!({"k": 1}));
            let lock_path = fix.path().join(".rsia.lock");
            fs::write(&lock_path, "").unwrap();
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
            let before_sha = hash(&fs::read(fix.db_path()).unwrap());
            fs::set_permissions(fix.path(), fs::Permissions::from_mode(0o500)).unwrap();
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            let out_run = run_cli(&["--data-dir", fix.path().to_str().unwrap(), "--name", "s1"]);
            fs::set_permissions(fix.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(out_run.status.code(), Some(1));
            assert_eq!(before_sha, hash(&fs::read(fix.db_path()).unwrap()));
            assert!(!fix.path().join("backups").exists());
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(fix.path().to_str().unwrap())
            );
        }

        // Unsafe data_dir (0755) refused on --check with zero writes
        {
            let fix = Phase1Fixture::new("datadir-unsafe");
            fix.insert_object("ns_u", "artifact", "a1", &json!({"k": 1}));
            let before_sha = hash(&fs::read(fix.db_path()).unwrap());
            fs::set_permissions(fix.path(), fs::Permissions::from_mode(0o755)).unwrap();
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            fs::set_permissions(fix.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before_sha, hash(&fs::read(fix.db_path()).unwrap()));
        }

        // Clean --check does NOT create backups/
        {
            let fix = Phase1Fixture::new("check-no-mkdir");
            fix.insert_object("ns_ck", "artifact", "a1", &json!({"k": 1}));
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s-clean",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(0));
            assert!(
                !fix.path().join("backups").exists(),
                "--check must not create backups/ directory"
            );
        }
    }

    // 2d. Pre-walk blobs/ on both --check and normal run:
    // leftover .tmp, root file, nested subdir, symlink, hardlink (nlink=2), uppercase hex -> all exit 1, zero writes, full path, not auto-deleted
    #[cfg(unix)]
    {
        let valid_hex = "a".repeat(64);
        let setup_blobs = |fix: &Phase1Fixture| {
            let blobs = fix.path().join("blobs");
            let part = blobs.join("ns_b");
            fs::create_dir_all(&part).unwrap();
            fs::set_permissions(&blobs, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&part, fs::Permissions::from_mode(0o700)).unwrap();
            (blobs, part)
        };

        // 2d-i: leftover .tmp file under blobs/<part>/
        {
            let fix = Phase1Fixture::new("blobs-tmp");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (_blobs, part) = setup_blobs(&fix);
            let tmp_file = part.join(format!("{valid_hex}.tmp"));
            fs::write(&tmp_file, b"partial").unwrap();
            fs::set_permissions(&tmp_file, fs::Permissions::from_mode(0o600)).unwrap();
            let before = db_and_backups_digest(fix.path());
            for extra in [vec!["--check"], vec![]] {
                let mut args = vec![
                    "--data-dir",
                    fix.path().to_str().unwrap(),
                    "--name",
                    "s-tmp",
                ];
                args.extend(extra);
                let out = run_cli(&args);
                assert_eq!(out.status.code(), Some(1), "args={args:?}");
                assert_eq!(before, db_and_backups_digest(fix.path()));
                assert!(tmp_file.exists(), "must NOT auto-delete leftover .tmp");
                assert_eq!(
                    fix.query_scalar_text("SELECT COUNT(*) FROM revoke_watermark"),
                    "0",
                    "leftover .tmp must refuse BEFORE writing level-0 watermark"
                );
                let msg = parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned();
                assert!(
                    msg.contains(tmp_file.to_str().unwrap())
                        && msg.to_lowercase().contains("remove"),
                    "expected full path and remediation for .tmp: {msg}"
                );
            }
        }

        // 2d-ii: regular file directly in blobs/ root
        {
            let fix = Phase1Fixture::new("blobs-root-file");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (blobs, _part) = setup_blobs(&fix);
            let stray = blobs.join("stray.tmp");
            fs::write(&stray, b"x").unwrap();
            fs::set_permissions(&stray, fs::Permissions::from_mode(0o600)).unwrap();
            let before = db_and_backups_digest(fix.path());
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(stray.to_str().unwrap())
            );
        }

        // 2d-iii: nested directory inside blobs/<part>/
        {
            let fix = Phase1Fixture::new("blobs-nested-dir");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (_blobs, part) = setup_blobs(&fix);
            let nested = part.join("nested");
            fs::create_dir_all(&nested).unwrap();
            fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
            let before = db_and_backups_digest(fix.path());
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(nested.to_str().unwrap())
            );
        }

        // 2d-iv: hard-linked file (nlink == 2) inside blobs/<part>/
        {
            let fix = Phase1Fixture::new("blobs-hardlink");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (_blobs, part) = setup_blobs(&fix);
            let content = b"hardlinked-blob";
            let digest = hash(content);
            let f1 = part.join(&digest);
            let external = fix.path().join("other-link");
            fs::write(&f1, content).unwrap();
            fs::set_permissions(&f1, fs::Permissions::from_mode(0o600)).unwrap();
            fs::hard_link(&f1, &external).unwrap();
            let before = db_and_backups_digest(fix.path());
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(before, db_and_backups_digest(fix.path()));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(f1.to_str().unwrap())
            );
        }

        // 2d-v: symlink inside blobs/<part>/ and uppercase hex filename
        {
            let fix = Phase1Fixture::new("blobs-symlink");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (_blobs, part) = setup_blobs(&fix);
            let link = part.join(&valid_hex);
            std::os::unix::fs::symlink(fix.db_path(), &link).unwrap();
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(link.to_str().unwrap())
            );
        }
        {
            let fix = Phase1Fixture::new("blobs-upper");
            fix.insert_object("ns_b", "artifact", "a1", &json!({"k": 1}));
            let (_blobs, part) = setup_blobs(&fix);
            let upper = part.join("A".repeat(64));
            fs::write(&upper, b"x").unwrap();
            fs::set_permissions(&upper, fs::Permissions::from_mode(0o600)).unwrap();
            let out = run_cli(&[
                "--data-dir",
                fix.path().to_str().unwrap(),
                "--name",
                "s1",
                "--check",
            ]);
            assert_eq!(out.status.code(), Some(1));
            assert!(
                parse_single_line_json(&out)["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains(upper.to_str().unwrap())
            );
        }
    }

    // Item 7: CLI passes all three current tool definitions (HTTP, MCP, chat_wire_v1) —
    // active pointers matching current definitions produce ZERO tool_definition_changed items,
    // while drifted HTTP and MCP pointers produce tool_definition_changed items.
    {
        let fix = Phase1Fixture::new("cli-tool-sources");
        fix.insert_watermark("ns_t", 0, &"0".repeat(64));

        let current_http = evo_http::typed_route_tool_source().expect("http tool source");
        let current_mcp = evo_mcp::current_tool_source().expect("mcp tool source");
        let current_chat = evo_core::model_protocol::registered_chat_wire_v1_tool_source();
        let mut drifted_mcp = current_mcp.clone();
        drifted_mcp
            .definitions
            .push(json!({"name": "removed_legacy_mcp_tool"}));

        for (idx, (pid, tool_src)) in [
            ("p-http-cur", current_http),
            ("p-mcp-cur", current_mcp),
            ("p-chat-cur", current_chat),
            ("p-mcp-old", drifted_mcp),
        ]
        .into_iter()
        .enumerate()
        {
            let rel_id = format!("rel-{idx}");
            let env_dig = format!("{:064x}", idx + 10);
            let bun_dig = format!("{:064x}", idx + 100);
            fix.insert_object(
                "ns_t",
                "release",
                &rel_id,
                &json!({
                    "id": rel_id,
                    "schema_version": "rsia.persistent_release.v1",
                    "candidate_id": format!("cand-{idx}"),
                    "profile_id": pid,
                    "bundle_digest": bun_dig,
                    "environment_digest": env_dig,
                    "state": "active",
                }),
            );
            fix.insert_object(
                "ns_t",
                "pointer",
                &format!("profile-pointer-{pid}"),
                &json!({
                    "id": format!("profile-pointer-{pid}"),
                    "schema_version": "rsia.profile_pointer.v1",
                    "profile_id": pid,
                    "active_release_id": rel_id,
                    "active_bundle_digest": bun_dig,
                    "epoch": 1,
                }),
            );
            fix.insert_object(
                "ns_t",
                "artifact",
                &format!("fprof-{idx}"),
                &json!({
                    "id": format!("fprof-{idx}"),
                    "schema_version": "rsia.frozen_compiler_profile.v2",
                    "profile_id": pid,
                    "environment_digest": env_dig,
                    "system_snapshot": {
                        "schema_version": "rsia.system_snapshot.v3",
                        "tool_source": tool_src,
                    }
                }),
            );
        }

        let out = run_cli(&[
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-tools",
            "--check",
        ]);
        assert_eq!(out.status.code(), Some(3));
        let body = parse_single_line_json(&out);
        let items = body["confirmation_list"].as_array().unwrap();
        let tool_drifts: Vec<&str> = items
            .iter()
            .filter(|i| i["category"] == "tool_definition_changed")
            .map(|i| i["pointer_id"].as_str().unwrap())
            .collect();
        // Exactly the one drifted MCP pointer is flagged; all 3 current sources match cleanly.
        // If CLI omitted ANY of the 3 tool sources, that pointer would appear here as unresolved.
        assert_eq!(tool_drifts, vec!["profile-pointer-p-mcp-old"], "{body}");
    }
}

#[test]
fn cli_refuses_with_zero_writes_while_real_rsia_serve_holds_lock() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let fix = Phase1Fixture::new("live-serve-lock");
    fix.insert_watermark("ns_srv", 0, &"0".repeat(64));
    fix.insert_object("ns_srv", "artifact", "a1", &json!({"ok": true}));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let child = Command::new(rsia_bin())
        .arg("serve")
        .arg("--bind")
        .arg(addr.to_string())
        .arg("--data")
        .arg(fix.db_path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn rsia serve");
    let mut guard = ChildGuard(child);

    // Wait until real rsia serve responds 200 on /healthz (proving .rsia.lock is held)
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = guard.0.try_wait() {
            panic!("rsia serve exited prematurely with {status}");
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200") {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "rsia serve did not become healthy on {addr}");

    for extra in [vec!["--check"], vec![]] {
        let mut args = vec![
            "--data-dir",
            fix.path().to_str().unwrap(),
            "--name",
            "snap-while-serving",
        ];
        args.extend(extra);
        let out = run_cli(&args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "upgrade-snapshot must exit 1 while rsia serve holds lock; args={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let body = parse_single_line_json(&out);
        assert_eq!(body["status"], "refused");
        assert!(
            !fix.path().join("backups").exists(),
            "must not create backups/ while rsia serve holds lock"
        );
    }

    drop(guard);

    // Confirm zero upgrade-snapshot audit rows were written while serve held the lock.
    let audit_count = fix.query_scalar_text(
        "SELECT COUNT(*) FROM audit WHERE payload LIKE '%upgrade.snapshot.level0_watermark%'",
    );
    assert_eq!(audit_count, "0");
}
