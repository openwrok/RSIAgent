//! Live end-to-end integration tests wiring `rsia serve`, `frontend/hub/bff.mjs`,
//! `/api/commands/render`, `findings.ack`, and `rsia findings` CLI together
//! (`plan2:H1-08`, `plan2:H3-01`, `plan2:H3-04`, `plan2:H3-05`).
//!
//! Spawns a real `rsia serve` subprocess over a seeded SQLite data directory
//! with `rsia.identities.v1` (Observer, Agent, Admin, Evaluator), spawns the
//! zero-dependency Node BFF (`frontend/hub/bff.mjs`) against it, exercises all
//! 10 wired views and `/api/health`, verifies `rsia findings` CLI exit codes
//! and `--on-new` / `--state-file` deduplication before and after executing the
//! Hub-rendered `findings.ack` command, and asserts zero token leaks everywhere.

#![cfg(unix)]

use evo_core::contract::{
    CompilePartsV3, EmptyRootContentV1, FrozenCompilerProfileContentV1, HostCapabilities,
    ImproverPatch, ParentContentV3, PatchOp, Profile, ProfileContentProofV3, ResolvedBundleV3,
    SkillPatch, SkillSnapshot, SystemSnapshot, compile_bundle_v3,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::routing::{RoutingPolicy, RoutingStage};
use evo_core::{Context, Role, Strategy, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::{ManagementJobState, ManagementJobV2};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    EmptyRootAuthorization, FrozenCompilerProfile, PROFILE_SCHEMA, ROOT_SCHEMA, content_digest,
    empty_root_strategy,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, TypedSourceRef,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_http::IDENTITIES_SCHEMA_V1;
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::routing::parse_routing_bind_request;
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn unique_test_namespace() -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("hub-live-{}-{}", std::process::id(), nonce % 1_000_000_000)
}

const ALL_AUTH_ENV_KEYS: [&str; 7] = [
    "RSIA_AGENT_IDENTITIES_FILE",
    "RSIA_HTTP_TOKEN",
    "RSIA_HOST_TOKEN",
    "RSIA_ADMIN_TOKEN",
    "RSIA_ADMIN_TOKEN_SHA256",
    "RSIA_EVALUATOR_TOKEN",
    "RSIA_MANAGEMENT_TOKEN",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-hub-live-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private scratch dir");
        Self(path.canonicalize().expect("canonicalize scratch dir"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .expect("create fixture file");
    file.write_all(bytes).expect("write fixture file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set file mode");
}

fn assert_no_secrets(bytes: &[u8], secrets: &[&str], context: &str) {
    let text = String::from_utf8_lossy(bytes);
    for secret in secrets {
        assert!(!text.contains(secret), "secret token leaked in {context}");
    }
}

fn assert_security_headers(headers: &reqwest::header::HeaderMap, context: &str) {
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        "{context}: CSP header"
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "{context}: nosniff header"
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "{context}: referrer-policy header"
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{context}: cache-control header"
    );
    assert!(
        headers.get("access-control-allow-origin").is_none(),
        "{context}: must not set ACAO"
    );
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn base_rsia_command(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR");
    for key in ALL_AUTH_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd
}

fn run_rendered_shell_command(
    cwd: &Path,
    command_text: &str,
    admin_token: &str,
) -> std::process::Output {
    let rsia_bin = Path::new(env!("CARGO_BIN_EXE_rsia"));
    let bin_dir = rsia_bin.parent().expect("rsia bin parent directory");
    let inherited_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&inherited_path));
    let joined_path = std::env::join_paths(paths).expect("join PATH");

    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command_text)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .env("PATH", joined_path)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR");
    for key in ALL_AUTH_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("RSIA_MANAGEMENT_TOKEN", admin_token);
    cmd.output().expect("execute Hub-rendered shell command")
}

async fn write_admin_witness(
    session: &mut evo_storage::Session,
    admin: &Context,
    kind: &str,
    id: &str,
    body: &Value,
) {
    let op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(admin.namespace(), kind, id)).unwrap()
    );
    let entity =
        fingerprint(&(admin.namespace(), kind, id, content_digest(body).unwrap())).unwrap();
    session.audit(admin, &op, &entity).await.unwrap();
}

fn compile_live_bundle(
    ns: &str,
    profile_id: &str,
    content: &str,
    env_digest: &str,
) -> (EmptyRootAuthorization, ResolvedBundleV3) {
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: profile_id.into(),
        host_id: format!("live-host-{profile_id}"),
        host_version: "1.0.0".into(),
        model_id: "live-model".into(),
        tools: vec![],
        mandatory_context_digest: d("live-mandatory"),
    };
    let frozen = FrozenCompilerProfile {
        id: format!("prof-reg-{profile_id}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: ns.into(),
        profile_id: profile_id.into(),
        version: 1,
        host_registration_id: "host-reg-1".into(),
        provider_registration_id: "provider-reg-1".into(),
        resource_instrumentation_id: None,
        system_snapshot: snapshot,
        capabilities: caps,
        environment_digest: env_digest.into(),
        baseline_skill: SkillSnapshot::empty(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: "admin-live".into(),
    };
    let root = EmptyRootAuthorization {
        id: format!("empty-root-{profile_id}"),
        schema_version: ROOT_SCHEMA.into(),
        namespace: ns.into(),
        profile_registration_id: frozen.id.clone(),
        profile_digest: fingerprint(&frozen).unwrap(),
        host_registration_id: "host-reg-1".into(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: "admin-live".into(),
    };
    let profile = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: frozen.baseline_digest().unwrap(),
    };
    let parent_content = EmptyRootContentV1 {
        id: root.id.clone(),
        schema_version: root.schema_version.clone(),
        namespace: root.namespace.clone(),
        profile_registration_id: root.profile_registration_id.clone(),
        profile_digest: root.profile_digest.clone(),
        host_registration_id: root.host_registration_id.clone(),
        skill: root.skill.clone(),
        strategy: root.strategy.clone(),
        authorized_by: root.authorized_by.clone(),
    };
    let baseline_content = FrozenCompilerProfileContentV1 {
        id: frozen.id.clone(),
        schema_version: frozen.schema_version.clone(),
        namespace: frozen.namespace.clone(),
        profile_id: frozen.profile_id.clone(),
        version: frozen.version,
        host_registration_id: frozen.host_registration_id.clone(),
        provider_registration_id: frozen.provider_registration_id.clone(),
        resource_instrumentation_id: frozen.resource_instrumentation_id.clone(),
        environment_digest: frozen.environment_digest.clone(),
        system_snapshot: frozen.system_snapshot.clone(),
        capabilities: frozen.capabilities.clone(),
        baseline_skill: frozen.baseline_skill.clone(),
        baseline_strategy: frozen.baseline_strategy.clone(),
        dependencies: vec![],
        purpose: frozen.purpose,
        application_order: frozen.application_order.clone(),
        authorized_by: frozen.authorized_by.clone(),
    };
    let proof = ProfileContentProofV3::from_content(
        profile,
        ParentContentV3::EmptyRoot(parent_content),
        baseline_content,
    )
    .unwrap();
    let skill_patch = SkillPatch {
        content: PatchOp::Set {
            value: content.into(),
        },
        applicability: PatchOp::Set {
            value: "when verifying live hub end-to-end views".into(),
        },
        counterexample: PatchOp::Set {
            value: "do not apply outside live hub integration".into(),
        },
        required_capabilities: PatchOp::Inherit,
        dependencies: PatchOp::Inherit,
    };
    let bundle = compile_bundle_v3(CompilePartsV3 {
        content: &proof,
        skill_patch: &skill_patch,
        improver_patch: &ImproverPatch::default(),
        revoked: &BTreeSet::new(),
    })
    .unwrap();
    (root, bundle)
}

async fn seed_live_database(db_path: &Path, ns: &str) {
    let store = Store::open(db_path).await.unwrap();
    let admin = Context::new(ns, "admin-live", Role::Admin).unwrap();
    let host = Context::new(ns, "host-live", Role::Host).unwrap();
    let now_s = store.now().unwrap();

    // 1. Seed a real trace authority, candidate, release, pointer, and projection rows.
    let src_body = "live hub integration trace body";
    let src = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "run-live-1".into(),
            body: src_body.as_bytes().to_vec(),
            parent_family: "family-live".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "run-live-1".into(),
            parent_family: "family-live".into(),
            source_digest: hash(src_body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: src_body.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: src_body.len(),
    };
    store_trace_authority(&store, &host, &src).await.unwrap();
    let mut s = store.session().await.unwrap();
    let wm = u64::try_from(s.bump_watermark(&host, &d("wm-live")).await.unwrap()).unwrap();
    s.commit().await.unwrap();

    let env_digest = d("env-views-profile");
    let (root, bundle) = compile_live_bundle(
        ns,
        "views-profile",
        "Live integration skill guidance for Hub workbench.\n",
        &env_digest,
    );
    let memory_policy: Option<evo_core::memory_policy::MemoryPolicyV1> = None;
    let edit_digest = canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &bundle.schema_version,
        &bundle.parent_digest,
        &bundle.origins,
        &bundle.skill,
        &bundle.improver,
        &memory_policy,
    ))
    .unwrap();
    let parent_sel = json!({
        "id": bundle.parent_digest,
        "schema_version": "rsia.formal_parent_selection.v1",
        "authority": {
            "EmptyRoot": {
                "id": root.id,
            }
        }
    });
    let cand = CurrentReleaseCandidateRecord {
        id: "cand-live-1".into(),
        schema_version: "rsia.release_candidate.v2".into(),
        bundle: bundle.clone(),
        bundle_digest: bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: "views-profile".into(),
        parent_digest: bundle.parent_digest.clone(),
        proposer_actor: "worker-1".into(),
        sources: vec![TypedSourceRef {
            kind: "run".into(),
            id: "run-live-1".into(),
            content_digest: src.trace.source_digest.clone(),
        }],
        revoke_watermark: wm,
    };
    let rel = PersistentRelease {
        id: "rel-live-1".into(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: "cand-live-1".into(),
        bundle_digest: bundle.digest.clone(),
        environment_digest: env_digest.clone(),
        profile_id: "views-profile".into(),
        parent_digest: bundle.parent_digest.clone(),
        baseline_bundle_digest: bundle.baseline_digest.clone(),
        report_id: "rep-live-1".into(),
        report_digest: d("rep-live-1"),
        proposer_actor: "worker-1".into(),
        evaluator_actor: "eval-live".into(),
        approved_by: "admin-live".into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 1,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let ptr = PersistentProfilePointer {
        id: "profile-pointer-views-profile".into(),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: "views-profile".into(),
        active_release_id: Some("rel-live-1".into()),
        active_bundle_digest: Some(bundle.digest.clone()),
        epoch: 1,
    };
    let job = ManagementJobV2 {
        id: "job-live-1".into(),
        schema_version: "rsia.management_job.v2".into(),
        operation: "source.revoke".into(),
        request_key: "rk-live-job-1".into(),
        payload_digest: d("job-live-1"),
        owner_actor: "admin-live".into(),
        owner_role: Role::Admin,
        state: ManagementJobState::Succeeded,
        step: "complete".into(),
        private_input_ref: "priv-live-1".into(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 1,
        diagnostics: vec![],
        created_at: now_s - 60,
        finished_at: Some(now_s - 50),
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };

    let mut session = store.session().await.unwrap();
    session
        .put(&admin, "artifact", &root.id, admin.actor(), &root)
        .await
        .unwrap();
    write_admin_witness(
        &mut session,
        &admin,
        "artifact",
        &root.id,
        &serde_json::to_value(&root).unwrap(),
    )
    .await;
    session
        .put(
            &admin,
            "formal_parent",
            &bundle.parent_digest,
            admin.actor(),
            &parent_sel,
        )
        .await
        .unwrap();
    write_admin_witness(
        &mut session,
        &admin,
        "formal_parent",
        &bundle.parent_digest,
        &parent_sel,
    )
    .await;
    session
        .put(&admin, "artifact", "cand-live-1", "worker-1", &cand)
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", "cand-live-1", "run", "run-live-1")
        .await
        .unwrap();
    session
        .put(&admin, "release", "rel-live-1", admin.actor(), &rel)
        .await
        .unwrap();
    write_admin_witness(
        &mut session,
        &admin,
        "release",
        "rel-live-1",
        &serde_json::to_value(&rel).unwrap(),
    )
    .await;
    session
        .put(&admin, "pointer", &ptr.id, admin.actor(), &ptr)
        .await
        .unwrap();
    write_admin_witness(
        &mut session,
        &admin,
        "pointer",
        &ptr.id,
        &serde_json::to_value(&ptr).unwrap(),
    )
    .await;
    session
        .put(&admin, "job", "job-live-1", admin.actor(), &job)
        .await
        .unwrap();
    session.commit().await.unwrap();

    // 2. Seed a RootBudget at 85% utilization -> triggers live unacked `budget_low` warn finding!
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                billing_scope: "scope-live-low".into(),
                root_budget_id: "rb-live-low-1".into(),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "payer-live".into(),
                authorization_receipt_digest: d("scope-live-low"),
                per_call_cap_micros: 1_000_000,
                total_limit_micros: 10_000_000,
                allowed_namespaces: vec![ns.into()],
                created_at: now_s - 120,
            },
        )
        .await
        .unwrap();

    // 3. Seed projection rows + 85% spent on `scope-live-low` so all 10 views return real data.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let ts_ms = (now_s - 60) * 1_000;
    sqlx::query(
        "INSERT INTO view_candidate_index(\
         namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,\
         report_id,report_digest,profile_id,proposer_actor,state,created_at_ms\
         ) VALUES(?1,1,'cand-live-1',?2,?3,?4,'rep-live-1',?5,'views-profile','worker-1','pending',?6)",
    )
    .bind(ns)
    .bind(&bundle.parent_digest)
    .bind(&bundle.digest)
    .bind(&edit_digest)
    .bind(d("rep-live-1"))
    .bind(ts_ms)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO view_report_index(\
         namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,\
         grader_isolation,applicable_config_json,model_unverified,state,created_at_ms\
         ) VALUES(?1,1,'rep-live-1',?2,'formal_evaluation_v2','formal','accept','distinct_uid','null',0,'active',?3)",
    )
    .bind(ns)
    .bind(d("rep-live-1"))
    .bind(ts_ms)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE root_budgets SET spent_micros = 8500000 WHERE billing_scope = 'scope-live-low'",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    store.close().await;
}

async fn wait_for_serve_url(
    child: &mut ChildGuard,
    stderr_path: &Path,
    secrets: &[&str],
) -> String {
    for _ in 0..600 {
        let raw = fs::read(stderr_path).unwrap_or_default();
        assert_no_secrets(&raw, secrets, "rsia serve stderr");
        let text = String::from_utf8_lossy(&raw);
        if let Some(addr) = text
            .lines()
            .find_map(|line| line.strip_prefix("rsia http listening on "))
        {
            return format!("http://{addr}");
        }
        if let Some(status) = child.0.try_wait().expect("poll rsia serve") {
            panic!("rsia serve exited early ({status:?}); stderr={text}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stderr = fs::read_to_string(stderr_path).unwrap_or_default();
    panic!("rsia serve did not bind; stderr={stderr}");
}

async fn wait_for_bff_ready(
    child: &mut ChildGuard,
    stdout_path: &Path,
    stderr_path: &Path,
    expected_origin: &str,
    secrets: &[&str],
) {
    let marker = format!("listening on {expected_origin}");
    for _ in 0..300 {
        let out = fs::read(stdout_path).unwrap_or_default();
        let err = fs::read(stderr_path).unwrap_or_default();
        assert_no_secrets(&out, secrets, "bff stdout");
        assert_no_secrets(&err, secrets, "bff stderr");
        if String::from_utf8_lossy(&out).contains(&marker)
            || String::from_utf8_lossy(&err).contains(&marker)
        {
            return;
        }
        if let Some(status) = child.0.try_wait().expect("poll bff") {
            panic!(
                "bff.mjs exited early ({status:?}); stdout={} stderr={}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "bff.mjs did not become ready; stdout={} stderr={}",
        fs::read_to_string(stdout_path).unwrap_or_default(),
        fs::read_to_string(stderr_path).unwrap_or_default()
    );
}

#[tokio::test]
async fn hub_bff_and_findings_cli_live_integration_against_rsia_serve() {
    let scratch = Scratch::new("e2e");
    let ns = unique_test_namespace();
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");
    write_mode_file(&db_path, b"", 0o600);
    let db_path = db_path.canonicalize().unwrap();

    seed_live_database(&db_path, &ns).await;

    let tok_agent = "LIVE-E2E-AGENT-TOKEN-0123456789";
    let tok_obs = "LIVE-E2E-OBSERVER-TOKEN-0123456789";
    let tok_admin = "LIVE-E2E-ADMIN-TOKEN-0123456789";
    let tok_eval = "LIVE-E2E-EVALUATOR-TOKEN-0123456789";
    let all_secrets = [tok_agent, tok_obs, tok_admin, tok_eval];

    let agent_file = scratch.0.join("agent.tok");
    let obs_file = scratch.0.join("observer.tok");
    write_mode_file(&agent_file, format!("{tok_agent}\n").as_bytes(), 0o600);
    write_mode_file(&obs_file, format!("{tok_obs}\n").as_bytes(), 0o600);

    let id_file = scratch.0.join("identities.json");
    let id_doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": &ns,
        "identities": [
            {
                "role": "agent",
                "actor": "agent-live",
                "token_file": agent_file.to_str().unwrap(),
                "host_class": "test-host",
                "ingress": "http"
            },
            {
                "role": "observer",
                "actor": "hub-observer",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    write_mode_file(&id_file, id_doc.as_bytes(), 0o600);

    // 1. Spawn real `rsia serve`.
    let serve_stdout = scratch.0.join("serve.stdout");
    let serve_stderr = scratch.0.join("serve.stderr");
    let mut serve_cmd = base_rsia_command(&scratch.0);
    serve_cmd
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            &ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
        .env("RSIA_ADMIN_TOKEN", tok_admin)
        .env("RSIA_EVALUATOR_TOKEN", tok_eval)
        .stdout(File::create(&serve_stdout).unwrap())
        .stderr(File::create(&serve_stderr).unwrap());
    let mut serve = ChildGuard(serve_cmd.spawn().expect("spawn rsia serve"));
    let serve_url = wait_for_serve_url(&mut serve, &serve_stderr, &all_secrets).await;

    // 2. Spawn real `node frontend/hub/bff.mjs` pointing at the live `rsia serve`.
    let bff_port = free_loopback_port();
    let bff_authority = format!("127.0.0.1:{bff_port}");
    let bff_origin = format!("http://{bff_authority}");
    let bff_script = repo_root().join("frontend/hub/bff.mjs");
    let bff_stdout = scratch.0.join("bff.stdout");
    let bff_stderr = scratch.0.join("bff.stderr");
    let mut bff_cmd = Command::new("node");
    bff_cmd
        .arg(&bff_script)
        .args([
            "--listen",
            &bff_authority,
            "--rsia-url",
            &serve_url,
            "--observer-token-file",
            obs_file.to_str().unwrap(),
            "--namespace",
            &ns,
        ])
        .stdin(Stdio::null())
        .stdout(File::create(&bff_stdout).unwrap())
        .stderr(File::create(&bff_stderr).unwrap());
    for key in ALL_AUTH_ENV_KEYS {
        bff_cmd.env_remove(key);
    }
    let mut bff = ChildGuard(bff_cmd.spawn().expect("spawn node frontend/hub/bff.mjs"));
    wait_for_bff_ready(
        &mut bff,
        &bff_stdout,
        &bff_stderr,
        &bff_origin,
        &all_secrets,
    )
    .await;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 3. GET /api/health via live BFF -> live /v2/health with Observer caller & zero token leak.
    let health_resp = client
        .get(format!("{bff_origin}/api/health"))
        .header("host", &bff_authority)
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);
    assert_security_headers(health_resp.headers(), "GET /api/health");
    let health_bytes = health_resp.bytes().await.unwrap();
    assert_no_secrets(&health_bytes, &all_secrets, "GET /api/health");
    let health_json: Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health_json["caller"]["role"], "observer");
    assert_eq!(health_json["caller"]["actor"], "hub-observer");

    // 3b. Static Hub UI served by live BFF with security headers and zero token leaks.
    for static_path in ["/", "/static/app.mjs", "/static/app.css"] {
        let resp = client
            .get(format!("{bff_origin}{static_path}"))
            .header("host", &bff_authority)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "GET {static_path}");
        assert_security_headers(resp.headers(), static_path);
        let bytes = resp.bytes().await.unwrap();
        assert_no_secrets(&bytes, &all_secrets, static_path);
        if static_path == "/static/app.mjs" {
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("view.findings.list"));
            assert!(text.contains("findings.ack"));
        }
    }

    // 4. Exercise ALL 10 wired views through live BFF -> live `rsia serve`.
    let view_cases: [(&str, Value); 10] = [
        ("view.candidates.list", json!({})),
        ("view.candidates.pending", json!({})),
        (
            "view.candidate.diff",
            json!({"candidate_id": "cand-live-1"}),
        ),
        (
            "view.releases.chain",
            json!({"profile_id": "views-profile"}),
        ),
        ("view.reports.list", json!({})),
        ("view.skills.list", json!({"profile_id": "views-profile"})),
        (
            "view.skills.search",
            json!({"profile_id": "views-profile", "query": "guidance"}),
        ),
        ("view.jobs.list", json!({})),
        ("view.budget.summary", json!({})),
        ("view.findings.list", json!({})),
    ];

    let mut finding_key = String::new();
    for (view, req_body) in view_cases {
        let resp = client
            .post(format!("{bff_origin}/api/view/{view}"))
            .header("host", &bff_authority)
            .header("origin", &bff_origin)
            .json(&req_body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        assert_security_headers(resp.headers(), view);
        let bytes = resp.bytes().await.unwrap();
        assert_no_secrets(&bytes, &all_secrets, view);
        assert_eq!(
            status,
            200,
            "live BFF -> serve view {view} failed: {}",
            String::from_utf8_lossy(&bytes)
        );
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        match view {
            "view.candidates.list" | "view.candidates.pending" => {
                assert_eq!(body["items"][0]["candidate_id"], "cand-live-1");
            }
            "view.candidate.diff" => {
                assert_eq!(body["candidate_id"], "cand-live-1");
                assert!(!body["items"].as_array().unwrap().is_empty());
            }
            "view.releases.chain" => {
                assert_eq!(body["pointer"]["active_release_id"], "rel-live-1");
                assert_eq!(body["items"][0]["id"], "rel-live-1");
            }
            "view.reports.list" => {
                assert_eq!(body["items"][0]["report_id"], "rep-live-1");
            }
            "view.skills.list" | "view.skills.search" => {
                assert_eq!(body["items"].as_array().unwrap().len(), 1);
            }
            "view.jobs.list" => {
                assert_eq!(body["items"][0]["job_id"], "job-live-1");
            }
            "view.budget.summary" => {
                assert_eq!(body["items"][0]["billing_scope"], "scope-live-low");
            }
            "view.findings.list" => {
                let items = body["items"].as_array().unwrap();
                let low = items
                    .iter()
                    .find(|it| it["kind"] == "budget_low" && it["subject_id"] == "scope-live-low")
                    .expect("expected live unacked budget_low finding");
                assert_eq!(low["severity"], "warn");
                assert_eq!(low["acked"], false);
                assert!(low["ack"].is_null());
                finding_key = low["finding_key"].as_str().unwrap().to_owned();
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(finding_key.len(), 32);

    // 5. Unwired memory views forward to live serve and return 400 management_operation_not_wired;
    //    write routes are 404 at BFF and 403 for Observer at live serve.
    for unwired in [
        "view.memory.banks",
        "view.memory.records",
        "view.memory.recall",
    ] {
        let resp = client
            .post(format!("{bff_origin}/api/view/{unwired}"))
            .header("host", &bff_authority)
            .header("origin", &bff_origin)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{unwired}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "management_operation_not_wired");
    }
    for forbidden_bff in ["/api/view/findings.ack", "/api/view/source.revoke"] {
        let resp = client
            .post(format!("{bff_origin}{forbidden_bff}"))
            .header("host", &bff_authority)
            .header("origin", &bff_origin)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{forbidden_bff}");
    }
    let obs_ack_direct = client
        .post(format!("{serve_url}/v1/manage/findings.ack"))
        .bearer_auth(tok_obs)
        .json(&json!({"finding_key": finding_key}))
        .send()
        .await
        .unwrap();
    assert_eq!(obs_ack_direct.status(), 403);

    // 6. Real `rsia findings` CLI against live `rsia serve` BEFORE ack:
    //    - Run 1: exits 1 (unacked warn finding), runs `--on-new` hook once with JSON stdin.
    //    - Run 2 (same `--state-file`): exits 1, hook NOT executed again.
    let hook_log = scratch.0.join("hook.log");
    let hook_script = scratch.0.join("on-new.sh");
    write_mode_file(
        &hook_script,
        format!(
            "#!/bin/sh\ncat >> '{}'\nprintf '\\n---\\n' >> '{}'\n",
            hook_log.display(),
            hook_log.display()
        )
        .as_bytes(),
        0o700,
    );
    let state_file = scratch.0.join("findings-state.json");

    let run1 = base_rsia_command(&scratch.0)
        .args([
            "findings",
            "--endpoint",
            &serve_url,
            "--observer-token-file",
            obs_file.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--on-new",
            hook_script.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(run1.status.code(), Some(1), "unacked warn must exit 1");
    assert_no_secrets(&run1.stdout, &all_secrets, "rsia findings run1 stdout");
    assert_no_secrets(&run1.stderr, &all_secrets, "rsia findings run1 stderr");
    let run1_items: Value = serde_json::from_slice(&run1.stdout).unwrap();
    assert!(
        run1_items
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["finding_key"] == finding_key),
        "rsia findings stdout must include finding_key"
    );
    let hook_after_1 = fs::read_to_string(&hook_log).unwrap();
    assert!(hook_after_1.contains(&finding_key));
    assert_eq!(hook_after_1.matches("---").count(), 1);

    let run2 = base_rsia_command(&scratch.0)
        .args([
            "findings",
            "--endpoint",
            &serve_url,
            "--observer-token-file",
            obs_file.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--on-new",
            hook_script.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(1), "still unacked -> exit 1");
    let hook_after_2 = fs::read_to_string(&hook_log).unwrap();
    assert_eq!(
        hook_after_2.matches("---").count(),
        1,
        "state-file must prevent duplicate --on-new trigger"
    );

    // 7. Render `findings.ack` command through live BFF `/api/commands/render`,
    //    verify BFF did NOT execute it, then submit the rendered JCS payload as Admin.
    let render_resp = client
        .post(format!("{bff_origin}/api/commands/render"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({
            "operation": "findings.ack",
            "payload": {
                "request_key": format!("fack-{finding_key}"),
                "finding_key": finding_key,
                "note": "verified live via hub"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(render_resp.status(), 200);
    assert_security_headers(render_resp.headers(), "POST /api/commands/render");
    let render_bytes = render_resp.bytes().await.unwrap();
    assert_no_secrets(&render_bytes, &all_secrets, "render response");
    let rendered: Value = serde_json::from_slice(&render_bytes).unwrap();
    let command_text = rendered["command"].as_str().unwrap();
    let request_sha256 = rendered["request_sha256"].as_str().unwrap();
    let lines: Vec<&str> = command_text.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3-line heredoc: {command_text}");
    assert!(lines[0].contains("rsia manage 'findings.ack'"));
    assert!(lines[0].contains(&serve_url));
    assert!(lines[0].contains(&ns));
    assert!(lines[0].contains(request_sha256));
    assert_eq!(lines[2], "RSIA_JSON");
    let jcs_payload = lines[1];
    assert_eq!(hash(jcs_payload.as_bytes()), request_sha256);

    // Hub never executes rendered commands: finding must still be unacked!
    let still_unacked: Value = client
        .post(format!("{bff_origin}/api/view/view.findings.list"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({"kind": "budget_low", "include_acked": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_unacked["items"].as_array().unwrap().len(), 1);
    assert_eq!(still_unacked["items"][0]["finding_key"], finding_key);

    // Deny path: tampering --expect-digest in the Hub-rendered shell command must
    // exit 5 (`request_digest_mismatch`) before contacting serve, with zero writes.
    let flipped_first = if request_sha256.starts_with('0') {
        '1'
    } else {
        '0'
    };
    let bad_digest = format!("{flipped_first}{}", &request_sha256[1..]);
    let tampered_command = command_text.replacen(request_sha256, &bad_digest, 1);
    assert_ne!(tampered_command, command_text);
    let tampered_out = run_rendered_shell_command(&scratch.0, &tampered_command, tok_admin);
    assert_eq!(
        tampered_out.status.code(),
        Some(5),
        "tampered --expect-digest must exit 5; stdout={} stderr={}",
        String::from_utf8_lossy(&tampered_out.stdout),
        String::from_utf8_lossy(&tampered_out.stderr)
    );
    assert_no_secrets(
        &tampered_out.stdout,
        &all_secrets,
        "tampered rendered manage stdout",
    );
    assert_no_secrets(
        &tampered_out.stderr,
        &all_secrets,
        "tampered rendered manage stderr",
    );
    assert!(
        String::from_utf8_lossy(&tampered_out.stderr).contains("request_digest_mismatch"),
        "expected request_digest_mismatch on stderr: {}",
        String::from_utf8_lossy(&tampered_out.stderr)
    );
    let still_unacked_after_tamper: Value = client
        .post(format!("{bff_origin}/api/view/view.findings.list"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({"kind": "budget_low", "include_acked": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        still_unacked_after_tamper["items"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "digest mismatch must leave finding unacked"
    );

    // Operator executes the exact unmodified Hub-rendered heredoc command via `/bin/sh`
    // (`rsia manage 'findings.ack' ... --request-file - --expect-digest <sha256>`).
    let ack_out = run_rendered_shell_command(&scratch.0, command_text, tok_admin);
    assert_eq!(
        ack_out.status.code(),
        Some(0),
        "Hub-rendered manage command must exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&ack_out.stdout),
        String::from_utf8_lossy(&ack_out.stderr)
    );
    assert_no_secrets(&ack_out.stdout, &all_secrets, "rendered manage stdout");
    assert_no_secrets(&ack_out.stderr, &all_secrets, "rendered manage stderr");
    assert!(
        String::from_utf8_lossy(&ack_out.stderr).contains("credential_source=env"),
        "expected credential_source=env on stderr when using random test namespace: {}",
        String::from_utf8_lossy(&ack_out.stderr)
    );
    let ack_json: Value = serde_json::from_slice(&ack_out.stdout).unwrap();
    assert_eq!(ack_json["replayed"], false);
    assert_eq!(ack_json["ack"]["finding_key"], finding_key);
    assert_eq!(
        ack_json["ack"]["note_sha256"],
        hash(b"verified live via hub")
    );

    // Re-executing the exact rendered command replays idempotently (`replayed: true`).
    let replay_out = run_rendered_shell_command(&scratch.0, command_text, tok_admin);
    assert_eq!(
        replay_out.status.code(),
        Some(0),
        "replay of Hub-rendered manage command must exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr)
    );
    assert_no_secrets(&replay_out.stdout, &all_secrets, "replay manage stdout");
    assert_no_secrets(&replay_out.stderr, &all_secrets, "replay manage stderr");
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    assert_eq!(replay_json["replayed"], true);

    // 8. Live BFF now sees `acked: true`, `include_acked: false` is empty,
    //    and `rsia findings` CLI exits 0!
    let after_all: Value = client
        .post(format!("{bff_origin}/api/view/view.findings.list"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let acked_item = after_all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["finding_key"] == finding_key)
        .expect("acked finding remains listed when include_acked defaults to true");
    assert_eq!(acked_item["acked"], true);
    assert!(acked_item["ack"]["actor"].is_string());

    let after_unacked: Value = client
        .post(format!("{bff_origin}/api/view/view.findings.list"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({"kind": "budget_low", "include_acked": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_unacked["items"], json!([]));

    let after_all_unacked: Value = client
        .post(format!("{bff_origin}/api/view/view.findings.list"))
        .header("host", &bff_authority)
        .header("origin", &bff_origin)
        .json(&json!({"include_acked": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !after_all_unacked["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["finding_key"] == finding_key),
        "acked finding must be excluded when include_acked=false"
    );

    let run_after_ack = base_rsia_command(&scratch.0)
        .args([
            "findings",
            "--endpoint",
            &serve_url,
            "--observer-token-file",
            obs_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_after_ack.status.code(),
        Some(0),
        "all warn/critical findings acked -> exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&run_after_ack.stdout),
        String::from_utf8_lossy(&run_after_ack.stderr)
    );
    assert_no_secrets(
        &run_after_ack.stdout,
        &all_secrets,
        "rsia findings post-ack stdout",
    );

    // Final token zero-leak sweep on both child processes' logs.
    assert_no_secrets(
        &fs::read(&serve_stderr).unwrap_or_default(),
        &all_secrets,
        "final serve stderr",
    );
    assert_no_secrets(
        &fs::read(&bff_stdout).unwrap_or_default(),
        &all_secrets,
        "final bff stdout",
    );
    assert_no_secrets(
        &fs::read(&bff_stderr).unwrap_or_default(),
        &all_secrets,
        "final bff stderr",
    );
}

struct TripwireServer {
    addr: std::net::SocketAddr,
    accepts: Arc<AtomicUsize>,
    http_requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TripwireServer {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tripwire listener");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let http_requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let accepts_bg = Arc::clone(&accepts);
        let http_bg = Arc::clone(&http_requests);
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        accepts_bg.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                        let mut buf = [0u8; 512];
                        if let Ok(n) = stream.read(&mut buf)
                            && n > 0
                        {
                            http_bg.fetch_add(1, Ordering::SeqCst);
                            let _ = stream.write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            accepts,
            http_requests,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn http_requests(&self) -> usize {
        self.http_requests.load(Ordering::SeqCst)
    }
}

impl Drop for TripwireServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn full_db_snapshot(db_path: &Path) -> (i64, String) {
    use sqlx::Connection;
    let mut conn =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
            .await
            .unwrap();
    let data_ver: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();

    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'skill_fts%'
         ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut out = String::new();
    for table in tables {
        let cols: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA table_info(\"{table}\")"
        )))
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| sqlx::Row::try_get::<String, _>(&r, "name").unwrap())
        .collect();
        let select_cols = cols
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let order_cols = cols
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {select_cols} FROM \"{table}\" ORDER BY {order_cols}");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(&pool)
            .await
            .unwrap();
        out.push_str(&format!("{table}:{}:", rows.len()));
        for row in rows {
            out.push_str(&row);
            out.push('\n');
        }
    }
    pool.close().await;
    (data_ver, hash(out.as_bytes()))
}

fn verify_lsof_tcp_output(
    stdout: &str,
    stderr: &str,
    serve_pid: u32,
    serve_port: u16,
    forbidden_ports: &[u16],
) {
    let expected_local = format!("127.0.0.1:{serve_port}");
    let mut saw_own_listen = false;
    for line in stdout.lines().skip(1) {
        let Some(tcp_pos) = line.find("TCP ") else {
            continue;
        };
        let endpoint_desc = line[tcp_pos + 4..].trim();
        for &port in forbidden_ports {
            let needle = format!(":{port}");
            assert!(
                !endpoint_desc.contains(&needle),
                "rsia serve opened forbidden TCP socket to port {port}: {line}"
            );
        }
        if let Some((local, remote)) = endpoint_desc.split_once("->") {
            assert_eq!(
                local.trim(),
                expected_local,
                "rsia serve initiated outbound TCP connection instead of inbound serve socket: {line}"
            );
            assert!(
                remote.trim().starts_with("127.0.0.1:"),
                "rsia serve has non-loopback peer socket: {line}"
            );
        } else {
            assert!(
                endpoint_desc.starts_with(&expected_local),
                "unexpected listening/unbound TCP socket on rsia serve: {line}"
            );
            if endpoint_desc.contains("(LISTEN)") {
                saw_own_listen = true;
            }
        }
    }
    assert!(
        saw_own_listen,
        "lsof did not observe rsia serve listening socket on {expected_local} (pid {serve_pid}); stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn assert_serve_has_no_outbound_tcp_sockets(
    serve_pid: u32,
    serve_port: u16,
    forbidden_ports: &[u16],
) {
    let lsof_bin = if Path::new("/usr/bin/lsof").is_file() {
        "/usr/bin/lsof"
    } else if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    };
    let output = Command::new(lsof_bin)
        .args(["-Pan", "-p", &serve_pid.to_string(), "-iTCP"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|err| {
            panic!(
                "failed to launch {lsof_bin} to inspect rsia serve TCP sockets (pid {serve_pid}): {err}"
            )
        });
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{lsof_bin} exited with {:?} for pid {serve_pid}; stdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    verify_lsof_tcp_output(&stdout, &stderr, serve_pid, serve_port, forbidden_ports);
}

/// H3-02(4): mount a live loopback fake model server and bind it in the active
/// routing policy of a running `rsia serve` process, wire proxy tripwires and
/// fail-closed `lsof` TCP socket inspection (requiring `rsia serve`'s own
/// listening socket row to be observed), trigger all 8 currently wired H-3
/// finding checks via `view.findings.list`, and assert zero model requests,
/// zero proxy-routed outbound calls, zero persistent/active outbound TCP
/// sockets observed on `rsia serve`, and zero DB writes (`plan2:H3-02`,
/// `plan2:N-17`).
#[tokio::test]
async fn h3_02_findings_list_with_mounted_loopback_model_makes_zero_outbound_connections() {
    let scratch = Scratch::new("h3-02-zero-egress");
    let ns = unique_test_namespace();
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");
    write_mode_file(&db_path, b"", 0o600);
    let db_path = db_path.canonicalize().unwrap();

    let fake_model = TripwireServer::spawn();
    let proxy_tripwire = TripwireServer::spawn();

    // Seed all 8 currently wired H-3 finding kinds plus a live registered + bound
    // loopback fake model service across every implemented routable stage.
    {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new(&ns, "admin-egress", Role::Admin).unwrap();
        let now_s = store.now().unwrap();
        let now_ms = now_s * 1_000;
        let day_s = 86_400i64;
        let week_ms = 7 * 86_400_000i64;

        // 1. Register & bind the loopback fake model server across all implemented stages.
        let service_id = "loopback-fake-model";
        let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&json!({
            "request_key": "reg-loopback-fake-model",
            "service_id": service_id,
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": fake_model.endpoint("/v1/chat/completions"),
            "model": "fake-loopback-model-v1",
            "credential_kind": "local_loopback",
            "credential_environment_key": null,
            "credential_principal": "h3-02-fixture",
            "max_output_tokens": 64,
            "timeout_ms": 5_000,
            "price": {
                "currency": "USD",
                "input_micros_per_mtok": 1_500_000,
                "output_micros_per_mtok": 2_000_000,
            },
            "sampling_support": ["temperature_zero_v1"],
            "declared_default_effort": null,
        }))
        .unwrap() else {
            panic!("expected service register request");
        };
        let rec = registration_record(&ns, &desc, &transport_code_digest()).unwrap();
        let mut stages = BTreeMap::new();
        for stage in RoutingStage::ALL {
            stages.insert(
                stage.as_str(),
                if stage.has_slot() {
                    json!({"mode": "service", "service_id": service_id})
                } else {
                    json!({"mode": "none"})
                },
            );
        }
        let policy = RoutingPolicy::parse(
            &json!({
                "schema": "rsia.model_routing_policy.v1",
                "namespace": &ns,
                "sampling_profile": "temperature_zero_v1",
                "stages": stages,
            }),
            &ns,
        )
        .unwrap();

        let mut session = store.session().await.unwrap();
        session
            .insert_service_registration(
                &admin,
                service_id,
                &rec.registration_json,
                &rec.registration_digest,
                service_id,
                &hash(service_id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        let bind_req = parse_routing_bind_request(&json!({
            "request_key": "bind-loopback-fake-model",
            "expected_current_binding_seq": 0,
            "policy": serde_json::to_value(&policy).unwrap(),
        }))
        .unwrap();
        session
            .bind_routing_policy(&admin, &bind_req, &transport_code_digest(), 10)
            .await
            .unwrap();

        // 2. Seed `rollback_recorded`, `job_blocked`, and `capacity_near_limit` (9,000 events >= 90%).
        let rel_rb = PersistentRelease {
            id: "rel-rb-egress-1".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "cand-rb-egress-1".into(),
            bundle_digest: d("bundle-rb-egress-1"),
            environment_digest: d("env-rb-egress-1"),
            profile_id: "prof-egress".into(),
            parent_digest: d("parent-rb-egress-1"),
            baseline_bundle_digest: d("base-rb-egress-1"),
            report_id: "rep-rb-egress-1".into(),
            report_digest: d("repd-rb-egress-1"),
            proposer_actor: "worker-1".into(),
            evaluator_actor: "eval-egress".into(),
            approved_by: "admin-egress".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 2,
            state: PersistentReleaseState::RolledBack,
            delivery_environment_digest: None,
        };
        session
            .put(&admin, "release", &rel_rb.id, admin.actor(), &rel_rb)
            .await
            .unwrap();

        let blocked_job = ManagementJobV2 {
            id: "job-blocked-egress-1".into(),
            schema_version: "rsia.management_job.v2".into(),
            operation: "seed.install".into(),
            request_key: "rk-job-blocked-egress-1".into(),
            payload_digest: d("job-blocked-egress-1"),
            owner_actor: admin.actor().into(),
            owner_role: Role::Admin,
            state: ManagementJobState::Blocked,
            step: "done".into(),
            private_input_ref: "in-job-blocked-egress-1".into(),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 1,
            diagnostics: Vec::new(),
            created_at: now_s - 60,
            finished_at: Some(now_s - 55),
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        session
            .put(&admin, "job", &blocked_job.id, admin.actor(), &blocked_job)
            .await
            .unwrap();

        session
            .put(
                &admin,
                "artifact",
                "imp-events-egress-90pct",
                admin.actor(),
                &json!({
                    "id": "imp-events-egress-90pct",
                    "schema_version": "rsia.e16.import_result.v3",
                    "payload": {"aggregate_summary": {"total_events": 9_000}}
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();

        // 3. Seed `budget_low` (85% spent) and `budget_unreconciled` (uncertain call > 24h).
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    billing_scope: "scope-egress-low".into(),
                    root_budget_id: "rb-egress-low".into(),
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "payer-egress".into(),
                    authorization_receipt_digest: d("scope-egress-low"),
                    per_call_cap_micros: 1_000_000,
                    total_limit_micros: 10_000_000,
                    allowed_namespaces: vec![ns.clone()],
                    created_at: now_s - 500,
                },
            )
            .await
            .unwrap();

        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE root_budgets SET spent_micros = 8500000 WHERE billing_scope = 'scope-egress-low'",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_dispatch_groups (billing_scope, dispatch_group_id, owner_namespace, created_at)
             VALUES ('scope-egress-low', 'grp-egress-1', ?1, ?2)",
        )
        .bind(&ns)
        .bind(now_s - day_s - 200)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO root_budget_calls
             (billing_scope, call_id, dispatch_group_id, namespace, stage, actual_input_digest,
              reserved_micros, state, lease_token, lease_epoch, lease_until,
              dispatch_id, execution_closed, execution_closed_at, execution_close_reason,
              created_at, dispatched_at)
             VALUES ('scope-egress-low', 'call-uncertain-egress-1', 'grp-egress-1', ?1, 'reflection', ?2,
                     1000, 'uncertain', 'tok', 1, 0,
                     'disp-egress-1', 1, ?3, 'done', ?3, ?3)",
        )
        .bind(&ns)
        .bind(d("call-uncertain-egress-1"))
        .bind(now_s - day_s - 120)
        .execute(&pool)
        .await
        .unwrap();

        // 4. Seed `candidate_pending_stale` (> 7d) and `revoke_cleanup_pending` (> 24h).
        //    No `backup.create` succeeded job exists -> `backup_stale` fires automatically.
        sqlx::query(
            "INSERT INTO view_candidate_index
             (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest,
              report_id, report_digest, profile_id, proposer_actor, state, created_at_ms)
             VALUES (?1, 1, 'cand-stale-egress-1', ?2, ?3, ?4, NULL, NULL, 'prof-egress', 'worker-1', 'pending', ?5)",
        )
        .bind(&ns)
        .bind(d("p-cand-stale-egress-1"))
        .bind(d("b-cand-stale-egress-1"))
        .bind(d("e-cand-stale-egress-1"))
        .bind(now_ms - week_ms - 60_000)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO revoke_cleanup_jobs
             (namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest,
              state, processed_nodes, created_at, updated_at)
             VALUES (?1, 'rcj-egress-24h', 'run', 'run-src-egress', 1, ?2, 'pending', 0, ?3, ?3)",
        )
        .bind(&ns)
        .bind(d("rcj-egress-24h"))
        .bind(now_s - day_s - 120)
        .execute(&pool)
        .await
        .unwrap();

        pool.close().await;
        store.close().await;
    }

    let tok_agent = "EGRESS-AGENT-TOKEN-0123456789";
    let tok_obs = "EGRESS-OBSERVER-TOKEN-0123456789";
    let tok_admin = "EGRESS-ADMIN-TOKEN-0123456789";
    let tok_eval = "EGRESS-EVALUATOR-TOKEN-0123456789";
    let all_secrets = [tok_agent, tok_obs, tok_admin, tok_eval];

    let agent_file = scratch.0.join("agent.tok");
    let obs_file = scratch.0.join("observer.tok");
    write_mode_file(&agent_file, format!("{tok_agent}\n").as_bytes(), 0o600);
    write_mode_file(&obs_file, format!("{tok_obs}\n").as_bytes(), 0o600);
    let id_file = scratch.0.join("identities.json");
    let id_doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": &ns,
        "identities": [
            {
                "role": "agent",
                "actor": "egress-agent",
                "token_file": agent_file.to_str().unwrap(),
                "host_class": "test-host",
                "ingress": "http"
            },
            {
                "role": "observer",
                "actor": "egress-observer",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    write_mode_file(&id_file, id_doc.as_bytes(), 0o600);

    let proxy_url = proxy_tripwire.endpoint("");
    let serve_stdout = scratch.0.join("serve.stdout");
    let serve_stderr = scratch.0.join("serve.stderr");
    let mut serve_cmd = base_rsia_command(&scratch.0);
    serve_cmd
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            &ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
        .env("RSIA_ADMIN_TOKEN", tok_admin)
        .env("RSIA_EVALUATOR_TOKEN", tok_eval)
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .stdout(File::create(&serve_stdout).unwrap())
        .stderr(File::create(&serve_stderr).unwrap());
    let mut serve = ChildGuard(serve_cmd.spawn().expect("spawn rsia serve"));
    let serve_url = wait_for_serve_url(&mut serve, &serve_stderr, &all_secrets).await;
    let serve_port: u16 = serve_url
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .expect("parse serve port");
    let serve_pid = serve.0.id();
    let forbidden_ports = [fake_model.addr.port(), proxy_tripwire.addr.port()];

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // Confirm the mounted fake model routing policy is genuinely active at runtime.
    let budget_resp: Value = client
        .post(format!("{serve_url}/v1/manage/view.budget.summary"))
        .bearer_auth(tok_obs)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        budget_resp["routing_binding"].is_object(),
        "expected mounted routing_binding on live rsia serve: {budget_resp}"
    );
    assert_eq!(fake_model.accepts(), 0);
    assert_eq!(proxy_tripwire.accepts(), 0);

    let snapshot_before = full_db_snapshot(&db_path).await;
    assert_serve_has_no_outbound_tcp_sockets(serve_pid, serve_port, &forbidden_ports);

    // Exercise `view.findings.list` across Observer, Evaluator, and Admin tokens,
    // including full list, filtered queries, and cursor pagination.
    let expected_kinds = BTreeSet::from([
        "backup_stale",
        "budget_low",
        "budget_unreconciled",
        "candidate_pending_stale",
        "capacity_near_limit",
        "job_blocked",
        "revoke_cleanup_pending",
        "rollback_recorded",
    ]);
    for token in [tok_obs, tok_eval, tok_admin] {
        let resp = client
            .post(format!("{serve_url}/v1/manage/view.findings.list"))
            .bearer_auth(token)
            .json(&json!({"page_size": 50}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        let kinds: BTreeSet<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds, expected_kinds,
            "all 8 wired H-3 finding checks must execute and return findings: {body}"
        );
        assert_serve_has_no_outbound_tcp_sockets(serve_pid, serve_port, &forbidden_ports);
    }

    for filter_body in [
        json!({"severity": "critical"}),
        json!({"kind": "backup_stale"}),
    ] {
        let resp = client
            .post(format!("{serve_url}/v1/manage/view.findings.list"))
            .bearer_auth(tok_obs)
            .json(&filter_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert!(!body["items"].as_array().unwrap().is_empty(), "{body}");
    }

    // Walk paginated `view.findings.list` (`page_size: 3`) to end.
    let mut cursor: Option<String> = None;
    let mut paged_count = 0usize;
    loop {
        let req_body = match &cursor {
            Some(c) => json!({"page_size": 3, "cursor": c}),
            None => json!({"page_size": 3}),
        };
        let resp = client
            .post(format!("{serve_url}/v1/manage/view.findings.list"))
            .bearer_auth(tok_obs)
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let page: Value = resp.json().await.unwrap();
        paged_count += page["items"].as_array().unwrap().len();
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(paged_count, 8);

    // Core `plan2:H3-02(4)` / `plan2:N-17` assertions: 0 model requests, 0 outbound sockets, 0 DB writes.
    assert_serve_has_no_outbound_tcp_sockets(serve_pid, serve_port, &forbidden_ports);
    assert_eq!(
        fake_model.accepts(),
        0,
        "fake model server received TCP connection during view.findings.list"
    );
    assert_eq!(
        fake_model.http_requests(),
        0,
        "fake model server received HTTP request during view.findings.list"
    );
    assert_eq!(
        proxy_tripwire.accepts(),
        0,
        "outbound proxy tripwire received TCP connection during view.findings.list"
    );
    let snapshot_after = full_db_snapshot(&db_path).await;
    assert_eq!(
        snapshot_after, snapshot_before,
        "view.findings.list must leave SQLite database byte-for-byte unchanged"
    );

    // Self-check fail-closed lsof verification: empty stdout must panic rather
    // than silently passing.
    assert!(
        std::panic::catch_unwind(|| {
            verify_lsof_tcp_output("", "", serve_pid, serve_port, &forbidden_ports)
        })
        .is_err(),
        "empty lsof output must fail closed when listening row is missing"
    );

    // Stop `rsia serve`, then run positive control probes proving both tripwires
    // were live and reachable throughout the test.
    drop(serve);
    let _ = TcpStream::connect(fake_model.addr).expect("positive control: connect fake model");
    let _ = TcpStream::connect(proxy_tripwire.addr).expect("positive control: connect proxy");
    for _ in 0..100 {
        if fake_model.accepts() >= 1 && proxy_tripwire.accepts() >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fake_model.accepts(), 1, "fake model listener must be live");
    assert_eq!(
        proxy_tripwire.accepts(),
        1,
        "proxy tripwire listener must be live"
    );
}
