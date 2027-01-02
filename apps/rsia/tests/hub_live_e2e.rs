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
use evo_http::IDENTITIES_SCHEMA_V1;
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
