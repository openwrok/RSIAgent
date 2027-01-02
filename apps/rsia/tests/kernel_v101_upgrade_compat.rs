//! Cross-version upgrade, restore, startup, and legacy audit-witness
//! verification against the pinned phase-one kernel tag `rsia-v1.0.1-kernel`
//! (`plan2:A1-21`, `plan2:AM-59`, `plan2:D-119`, `plan2:MT-22`).
//!
//! Two test layers:
//! 1. `tag_restore_script_and_migrations_interoperate_with_current_upgrade_snapshot_and_serve`
//!    runs in default `cargo test --workspace --locked` without compiling a
//!    second Rust workspace. It extracts the verbatim `scripts/restore_backup.py`
//!    and phase-one SQL migration set from `refs/tags/rsia-v1.0.1-kernel`,
//!    runs current `rsia upgrade-snapshot`, runs the tagged restore script
//!    twice consecutively (asserting zero added snapshot files), runs the
//!    current restore script + `rsia restore-scrub`, boots current `rsia serve`
//!    on both the upgraded live database and the restored directory, and
//!    verifies legacy role audit witnesses directly and through
//!    `resolve_compiler_inputs` (plus a 1-byte tamper counterexample).
//! 2. `real_v101_kernel_binary_builds_db_and_passes_bidirectional_upgrade_restore_startup_and_witnesses`
//!    (`#[ignore]`, documented in `docs/operations.md`) checks out a clean
//!    temporary worktree at `rsia-v1.0.1-kernel`, builds the tagged `rsia`
//!    binary and tagged engine driver, creates the live phase-one database
//!    solely through tagged kernel APIs and tagged `rsia serve`, and verifies
//!    both the tagged kernel side and the current build side end to end.

#![cfg(unix)]

use evo_core::contract::{HostCapabilities, Profile, SkillSnapshot, SystemSnapshot};
use evo_core::evidence::Purpose;
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FrozenCompilerProfile, HOST_SCHEMA,
    PROFILE_SCHEMA, PROVIDER_SCHEMA, ROOT_SCHEMA, RegisteredExternalProvider, RegisteredFormalHost,
    content_digest, empty_root_strategy, resolve_compiler_inputs,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const KERNEL_TAG: &str = "rsia-v1.0.1-kernel";
const KERNEL_TAG_OBJECT: &str = "f6f46229e2067334383351199476c664627c2589";
const KERNEL_COMMIT: &str = "e96a11bf66333f7a8c9c839571ef38033e375813";
const KERNEL_CARGO_LOCK_SHA256: &str =
    "471156a099a85f87b828a6bdd5dad4532c6be24ab05df576626d47561668195d";

const NS_NO_WM: &str = "ns_unwatermarked";
const NS_WITH_WM: &str = "ns_watermarked";
const ADMIN_ACTOR: &str = "legacy-admin";
const WORKER_ACTOR: &str = "legacy-worker";
const HOST_ACTOR: &str = "legacy-host";
const PROFILE_ID: &str = "legacy-upgrade-profile";
const HTTP_TOKEN: &str = "rsia-a121-http-token-0123456789abcdef";
const HOST_TOKEN: &str = "rsia-a121-host-token-0123456789abcdef";
const ADMIN_TOKEN: &str = "rsia-a121-admin-token-0123456789abcdef";

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("apps dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn current_rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
}

struct ScratchDir {
    root: PathBuf,
    worktree: Option<(PathBuf, PathBuf)>,
}

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir");
        let root = base.join(format!(
            "rsia-a121-{label}-{}-{seq}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create scratch root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod scratch root");
        Self {
            root,
            worktree: None,
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn register_worktree(&mut self, repo: PathBuf, wt: PathBuf) {
        self.worktree = Some((repo, wt));
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if let Some((repo, wt)) = self.worktree.take() {
            let _ = Command::new("git")
                .args([
                    "-C",
                    repo.to_str().expect("repo utf8"),
                    "worktree",
                    "remove",
                    "--force",
                    wt.to_str().expect("wt utf8"),
                ])
                .output();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("git stdout utf8")
}

fn verify_kernel_tag_pins(repo: &Path) {
    let tag_ref = format!("refs/tags/{KERNEL_TAG}");
    let tag_oid = run_git(repo, &["rev-parse", &tag_ref]).trim().to_owned();
    assert_eq!(
        tag_oid, KERNEL_TAG_OBJECT,
        "pinned tag object mismatch for {KERNEL_TAG}"
    );
    let commit_ref = format!("refs/tags/{KERNEL_TAG}^{{commit}}");
    let commit_oid = run_git(repo, &["rev-parse", &commit_ref]).trim().to_owned();
    assert_eq!(
        commit_oid, KERNEL_COMMIT,
        "pinned commit mismatch for {KERNEL_TAG}"
    );
}

fn run_python(script: &str, args: &[&str]) -> String {
    let out = Command::new("python3")
        .args(["-B", "-c", script])
        .args(args)
        .output()
        .expect("spawn python3");
    assert!(
        out.status.success(),
        "python3 helper failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("python3 stdout utf8")
}

fn dir_tree_digests(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .expect("strip prefix")
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).expect("lstat");
            if meta.is_dir() {
                out.insert(rel, "<dir>".into());
                walk(base, &path, out);
            } else {
                let bytes = fs::read(&path).expect("read file");
                out.insert(rel, hash(&bytes));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn run_upgrade_snapshot(args: &[&str]) -> Output {
    Command::new(current_rsia_bin())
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
        "expected single JSON line; stdout={stdout:?} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(lines[0]).expect("valid JSON stdout")
}

struct RunningServe {
    child: Child,
    addr: String,
    stderr_rx: mpsc::Receiver<String>,
}

impl RunningServe {
    fn start(
        bin: &Path,
        db_path: &Path,
        namespace: &str,
        trusted_revocations_db: Option<&Path>,
    ) -> Self {
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--data",
            db_path.to_str().expect("db utf8"),
            "--namespace",
            namespace,
        ]);
        if let Some(trusted) = trusted_revocations_db {
            cmd.arg("--trusted-revocations-db").arg(trusted);
        }
        cmd.env("RSIA_HTTP_TOKEN", HTTP_TOKEN)
            .env("RSIA_HOST_TOKEN", HOST_TOKEN)
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn rsia serve");
        let stderr = child.stderr.take().expect("stderr pipe");
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(std::result::Result::ok) {
                let _ = tx.send(line);
            }
        });

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut seen = Vec::new();
        let addr = loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                while let Ok(line) = rx.try_recv() {
                    seen.push(line);
                }
                panic!(
                    "rsia serve ({}) exited early with {status:?}\nstderr:\n{}",
                    bin.display(),
                    seen.join("\n")
                );
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "timed out waiting for rsia serve ({}) to listen\nstderr:\n{}",
                    bin.display(),
                    seen.join("\n")
                );
            }
            match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
                Ok(line) => {
                    if let Some(rest) = line.strip_prefix("rsia http listening on ") {
                        break rest.trim().to_owned();
                    }
                    seen.push(line);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => continue,
            }
        };
        Self {
            child,
            addr,
            stderr_rx: rx,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn stop(mut self) {
        let pid = self.child.id();
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait rsia serve") {
                assert!(
                    status.success(),
                    "rsia serve did not exit cleanly after SIGTERM: {status:?}"
                );
                return;
            }
            if Instant::now() >= deadline {
                let mut tail = Vec::new();
                while let Ok(line) = self.stderr_rx.try_recv() {
                    tail.push(line);
                }
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!(
                    "rsia serve (pid {pid}) failed to exit within 20s after SIGTERM\nstderr:\n{}",
                    tail.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for RunningServe {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn loopback_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build loopback http client")
}

async fn probe_current_serve(base_url: &str, request_key: &str) {
    let client = loopback_http_client();
    let healthz = client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(healthz.status().as_u16(), 200, "GET /healthz must be 200");

    let v1 = client
        .get(format!("{base_url}/v1/health"))
        .bearer_auth(HTTP_TOKEN)
        .send()
        .await
        .expect("GET /v1/health");
    assert_eq!(v1.status().as_u16(), 200, "GET /v1/health must be 200");

    let v2 = client
        .get(format!("{base_url}/v2/health"))
        .bearer_auth(HTTP_TOKEN)
        .send()
        .await
        .expect("GET /v2/health");
    assert_eq!(v2.status().as_u16(), 200, "GET /v2/health must be 200");

    let prep = client
        .post(format!("{base_url}/v1/tools/prepare"))
        .bearer_auth(HTTP_TOKEN)
        .json(&json!({
            "request_key": request_key,
            "goal": "cross-version serve smoke check",
            "capabilities": ["fs_read"]
        }))
        .send()
        .await
        .expect("POST /v1/tools/prepare");
    assert_eq!(
        prep.status().as_u16(),
        200,
        "POST /v1/tools/prepare must be 200"
    );
}

fn legacy_formal_bundle(
    namespace: &str,
    profile_id: &str,
) -> (
    RegisteredFormalHost,
    RegisteredExternalProvider,
    FrozenCompilerProfile,
    EmptyRootAuthorization,
    CompilerInputRequest,
) {
    let available: BTreeSet<String> = ["fs_read".to_owned()].into();
    let caps = HostCapabilities {
        available: available.clone(),
        granted: available,
    };
    let snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: profile_id.into(),
        host_id: format!("a121-host-{namespace}"),
        host_version: "1.0.0".into(),
        model_id: "a121-model-v1".into(),
        tools: vec![],
        mandatory_context_digest: hash(b"a121-mandatory-context"),
    };
    let env_digest =
        fingerprint(&("rsia.legacy_environment.v1", &snapshot, &caps)).expect("environment digest");
    let host = RegisteredFormalHost {
        id: format!("a121-host-reg-{namespace}"),
        schema_version: HOST_SCHEMA.into(),
        namespace: namespace.into(),
        host_id: snapshot.host_id.clone(),
        host_version: snapshot.host_version.clone(),
        code_digest: hash(format!("a121-host-code-{namespace}").as_bytes()),
        grader_code_digest: hash(format!("a121-grader-code-{namespace}").as_bytes()),
        host_uid: 63001,
        grader_uid: 63002,
        administrator_uid: 63003,
        host_workspace: "/unavailable/a121-host".into(),
        grader_workspace: "/unavailable/a121-grader".into(),
        grader_credential_environment_key: "RSIA_A121_GRADER_KEY".into(),
        host_principal: hash(b"a121-host-principal"),
        grader_principal: hash(b"a121-grader-principal"),
        administrator_principal: hash(b"a121-admin-principal"),
        worker_principal: hash(b"a121-worker-principal"),
        credential_binding_digest: hash(b"a121-cred-binding"),
        isolated_workspace_digest: hash(b"a121-host-ws"),
        grader_workspace_digest: hash(b"a121-grader-ws"),
        snapshot: snapshot.clone(),
        capabilities: caps.clone(),
        host_surface_digest: hash(b"a121-surface"),
        adapter_digest: hash(b"a121-adapter"),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let provider = RegisteredExternalProvider {
        id: format!("a121-provider-{namespace}"),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: namespace.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://a121.invalid/v1/chat/completions".into(),
        provider_model: "a121-model-v1".into(),
        model_digest: hash(b"a121-model-v1"),
        transport_code_digest: host.code_digest.clone(),
        credential_environment_key: "RSIA_A121_PROVIDER_KEY".into(),
        credential_principal: host.host_principal.clone(),
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        input_micros_per_million_tokens: 1,
        output_micros_per_million_tokens: 1,
        max_output_tokens: 256,
        authorized_by: ADMIN_ACTOR.into(),
    };
    let prof = FrozenCompilerProfile {
        id: format!("a121-profile-{namespace}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: namespace.into(),
        profile_id: profile_id.into(),
        version: 1,
        host_registration_id: host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: None,
        system_snapshot: snapshot,
        capabilities: caps.clone(),
        environment_digest: env_digest.clone(),
        baseline_skill: SkillSnapshot::empty(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: ADMIN_ACTOR.into(),
    };
    let root = EmptyRootAuthorization {
        id: format!("a121-root-{namespace}"),
        schema_version: ROOT_SCHEMA.into(),
        namespace: namespace.into(),
        profile_registration_id: prof.id.clone(),
        profile_digest: fingerprint(&prof).expect("profile digest"),
        host_registration_id: host.id.clone(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let req = CompilerInputRequest {
        profile: Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest: root.digest().expect("root digest"),
            baseline_digest: prof.baseline_digest().expect("baseline digest"),
        },
        search_parent: SkillSnapshot::empty(),
        baseline: prof.baseline_skill.clone(),
        search_parent_strategy: Strategy::default(),
        expected_parent_strategy_digest: None,
        baseline_strategy: prof.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: env_digest,
        purpose: Purpose::Development,
        revoke_watermark: 0,
    };
    (host, provider, prof, root, req)
}

fn admin_content_witness_pair(ns: &str, kind: &str, id: &str, body: &Value) -> (String, String) {
    let op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(ns, kind, id)).expect("witness op fp")
    );
    let entity = fingerprint(&(ns, kind, id, content_digest(body).expect("content digest")))
        .expect("witness entity fp");
    (op, entity)
}

fn parse_role(label: &str) -> Role {
    match label {
        "admin" => Role::Admin,
        "worker" => Role::Worker,
        "host" => Role::Host,
        "evaluator" => Role::Evaluator,
        "agent" => Role::Agent,
        other => panic!("unexpected role label: {other}"),
    }
}

/// Runs in default `cargo test --workspace --locked` using the verbatim
/// `scripts/restore_backup.py` and phase-one SQL migrations extracted directly
/// from `refs/tags/rsia-v1.0.1-kernel` (`plan2:A1-21`, `plan2:AM-59`,
/// `plan2:D-119`).
#[tokio::test]
async fn tag_restore_script_and_migrations_interoperate_with_current_upgrade_snapshot_and_serve() {
    let repo = repo_root();
    verify_kernel_tag_pins(&repo);

    let scratch = ScratchDir::new("tag-interop");
    let kernel_tree = scratch.path().join("kernel-tree");
    fs::create_dir_all(&kernel_tree).expect("mkdir kernel_tree");
    fs::set_permissions(&kernel_tree, fs::Permissions::from_mode(0o700)).expect("chmod");

    // Materialize exact tagged restore_backup.py and phase-one SQL migrations.
    let archive_script = r#"
import io, subprocess, sys, tarfile
repo, rev, dst = sys.argv[1], sys.argv[2], sys.argv[3]
raw = subprocess.check_output(
    ["git", "-C", repo, "archive", rev, "scripts/restore_backup.py", "crates/evo-storage/migrations"],
)
with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
    tf.extractall(dst)
"#;
    run_python(
        archive_script,
        &[
            repo.to_str().expect("repo utf8"),
            KERNEL_COMMIT,
            kernel_tree.to_str().expect("kernel_tree utf8"),
        ],
    );
    let kernel_restore_py = kernel_tree.join("scripts/restore_backup.py");
    let kernel_mig_dir = kernel_tree.join("crates/evo-storage/migrations");
    assert!(kernel_restore_py.is_file(), "missing tagged restore script");
    let sql_count = fs::read_dir(&kernel_mig_dir)
        .expect("read tagged migrations")
        .filter(|e| {
            e.as_ref()
                .ok()
                .is_some_and(|d| d.path().extension().is_some_and(|ext| ext == "sql"))
        })
        .count();
    assert_eq!(sql_count, 7, "tagged kernel must hold 7 SQL migrations");

    let live_dir = scratch.path().join("live-data");
    fs::create_dir_all(&live_dir).expect("mkdir live-data");
    fs::set_permissions(&live_dir, fs::Permissions::from_mode(0o700)).expect("chmod live-data");
    let live_db = live_dir.join("rsia.sqlite3");

    // Build genuine phase-one formal records + role audit witnesses across two
    // namespaces: `NS_NO_WM` (no revoke_watermark row) and `NS_WITH_WM` (seq=1).
    let (host_no_wm, prov_no_wm, prof_no_wm, root_no_wm, req_no_wm) =
        legacy_formal_bundle(NS_NO_WM, PROFILE_ID);
    let (host_wm, prov_wm, prof_wm, root_wm, mut req_wm) =
        legacy_formal_bundle(NS_WITH_WM, PROFILE_ID);
    req_wm.revoke_watermark = 1;

    let mut objects_seed: Vec<Value> = Vec::new();
    let mut edges_seed: Vec<Value> = Vec::new();
    let mut audits_seed: Vec<Value> = Vec::new();
    let mut witnesses_to_verify: Vec<(String, &'static str, String, String)> = Vec::new();

    for (ns, host, prov, prof, root) in [
        (NS_NO_WM, &host_no_wm, &prov_no_wm, &prof_no_wm, &root_no_wm),
        (NS_WITH_WM, &host_wm, &prov_wm, &prof_wm, &root_wm),
    ] {
        let sel_id = format!("formal-profile-{PROFILE_ID}");
        let sel_body = json!({
            "id": sel_id,
            "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": PROFILE_ID,
            "registration_id": prof.id,
            "registration_digest": fingerprint(prof).expect("prof fp"),
        });
        let root_digest = root.digest().expect("root digest");
        let parent_sel_body = json!({
            "id": root_digest,
            "schema_version": "rsia.formal_parent_selection.v1",
            "authority": {"EmptyRoot": {"id": root.id}},
        });

        let items: Vec<(&str, &str, Value)> = vec![
            ("artifact", &host.id, serde_json::to_value(host).unwrap()),
            ("artifact", &prov.id, serde_json::to_value(prov).unwrap()),
            ("artifact", &prof.id, serde_json::to_value(prof).unwrap()),
            ("artifact", &sel_id, sel_body),
            ("artifact", &root.id, serde_json::to_value(root).unwrap()),
            ("formal_parent", &root_digest, parent_sel_body),
        ];
        for (kind, id, body) in &items {
            objects_seed.push(json!({
                "ns": ns,
                "kind": kind,
                "id": id,
                "owner": ADMIN_ACTOR,
                "body": serde_json::to_string(body).unwrap(),
            }));
            let (op, ent) = admin_content_witness_pair(ns, kind, id, body);
            audits_seed.push(json!({
                "ns": ns,
                "actor": ADMIN_ACTOR,
                "role": "admin",
                "operation": op,
                "entity": ent,
                "timestamp": 1_759_000_100_i64,
            }));
            witnesses_to_verify.push((ns.to_owned(), "admin", op, ent));
        }

        for (sk, si, dk, di) in [
            ("artifact", prof.id.as_str(), "artifact", host.id.as_str()),
            ("artifact", prof.id.as_str(), "artifact", prov.id.as_str()),
            ("artifact", root.id.as_str(), "artifact", prof.id.as_str()),
            (
                "formal_parent",
                root_digest.as_str(),
                "artifact",
                root.id.as_str(),
            ),
        ] {
            edges_seed.push(json!({
                "ns": ns,
                "sk": sk,
                "si": si,
                "dk": dk,
                "di": di,
            }));
        }

        // Additional distinct role authorization witnesses (worker and host).
        let worker_op = format!("legacy.worker.stage.{ns}");
        let worker_ent = hash(format!("worker-entity-{ns}").as_bytes());
        audits_seed.push(json!({
            "ns": ns,
            "actor": WORKER_ACTOR,
            "role": "worker",
            "operation": worker_op,
            "entity": worker_ent,
            "timestamp": 1_759_000_101_i64,
        }));
        witnesses_to_verify.push((ns.to_owned(), "worker", worker_op, worker_ent));

        let host_op = format!("legacy.host.attest.{ns}");
        let host_ent = hash(format!("host-entity-{ns}").as_bytes());
        audits_seed.push(json!({
            "ns": ns,
            "actor": HOST_ACTOR,
            "role": "host",
            "operation": host_op,
            "entity": host_ent,
            "timestamp": 1_759_000_102_i64,
        }));
        witnesses_to_verify.push((ns.to_owned(), "host", host_op, host_ent));
    }

    let seed_json_path = scratch.path().join("seed-plan.json");
    fs::write(
        &seed_json_path,
        serde_json::to_vec(&json!({
            "objects": objects_seed,
            "edges": edges_seed,
            "audits": audits_seed,
            "watermarks": [
                {"ns": NS_WITH_WM, "seq": 1, "digest": hash(b"legacy-wm-1")}
            ]
        }))
        .unwrap(),
    )
    .expect("write seed plan");

    let seed_py = r#"
import hashlib, json, pathlib, sqlite3, sys
db_path = pathlib.Path(sys.argv[1])
mig_dir = pathlib.Path(sys.argv[2])
plan = json.loads(pathlib.Path(sys.argv[3]).read_text("utf-8"))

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
    raw = sql_file.read_bytes()
    checksum = hashlib.sha384(raw).digest()
    con.executescript(raw.decode("utf-8"))
    con.execute(
        "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time) VALUES(?, ?, 1, ?, 1)",
        (ver, desc.replace("_", " "), sqlite3.Binary(checksum)),
    )

for obj in plan["objects"]:
    con.execute(
        "INSERT INTO objects(namespace, kind, id, owner, body) VALUES(?, ?, ?, ?, ?)",
        (obj["ns"], obj["kind"], obj["id"], obj["owner"], obj["body"]),
    )
for edge in plan["edges"]:
    con.execute(
        "INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES(?, ?, ?, ?, ?)",
        (edge["ns"], edge["sk"], edge["si"], edge["dk"], edge["di"]),
    )
for wm in plan["watermarks"]:
    con.execute(
        "INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, ?, ?)",
        (wm["ns"], wm["seq"], wm["digest"]),
    )

prev_by_ns = {}
for row in plan["audits"]:
    ns = row["ns"]
    prev = prev_by_ns.get(ns, "")
    payload = json.dumps(
        {
            "actor": row["actor"],
            "entity": row["entity"],
            "operation": row["operation"],
            "role": row["role"],
            "timestamp": row["timestamp"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(f"{prev}\n{payload}".encode("utf-8")).hexdigest()
    con.execute(
        "INSERT INTO audit(namespace, payload, previous_hash, digest) VALUES(?, ?, ?, ?)",
        (ns, payload, prev, digest),
    )
    prev_by_ns[ns] = digest

con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
con.close()
for suffix in ("-wal", "-shm"):
    p = pathlib.Path(str(db_path) + suffix)
    if p.exists():
        p.unlink()
"#;
    run_python(
        seed_py,
        &[
            live_db.to_str().unwrap(),
            kernel_mig_dir.to_str().unwrap(),
            seed_json_path.to_str().unwrap(),
        ],
    );
    fs::set_permissions(&live_db, fs::Permissions::from_mode(0o600)).expect("chmod db");

    // 1. Current `rsia upgrade-snapshot --check` leaves DB untouched and flags NS_NO_WM.
    let db_sha_before = hash(&fs::read(&live_db).expect("read db"));
    let check_out = run_upgrade_snapshot(&[
        "--data-dir",
        live_dir.to_str().unwrap(),
        "--name",
        "pre-phase2",
        "--check",
    ]);
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "upgrade-snapshot --check failed: stderr={}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json = parse_single_line_json(&check_out);
    assert_eq!(check_json["status"], "ok");
    assert_eq!(
        check_json["namespaces_needing_level0_watermark"],
        json!([NS_NO_WM])
    );
    assert_eq!(
        hash(&fs::read(&live_db).expect("read db after check")),
        db_sha_before,
        "--check must not mutate database"
    );

    // 2. Live `rsia upgrade-snapshot` backfills NS_NO_WM and emits snapshot + delta.
    let snap_out = run_upgrade_snapshot(&[
        "--data-dir",
        live_dir.to_str().unwrap(),
        "--name",
        "pre-phase2",
    ]);
    assert_eq!(
        snap_out.status.code(),
        Some(0),
        "upgrade-snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&snap_out.stdout),
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json = parse_single_line_json(&snap_out);
    assert_eq!(snap_json["status"], "ok");
    assert_eq!(snap_json["backfilled_namespaces"], json!([NS_NO_WM]));
    let snapshot_dir = PathBuf::from(snap_json["snapshot_dir"].as_str().unwrap());
    let delta_path = PathBuf::from(snap_json["revoke_delta_path"].as_str().unwrap());
    assert!(snapshot_dir.join("backup-manifest.json").is_file());
    assert!(delta_path.is_file());

    // 3. Tagged `rsia-v1.0.1-kernel` restore_backup.py restores twice cleanly
    //    without adding or modifying a single file inside `snapshot_dir`.
    let snap_tree_before = dir_tree_digests(&snapshot_dir);
    for idx in 1..=2 {
        let dest = scratch.path().join(format!("kernel-restore-{idx}"));
        let out = Command::new("python3")
            .args([
                "-B",
                kernel_restore_py.to_str().unwrap(),
                "--backup",
                snapshot_dir.to_str().unwrap(),
                "--dest",
                dest.to_str().unwrap(),
                "--revoke-delta",
                delta_path.to_str().unwrap(),
                "--trusted-revocations-db",
                live_db.to_str().unwrap(),
            ])
            .output()
            .expect("run tagged restore_backup.py");
        assert!(
            out.status.success(),
            "tagged restore_backup.py #{idx} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("RESTORE_OK"),
            "tagged restore #{idx} missing RESTORE_OK"
        );
        assert!(dest.join("rsia.sqlite3").is_file());
    }
    assert_eq!(
        dir_tree_digests(&snapshot_dir),
        snap_tree_before,
        "snapshot directory must have zero added or altered files after two kernel restores"
    );

    // 4. Upgrade the live database by booting current `rsia serve` (migrating
    //    cleanly through the Phase-2 schema) and probing health + prepare.
    {
        let srv = RunningServe::start(&current_rsia_bin(), &live_db, NS_NO_WM, None);
        probe_current_serve(&srv.base_url(), "rk-a121-cur-live").await;
        srv.stop();
    }

    // 5. Current `scripts/restore_backup.py --rsia-bin <current rsia>` restores
    //    the Phase-1 snapshot against the upgraded trusted live database,
    //    applies missing Phase-2 migrations, and runs `rsia restore-scrub`.
    let cur_restore_dir = scratch.path().join("current-restore");
    let cur_restore_py = repo.join("scripts/restore_backup.py");
    let cur_restore_out = Command::new("python3")
        .args([
            "-B",
            cur_restore_py.to_str().unwrap(),
            "--rsia-bin",
            current_rsia_bin().to_str().unwrap(),
            "--backup",
            snapshot_dir.to_str().unwrap(),
            "--dest",
            cur_restore_dir.to_str().unwrap(),
            "--revoke-delta",
            delta_path.to_str().unwrap(),
            "--trusted-revocations-db",
            live_db.to_str().unwrap(),
        ])
        .output()
        .expect("run current restore_backup.py");
    assert!(
        cur_restore_out.status.success(),
        "current restore_backup.py failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cur_restore_out.stdout),
        String::from_utf8_lossy(&cur_restore_out.stderr)
    );
    assert!(String::from_utf8_lossy(&cur_restore_out.stdout).contains("RESTORE_OK"));
    assert!(cur_restore_dir.join("restore.scrub.json").is_file());
    let cur_restore_db = cur_restore_dir.join("rsia.sqlite3");
    let user_ver = run_python(
        "import sqlite3, sys; c=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True); print(c.execute('PRAGMA user_version').fetchone()[0], end=''); c.close()",
        &[cur_restore_db.to_str().unwrap()],
    );
    assert_eq!(
        user_ver, "0",
        "restore-scrub must clear PRAGMA user_version"
    );

    //    Boot current `rsia serve` on the cross-version restored+scrubbed DB.
    {
        let srv = RunningServe::start(
            &current_rsia_bin(),
            &cur_restore_db,
            NS_NO_WM,
            Some(&live_db),
        );
        probe_current_serve(&srv.base_url(), "rk-a121-cur-restore").await;
        srv.stop();
    }

    // 6. Verify every legacy role audit witness directly (`has_role_audit_witness`)
    //    and through the product compiler input path (`resolve_compiler_inputs`)
    //    on BOTH upgraded live DB and restored+scrubbed DB.
    for (label, db_path) in [
        ("upgraded-live", &live_db),
        ("current-restored", &cur_restore_db),
    ] {
        let store = Store::open(db_path).await.unwrap_or_else(|e| {
            panic!("current Store::open failed on {label}: {e:?}");
        });
        let mut s = store.session().await.unwrap();
        for (ns, role_label, op, ent) in &witnesses_to_verify {
            let reader = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
            let ok = s
                .has_role_audit_witness(&reader, parse_role(role_label), op, ent)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "{label}: has_role_audit_witness({ns}, {role_label}, {op}) errored: {e:?}"
                    )
                });
            assert!(
                ok,
                "{label}: expected true for witness ({ns}, {role_label}, {op})"
            );
        }
        let worker_no_wm = Context::new(NS_NO_WM, WORKER_ACTOR, Role::Worker).unwrap();
        resolve_compiler_inputs(&mut s, &worker_no_wm, &req_no_wm)
            .await
            .unwrap_or_else(|e| {
                panic!("{label}: resolve_compiler_inputs({NS_NO_WM}) failed: {e:?}")
            });
        let worker_wm = Context::new(NS_WITH_WM, WORKER_ACTOR, Role::Worker).unwrap();
        resolve_compiler_inputs(&mut s, &worker_wm, &req_wm)
            .await
            .unwrap_or_else(|e| {
                panic!("{label}: resolve_compiler_inputs({NS_WITH_WM}) failed: {e:?}")
            });
        drop(s);
        store.close().await;
    }

    // 7. Negative tamper counterexample on a cloned copy of cur_restore_db:
    //    flipping one byte in a legacy audit payload triggers `audit chain or payload mismatch`.
    let tamper_dir = scratch.path().join("tamper-copy");
    fs::create_dir_all(&tamper_dir).expect("mkdir tamper");
    fs::set_permissions(&tamper_dir, fs::Permissions::from_mode(0o700)).expect("chmod tamper");
    let tamper_db = tamper_dir.join("rsia.sqlite3");
    fs::copy(&cur_restore_db, &tamper_db).expect("copy db for tamper");
    fs::set_permissions(&tamper_db, fs::Permissions::from_mode(0o600)).expect("chmod tamper db");
    run_python(
        r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT seq, payload FROM audit WHERE namespace=? ORDER BY seq ASC LIMIT 1", (sys.argv[2],)).fetchone()
assert row is not None
seq, payload = row
tampered = payload.replace("legacy-admin", "tamper-admin", 1)
assert tampered != payload
con.execute("UPDATE audit SET payload=? WHERE namespace=? AND seq=?", (tampered, sys.argv[2], seq))
con.commit()
con.close()
"#,
        &[tamper_db.to_str().unwrap(), NS_NO_WM],
    );
    let tamper_store = Store::open(&tamper_db).await.unwrap();
    let mut s = tamper_store.session().await.unwrap();
    let reader = Context::new(NS_NO_WM, WORKER_ACTOR, Role::Worker).unwrap();
    let (_, _, ref op, ref ent) = witnesses_to_verify[0];
    let err = s
        .has_role_audit_witness(&reader, Role::Admin, op, ent)
        .await
        .expect_err("tampered audit row must fail witness verification");
    assert!(
        err.to_string().contains("audit chain or payload mismatch"),
        "expected audit chain or payload mismatch, got: {err}"
    );
    drop(s);
    tamper_store.close().await;
}

const V101_KERNEL_DRIVER_SOURCE: &str = r#"
use evo_core::contract::{HostCapabilities, Profile, SkillSnapshot, SystemSnapshot};
use evo_core::evidence::Purpose;
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, FrozenCompilerProfile,
    HOST_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA, ROOT_SCHEMA, RegisteredExternalProvider,
    RegisteredFormalHost, content_digest, empty_root_strategy, resolve_compiler_inputs,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;

const NS_NO_WM: &str = "ns_unwatermarked";
const NS_WITH_WM: &str = "ns_watermarked";
const ADMIN_ACTOR: &str = "legacy-admin";
const WORKER_ACTOR: &str = "legacy-worker";
const HOST_ACTOR: &str = "legacy-host";
const PROFILE_ID: &str = "legacy-upgrade-profile";

fn build_bundle(
    namespace: &str,
) -> (
    RegisteredFormalHost,
    RegisteredExternalProvider,
    FrozenCompilerProfile,
    EmptyRootAuthorization,
    CompilerInputRequest,
) {
    let available: BTreeSet<String> = ["fs_read".to_owned()].into();
    let caps = HostCapabilities {
        available: available.clone(),
        granted: available,
    };
    let snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: PROFILE_ID.into(),
        host_id: format!("a121-v101-host-{namespace}"),
        host_version: "1.0.0".into(),
        model_id: "a121-v101-model".into(),
        tools: vec![],
        mandatory_context_digest: hash(b"a121-v101-mandatory-context"),
    };
    let env_digest = fingerprint(&("rsia.legacy_environment.v1", &snapshot, &caps)).unwrap();
    let host = RegisteredFormalHost {
        id: format!("a121-v101-host-reg-{namespace}"),
        schema_version: HOST_SCHEMA.into(),
        namespace: namespace.into(),
        host_id: snapshot.host_id.clone(),
        host_version: snapshot.host_version.clone(),
        code_digest: hash(format!("a121-v101-code-{namespace}").as_bytes()),
        grader_code_digest: hash(format!("a121-v101-grader-{namespace}").as_bytes()),
        host_uid: 63101,
        grader_uid: 63102,
        administrator_uid: 63103,
        host_workspace: "/unavailable/v101-host".into(),
        grader_workspace: "/unavailable/v101-grader".into(),
        grader_credential_environment_key: "RSIA_V101_GRADER_KEY".into(),
        host_principal: hash(b"v101-host-principal"),
        grader_principal: hash(b"v101-grader-principal"),
        administrator_principal: hash(b"v101-admin-principal"),
        worker_principal: hash(b"v101-worker-principal"),
        credential_binding_digest: hash(b"v101-cred-binding"),
        isolated_workspace_digest: hash(b"v101-host-ws"),
        grader_workspace_digest: hash(b"v101-grader-ws"),
        snapshot: snapshot.clone(),
        capabilities: caps.clone(),
        host_surface_digest: hash(b"v101-surface"),
        adapter_digest: hash(b"v101-adapter"),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let provider = RegisteredExternalProvider {
        id: format!("a121-v101-provider-{namespace}"),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: namespace.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://v101-fixture.invalid/v1/chat/completions".into(),
        provider_model: "a121-v101-model".into(),
        model_digest: hash(b"a121-v101-model"),
        transport_code_digest: host.code_digest.clone(),
        credential_environment_key: "RSIA_V101_PROVIDER_KEY".into(),
        credential_principal: host.host_principal.clone(),
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        input_micros_per_million_tokens: 1,
        output_micros_per_million_tokens: 1,
        max_output_tokens: 256,
        authorized_by: ADMIN_ACTOR.into(),
    };
    let prof = FrozenCompilerProfile {
        id: format!("a121-v101-profile-{namespace}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: namespace.into(),
        profile_id: PROFILE_ID.into(),
        version: 1,
        host_registration_id: host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: None,
        system_snapshot: snapshot,
        capabilities: caps.clone(),
        environment_digest: env_digest.clone(),
        baseline_skill: SkillSnapshot::empty(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: ADMIN_ACTOR.into(),
    };
    let root = EmptyRootAuthorization {
        id: format!("a121-v101-root-{namespace}"),
        schema_version: ROOT_SCHEMA.into(),
        namespace: namespace.into(),
        profile_registration_id: prof.id.clone(),
        profile_digest: fingerprint(&prof).unwrap(),
        host_registration_id: host.id.clone(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let req = CompilerInputRequest {
        profile: Profile {
            id: PROFILE_ID.into(),
            evolution_enabled: true,
            parent_digest: root.digest().unwrap(),
            baseline_digest: prof.baseline_digest().unwrap(),
        },
        search_parent: SkillSnapshot::empty(),
        baseline: prof.baseline_skill.clone(),
        search_parent_strategy: Strategy::default(),
        expected_parent_strategy_digest: None,
        baseline_strategy: prof.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: env_digest,
        purpose: Purpose::Development,
        revoke_watermark: 0,
    };
    (host, provider, prof, root, req)
}

fn content_witness_entry<T: serde::Serialize>(
    ns: &str,
    kind: &str,
    id: &str,
    body: &T,
) -> Value {
    let op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(ns, kind, id)).unwrap()
    );
    let entity = fingerprint(&(ns, kind, id, content_digest(body).unwrap())).unwrap();
    json!({"namespace": ns, "role": "admin", "operation": op, "entity": entity})
}

fn parse_role(label: &str) -> Role {
    match label {
        "admin" => Role::Admin,
        "worker" => Role::Worker,
        "host" => Role::Host,
        other => panic!("unexpected role: {other}"),
    }
}

#[tokio::test]
async fn a1_21_v101_driver_main() {
    let mode = std::env::var("A1_21_DRIVER_MODE").expect("A1_21_DRIVER_MODE");
    let db_path = PathBuf::from(std::env::var("A1_21_DB_PATH").expect("A1_21_DB_PATH"));
    let manifest_path =
        PathBuf::from(std::env::var("A1_21_MANIFEST_PATH").expect("A1_21_MANIFEST_PATH"));

    match mode.as_str() {
        "seed" => {
            let store = Store::open(&db_path).await.expect("v1.0.1 Store::open seed");
            let mut witnesses = Vec::new();
            let mut compiler_requests = Vec::new();

            for (ns, bump_wm) in [(NS_NO_WM, false), (NS_WITH_WM, true)] {
                let (host, prov, prof, root, mut req) = build_bundle(ns);
                let admin = Context::new(ns, ADMIN_ACTOR, Role::Admin).unwrap();
                let worker = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
                let host_ctx = Context::new(ns, HOST_ACTOR, Role::Host).unwrap();

                FormalRegistry::register_host(&admin, &store, host.clone())
                    .await
                    .expect("v1.0.1 register_host");
                FormalRegistry::register_provider(&admin, &store, prov.clone())
                    .await
                    .expect("v1.0.1 register_provider");
                FormalRegistry::freeze_profile(&admin, &store, prof.clone())
                    .await
                    .expect("v1.0.1 freeze_profile");
                FormalRegistry::authorize_empty_root(&admin, &store, root.clone())
                    .await
                    .expect("v1.0.1 authorize_empty_root");

                witnesses.push(content_witness_entry(ns, "artifact", &host.id, &host));
                witnesses.push(content_witness_entry(ns, "artifact", &prov.id, &prov));
                witnesses.push(content_witness_entry(ns, "artifact", &prof.id, &prof));
                witnesses.push(content_witness_entry(ns, "artifact", &root.id, &root));

                let mut s = store.session().await.unwrap();
                let worker_op = format!("v101.worker.witness.{ns}");
                let worker_ent = hash(format!("v101-worker-entity-{ns}").as_bytes());
                s.audit(&worker, &worker_op, &worker_ent).await.unwrap();
                witnesses.push(json!({
                    "namespace": ns,
                    "role": "worker",
                    "operation": worker_op,
                    "entity": worker_ent,
                }));

                let host_op = format!("v101.host.witness.{ns}");
                let host_ent = hash(format!("v101-host-entity-{ns}").as_bytes());
                s.audit(&host_ctx, &host_op, &host_ent).await.unwrap();
                witnesses.push(json!({
                    "namespace": ns,
                    "role": "host",
                    "operation": host_op,
                    "entity": host_ent,
                }));

                if bump_wm {
                    let seq = s
                        .bump_watermark(&admin, &hash(b"v101-initial-revoke-watermark"))
                        .await
                        .unwrap();
                    assert_eq!(seq, 1);
                    req.revoke_watermark = 1;
                    let post_op = format!("v101.admin.post_wm.{ns}");
                    let post_ent = hash(format!("v101-post-wm-entity-{ns}").as_bytes());
                    s.audit(&admin, &post_op, &post_ent).await.unwrap();
                    witnesses.push(json!({
                        "namespace": ns,
                        "role": "admin",
                        "operation": post_op,
                        "entity": post_ent,
                    }));
                }
                s.commit().await.unwrap();

                // Sanity check via v1.0.1 product path immediately after seeding.
                let mut s = store.session().await.unwrap();
                resolve_compiler_inputs(&mut s, &worker, &req)
                    .await
                    .expect("v1.0.1 seed resolve_compiler_inputs");
                drop(s);
                compiler_requests.push(json!({"namespace": ns, "request": req}));
            }

            store.close().await;
            std::fs::write(
                &manifest_path,
                serde_json::to_vec_pretty(&json!({
                    "witnesses": witnesses,
                    "compiler_requests": compiler_requests,
                }))
                .unwrap(),
            )
            .unwrap();
            println!("V101_DRIVER_SEED_OK");
        }
        "verify" => {
            let manifest: Value =
                serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
            let store = Store::open(&db_path)
                .await
                .expect("v1.0.1 Store::open verify");
            let mut s = store.session().await.unwrap();
            for entry in manifest["witnesses"].as_array().unwrap() {
                let ns = entry["namespace"].as_str().unwrap();
                let role = parse_role(entry["role"].as_str().unwrap());
                let op = entry["operation"].as_str().unwrap();
                let ent = entry["entity"].as_str().unwrap();
                let reader = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
                let matched = s
                    .has_role_audit_witness(&reader, role, op, ent)
                    .await
                    .unwrap_or_else(|e| {
                        panic!("v1.0.1 has_role_audit_witness({ns}, {role:?}, {op}) failed: {e:?}")
                    });
                assert!(
                    matched,
                    "v1.0.1 witness must match for ({ns}, {role:?}, {op})"
                );
            }
            for item in manifest["compiler_requests"].as_array().unwrap() {
                let ns = item["namespace"].as_str().unwrap();
                let req: CompilerInputRequest =
                    serde_json::from_value(item["request"].clone()).unwrap();
                let worker = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
                resolve_compiler_inputs(&mut s, &worker, &req)
                    .await
                    .unwrap_or_else(|e| {
                        panic!("v1.0.1 resolve_compiler_inputs({ns}) failed: {e:?}")
                    });
            }
            drop(s);
            store.close().await;
            println!("V101_DRIVER_VERIFY_OK");
        }
        other => panic!("unknown A1_21_DRIVER_MODE: {other}"),
    }
}
"#;

fn run_sanitized_cargo(worktree: &Path, target_dir: &Path, args: &[&str], offline: bool) -> Output {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(worktree);
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TMPDIR",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "CC",
        "CXX",
        "AR",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("CARGO_TARGET_DIR", target_dir);
    cmd.env("CARGO_INCREMENTAL", "0");
    cmd.args(args);
    if offline {
        cmd.arg("--offline");
    }
    cmd.output().expect("spawn cargo in v1.0.1 worktree")
}

fn build_v101_artifacts(worktree: &Path, target_dir: &Path) -> (PathBuf, PathBuf) {
    let require_offline = std::env::var("RSIA_V101_REQUIRE_OFFLINE").as_deref() == Ok("1");
    let build_args = ["build", "--locked", "-p", "rsia", "--bin", "rsia"];
    let mut build_out = run_sanitized_cargo(worktree, target_dir, &build_args, true);
    let mut used_offline = true;
    if !build_out.status.success() && !require_offline {
        used_offline = false;
        build_out = run_sanitized_cargo(worktree, target_dir, &build_args, false);
    }
    assert!(
        build_out.status.success(),
        "building rsia-v1.0.1-kernel rsia binary failed (offline={used_offline}):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let v101_rsia = target_dir.join("debug/rsia");
    assert!(
        v101_rsia.is_file(),
        "missing built v1.0.1 rsia binary at {}",
        v101_rsia.display()
    );

    let driver_args = [
        "test",
        "--locked",
        "-p",
        "evo-engine",
        "--test",
        "a1_21_v101_driver",
        "--no-run",
        "--message-format=json",
    ];
    let driver_out = run_sanitized_cargo(worktree, target_dir, &driver_args, used_offline);
    assert!(
        driver_out.status.success(),
        "building rsia-v1.0.1-kernel driver failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&driver_out.stdout),
        String::from_utf8_lossy(&driver_out.stderr)
    );
    let stdout = String::from_utf8(driver_out.stdout).expect("cargo json utf8");
    let mut driver_bin = None;
    for line in stdout.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if msg.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
            && msg
                .pointer("/target/name")
                .and_then(Value::as_str)
                .is_some_and(|n| n == "a1_21_v101_driver")
            && let Some(exe) = msg.get("executable").and_then(Value::as_str)
        {
            driver_bin = Some(PathBuf::from(exe));
        }
    }
    let driver_bin = driver_bin.expect("locate compiled a1_21_v101_driver executable");
    assert!(driver_bin.is_file(), "driver binary missing on disk");
    (v101_rsia, driver_bin)
}

fn run_v101_driver(driver_bin: &Path, mode: &str, db_path: &Path, manifest_path: &Path) {
    let out = Command::new(driver_bin)
        .args(["--exact", "a1_21_v101_driver_main", "--nocapture"])
        .env("A1_21_DRIVER_MODE", mode)
        .env("A1_21_DB_PATH", db_path)
        .env("A1_21_MANIFEST_PATH", manifest_path)
        .output()
        .expect("run v1.0.1 driver");
    assert!(
        out.status.success(),
        "v1.0.1 driver ({mode}) failed on {}:\nstdout={}\nstderr={}",
        db_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Full bidirectional real-binary `rsia-v1.0.1-kernel` upgrade, dual-restore,
/// startup, and legacy audit-witness check (`plan2:A1-21`, `plan2:AM-59`,
/// `plan2:D-119`, `plan2:MT-22`). See `docs/operations.md` for trigger steps.
#[tokio::test]
#[ignore = "compiles pinned rsia-v1.0.1-kernel workspace; see docs/operations.md"]
async fn real_v101_kernel_binary_builds_db_and_passes_bidirectional_upgrade_restore_startup_and_witnesses()
 {
    let repo = repo_root();
    verify_kernel_tag_pins(&repo);

    let mut scratch = ScratchDir::new("real-v101");
    let wt_dir = scratch.path().join("kernel-wt");
    let target_dir = scratch.path().join("v101-target");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            wt_dir.to_str().unwrap(),
            KERNEL_COMMIT,
        ],
    );
    scratch.register_worktree(repo.clone(), wt_dir.clone());

    assert!(
        run_git(&wt_dir, &["status", "--porcelain"])
            .trim()
            .is_empty(),
        "detached v1.0.1 worktree must start clean"
    );
    let lock_sha = hash(&fs::read(wt_dir.join("Cargo.lock")).expect("read v1.0.1 Cargo.lock"));
    assert_eq!(
        lock_sha, KERNEL_CARGO_LOCK_SHA256,
        "v1.0.1 Cargo.lock SHA-256 mismatch"
    );

    // Add temporary driver test inside the detached worktree and build both
    // the real tagged `rsia` binary and the tagged engine driver.
    fs::write(
        wt_dir.join("crates/evo-engine/tests/a1_21_v101_driver.rs"),
        V101_KERNEL_DRIVER_SOURCE,
    )
    .expect("write temporary v1.0.1 driver");
    let (v101_rsia_bin, v101_driver_bin) = build_v101_artifacts(&wt_dir, &target_dir);

    // 1. Create a genuine Phase-1 live database using ONLY real v1.0.1 code + v1.0.1 `rsia serve`.
    let live_dir = scratch.path().join("live-v101-data");
    fs::create_dir_all(&live_dir).expect("mkdir live-v101-data");
    fs::set_permissions(&live_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let live_db = live_dir.join("rsia.sqlite3");
    let manifest_path = scratch.path().join("v101-seeded-witnesses.json");

    run_v101_driver(&v101_driver_bin, "seed", &live_db, &manifest_path);

    // Exercise real v1.0.1 `rsia serve` on `NS_WITH_WM` before upgrade so the DB
    // also holds live v1.0.1 HTTP service records alongside the unwatermarked namespace.
    {
        let srv = RunningServe::start(&v101_rsia_bin, &live_db, NS_WITH_WM, None);
        let client = loopback_http_client();
        let health: Value = client
            .get(format!("{}/v1/health", srv.base_url()))
            .bearer_auth(HTTP_TOKEN)
            .send()
            .await
            .expect("v1.0.1 GET /v1/health")
            .json()
            .await
            .expect("v1.0.1 health json");
        assert_eq!(health["git_sha"], KERNEL_COMMIT);
        let prep = client
            .post(format!("{}/v1/tools/prepare", srv.base_url()))
            .bearer_auth(HTTP_TOKEN)
            .json(&json!({
                "request_key": "rk-v101-pre-upgrade-seed",
                "goal": "v1.0.1 pre-upgrade live prepare",
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .expect("v1.0.1 POST /v1/tools/prepare");
        assert_eq!(prep.status().as_u16(), 200);
        srv.stop();
    }

    // Confirm NS_NO_WM truly has zero revoke_watermark rows before `upgrade-snapshot`.
    let no_wm_count = run_python(
        "import sqlite3, sys; c=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True); print(c.execute('SELECT COUNT(*) FROM revoke_watermark WHERE namespace=?', (sys.argv[2],)).fetchone()[0], end=''); c.close()",
        &[live_db.to_str().unwrap(), NS_NO_WM],
    );
    assert_eq!(
        no_wm_count, "0",
        "v1.0.1 live DB must leave {NS_NO_WM} without a revoke_watermark row"
    );

    // 2. Run current `rsia upgrade-snapshot` (`--check`, then live snapshot).
    let check_out = run_upgrade_snapshot(&[
        "--data-dir",
        live_dir.to_str().unwrap(),
        "--name",
        "pre-phase2",
        "--check",
    ]);
    assert!(
        matches!(check_out.status.code(), Some(0) | Some(3)),
        "upgrade-snapshot --check unexpected exit {:?}: stdout={} stderr={}",
        check_out.status.code(),
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json = parse_single_line_json(&check_out);
    assert_eq!(
        check_json["hard_blockers"].as_array().unwrap().len(),
        0,
        "unexpected hard blockers on real v1.0.1 DB: {check_json}"
    );
    assert!(
        check_json["namespaces_needing_level0_watermark"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(NS_NO_WM)),
        "expected {NS_NO_WM} in namespaces_needing_level0_watermark: {check_json}"
    );

    let snap_out = if let Some(sha) = check_json["confirmation_list_sha256"].as_str() {
        run_upgrade_snapshot(&[
            "--data-dir",
            live_dir.to_str().unwrap(),
            "--name",
            "pre-phase2",
            "--accept-listed",
            sha,
        ])
    } else {
        run_upgrade_snapshot(&[
            "--data-dir",
            live_dir.to_str().unwrap(),
            "--name",
            "pre-phase2",
        ])
    };
    assert_eq!(
        snap_out.status.code(),
        Some(0),
        "live upgrade-snapshot on real v1.0.1 DB failed: stdout={} stderr={}",
        String::from_utf8_lossy(&snap_out.stdout),
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json = parse_single_line_json(&snap_out);
    assert_eq!(snap_json["status"], "ok");
    assert!(
        snap_json["backfilled_namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(NS_NO_WM))
    );
    let snapshot_dir = PathBuf::from(snap_json["snapshot_dir"].as_str().unwrap());
    let delta_path = PathBuf::from(snap_json["revoke_delta_path"].as_str().unwrap());

    // 3. Kernel `rsia-v1.0.1-kernel` side (`plan2:A1-21`):
    //    (a) Tagged restore_backup.py succeeds twice consecutively with zero added snapshot files.
    let snap_tree_before = dir_tree_digests(&snapshot_dir);
    let kernel_restore_py = wt_dir.join("scripts/restore_backup.py");
    let k_restore_1 = scratch.path().join("v101-restore-1");
    let k_restore_2 = scratch.path().join("v101-restore-2");
    for (idx, dest) in [(1, &k_restore_1), (2, &k_restore_2)] {
        let out = Command::new("python3")
            .args([
                "-B",
                kernel_restore_py.to_str().unwrap(),
                "--backup",
                snapshot_dir.to_str().unwrap(),
                "--dest",
                dest.to_str().unwrap(),
                "--revoke-delta",
                delta_path.to_str().unwrap(),
                "--trusted-revocations-db",
                live_db.to_str().unwrap(),
            ])
            .output()
            .expect("run tagged restore_backup.py");
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("RESTORE_OK"),
            "v1.0.1 restore #{idx} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        dir_tree_digests(&snapshot_dir),
        snap_tree_before,
        "snapshot directory changed after two v1.0.1 kernel restores"
    );

    //    (b) Real v1.0.1 `rsia serve` boots cleanly on BOTH the backfilled live DB
    //        and the v1.0.1-restored directory (passing startup gate on first boot).
    let k_restore_1_db = k_restore_1.join("rsia.sqlite3");
    for (label, db_path, trusted, rk) in [
        (
            "v101-restored",
            &k_restore_1_db,
            Some(live_db.as_path()),
            "rk-v101-post-restore",
        ),
        ("v101-live", &live_db, None, "rk-v101-post-backfill-live"),
    ] {
        let srv = RunningServe::start(&v101_rsia_bin, db_path, NS_NO_WM, trusted);
        let client = loopback_http_client();
        let health_resp = client
            .get(format!("{}/v1/health", srv.base_url()))
            .bearer_auth(HTTP_TOKEN)
            .send()
            .await
            .expect("v1.0.1 GET /v1/health");
        assert_eq!(health_resp.status().as_u16(), 200, "{label} /v1/health");
        let health: Value = health_resp.json().await.expect("health json");
        assert_eq!(health["git_sha"], KERNEL_COMMIT);
        let prep = client
            .post(format!("{}/v1/tools/prepare", srv.base_url()))
            .bearer_auth(HTTP_TOKEN)
            .json(&json!({
                "request_key": rk,
                "goal": format!("v1.0.1 startup check {label}"),
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .expect("v1.0.1 POST /v1/tools/prepare");
        assert_eq!(prep.status().as_u16(), 200, "{label} /v1/tools/prepare");
        srv.stop();
    }

    //    (c) Real v1.0.1 `has_role_audit_witness` + `resolve_compiler_inputs`
    //        succeed on BOTH backfilled live DB and v1.0.1-restored DB with zero
    //        `audit chain or payload mismatch`.
    run_v101_driver(&v101_driver_bin, "verify", &live_db, &manifest_path);
    run_v101_driver(&v101_driver_bin, "verify", &k_restore_1_db, &manifest_path);

    // 4. Current build (`HEAD`) side (`plan2:A1-21`, `plan2:MT-22`):
    //    (a) Boot current `rsia serve` on the real v1.0.1 live DB to upgrade it
    //        cleanly through the Phase-2 schema.
    {
        let srv = RunningServe::start(&current_rsia_bin(), &live_db, NS_NO_WM, None);
        probe_current_serve(&srv.base_url(), "rk-head-upgraded-live").await;
        srv.stop();
    }

    //    (b) Current `scripts/restore_backup.py --rsia-bin <current rsia>`
    //        restores the Phase-1 snapshot against the upgraded live DB,
    //        applies missing Phase-2 migrations, and runs `rsia restore-scrub`.
    let cur_restore_dir = scratch.path().join("current-restore");
    let cur_restore_out = Command::new("python3")
        .args([
            "-B",
            repo.join("scripts/restore_backup.py").to_str().unwrap(),
            "--rsia-bin",
            current_rsia_bin().to_str().unwrap(),
            "--backup",
            snapshot_dir.to_str().unwrap(),
            "--dest",
            cur_restore_dir.to_str().unwrap(),
            "--revoke-delta",
            delta_path.to_str().unwrap(),
            "--trusted-revocations-db",
            live_db.to_str().unwrap(),
        ])
        .output()
        .expect("run current restore_backup.py");
    assert!(
        cur_restore_out.status.success()
            && String::from_utf8_lossy(&cur_restore_out.stdout).contains("RESTORE_OK"),
        "current restore_backup.py failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cur_restore_out.stdout),
        String::from_utf8_lossy(&cur_restore_out.stderr)
    );
    let cur_restore_db = cur_restore_dir.join("rsia.sqlite3");
    let user_ver = run_python(
        "import sqlite3, sys; c=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro', uri=True); print(c.execute('PRAGMA user_version').fetchone()[0], end=''); c.close()",
        &[cur_restore_db.to_str().unwrap()],
    );
    assert_eq!(user_ver, "0");

    //        Boot current `rsia serve` on the cross-version restored+scrubbed DB.
    {
        let srv = RunningServe::start(
            &current_rsia_bin(),
            &cur_restore_db,
            NS_NO_WM,
            Some(&live_db),
        );
        probe_current_serve(&srv.base_url(), "rk-head-restored").await;
        srv.stop();
    }

    //    (c) Current `Store::open` verifies every real v1.0.1 legacy audit witness
    //        and `resolve_compiler_inputs` product path on BOTH databases.
    let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    for (label, db_path) in [
        ("head-upgraded-live", &live_db),
        ("head-restored", &cur_restore_db),
    ] {
        let store = Store::open(db_path)
            .await
            .unwrap_or_else(|e| panic!("{label}: Store::open failed: {e:?}"));
        let mut s = store.session().await.unwrap();
        for entry in manifest["witnesses"].as_array().unwrap() {
            let ns = entry["namespace"].as_str().unwrap();
            let role = parse_role(entry["role"].as_str().unwrap());
            let op = entry["operation"].as_str().unwrap();
            let ent = entry["entity"].as_str().unwrap();
            let reader = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
            let matched = s
                .has_role_audit_witness(&reader, role, op, ent)
                .await
                .unwrap_or_else(|e| {
                    panic!("{label}: has_role_audit_witness({ns}, {role:?}, {op}) failed: {e:?}")
                });
            assert!(
                matched,
                "{label}: expected true for witness ({ns}, {role:?}, {op})"
            );
        }
        for item in manifest["compiler_requests"].as_array().unwrap() {
            let ns = item["namespace"].as_str().unwrap();
            let req: CompilerInputRequest =
                serde_json::from_value(item["request"].clone()).unwrap();
            let worker = Context::new(ns, WORKER_ACTOR, Role::Worker).unwrap();
            resolve_compiler_inputs(&mut s, &worker, &req)
                .await
                .unwrap_or_else(|e| panic!("{label}: resolve_compiler_inputs({ns}) failed: {e:?}"));
        }
        drop(s);
        store.close().await;
    }

    //    (d) Negative 1-byte tamper check on a cloned copy of cur_restore_db.
    let tamper_dir = scratch.path().join("head-tamper");
    fs::create_dir_all(&tamper_dir).expect("mkdir head-tamper");
    fs::set_permissions(&tamper_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let tamper_db = tamper_dir.join("rsia.sqlite3");
    fs::copy(&cur_restore_db, &tamper_db).expect("copy for tamper");
    fs::set_permissions(&tamper_db, fs::Permissions::from_mode(0o600)).expect("chmod");
    run_python(
        r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("SELECT seq, payload FROM audit WHERE namespace=? ORDER BY seq ASC LIMIT 1", (sys.argv[2],)).fetchone()
assert row is not None
seq, payload = row
tampered = payload.replace("legacy-admin", "tamper-admin", 1)
assert tampered != payload
con.execute("UPDATE audit SET payload=? WHERE namespace=? AND seq=?", (tampered, sys.argv[2], seq))
con.commit()
con.close()
"#,
        &[tamper_db.to_str().unwrap(), NS_NO_WM],
    );
    let tamper_store = Store::open(&tamper_db).await.unwrap();
    let mut s = tamper_store.session().await.unwrap();
    let first = &manifest["witnesses"].as_array().unwrap()[0];
    let reader = Context::new(
        first["namespace"].as_str().unwrap(),
        WORKER_ACTOR,
        Role::Worker,
    )
    .unwrap();
    let err = s
        .has_role_audit_witness(
            &reader,
            parse_role(first["role"].as_str().unwrap()),
            first["operation"].as_str().unwrap(),
            first["entity"].as_str().unwrap(),
        )
        .await
        .expect_err("tampered audit row must be rejected");
    assert!(
        err.to_string().contains("audit chain or payload mismatch"),
        "expected audit chain or payload mismatch, got: {err}"
    );
    drop(s);
    tamper_store.close().await;

    println!("A1_21_1B_REAL_KERNEL_V101_OK");
}
