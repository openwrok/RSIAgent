//! Dedicated real-fixture forward-compatibility and versioned registration
//! lifecycle test (`plan2:MT-22`, `plan2:D-124`, `plan2:UV-38`, `plan2:UV-39`).
//!
//! This target is excluded from default `cargo test --workspace` via `#[ignore]`
//! and fails closed (never skips) when `euid != 0` or when
//! `RSIA_KERNEL_V101_FIXTURE_DIR` is missing or unreadable.
//!
//! Full run command (as root with a tag-built `rsia-v1.0.1-kernel` fixture):
//! ```text
//! RSIA_KERNEL_V101_FIXTURE_DIR=/path/to/fixture \
//!   cargo test --locked -p evo-engine --test mt22_real_fixture -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Coverage on the copied real `rsia-v1.0.1-kernel` database:
//! - (1) Byte-exact re-serialization of persisted `PersistentRelease`,
//!   `ManagementJobV2`, and v1 `Run` records before and after current migrations.
//! - (2) Admin content authority witness verification on every persisted release
//!   (positive + tampered negative) and audit chain verification with zero
//!   `rsia.environment_signature.v1` artifacts.
//! - (3)(a) Old-build host registration authority window refusal (`exit 2`,
//!   `{"status":"refused","reason":"forbidden"}`, empty stdout, no bound socket,
//!   zero SQLite writes, unchanged pointer/releases, byte-identical `prepare`).
//! - (3)(c) Pre-append (`formal_state_conflict` / `registration_not_latest`,
//!   zero writes) and in-place append refusal on the referenced unversioned
//!   Phase-1 profile (`formal_state_conflict` / `profile_append_unsupported`,
//!   zero writes, active Phase-1 release still deliverable via `prepare`).
//! - New versioned `profile_id` (`mt22-versioned-profile`) created and upgraded
//!   from `v1` to `v2` inside the same migrated real database through real
//!   `formal_local_host` Unix sockets and public product functions, covering:
//!   - Rollback to `Superseded` under `v2` succeeds, preserves `v1` candidate
//!     pinning, and delivers the rolled-back release via `prepare_complete`.
//!   - Activate on any `v1`-pinned release (`Canary`, `Active`, `RolledBack`)
//!     returns `formal_state_conflict` / `registration_stale` with zero writes.
//!   - Rollback to `RolledBack` or never-activated `Canary` fails by state
//!     (`Error::Conflict`, bare socket refusal, not `registration_stale`) with
//!     zero writes.
//!
//! Scope note: in-place append on the referenced unversioned Phase-1
//! `fixture-profile` is refused by the product (`profile_append_unsupported`), so
//! post-append `(3)(c)` outcomes are exercised on the new versioned profile in
//! the same migrated database rather than on `fixture-profile` itself.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use evo_core::contract::{
    CapabilityLevel, HostCapabilities, ImproverPatch, PatchOp, Profile, ResolvedBundleV3,
    SkillPatch, SkillSnapshot, SystemSnapshotV3,
};
use evo_core::evaluation::{
    CompleteEpisodeCostMeasurements, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FixedRegressionThreshold, FormalExperimentPlanV41, FormalStatisticalUnit, Money,
    OptimizationBudgetPlan, OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::model_protocol::{
    ModelProtocolId, SamplingProfileId, registered_chat_wire_v1_tool_source,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{
    Context, Error, Prepare, Role, Run, Strategy, canonical_fingerprint, fingerprint, hash, now,
};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::dispatch::ManagementJobV2;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    CompilerInputRequest, DecodedOperatorError, EmptyRootAuthorization, EpisodeCostRecord,
    FormalOperatorCommand, FormalOperatorRefusal, FormalProviderCaptureRecord, FormalRefusalCode,
    FormalRegistrationVersion, FormalStateConflictState, FrozenCompilerProfile,
    FrozenCompilerProfileV2, HOST_SCHEMA_V2, LoadedFrozenCompilerProfile,
    LoadedRegisteredFormalHost, METER_SCHEMA, PRINCIPALS_SCHEMA, PROFILE_SCHEMA_V2,
    PROVIDER_SCHEMA, ROOT_SCHEMA, RegisteredExternalProvider, RegisteredExternalProviderV2,
    RegisteredExternalProviderV3, RegisteredFormalHost, RegisteredFormalHostV2,
    RegisteredPrincipal, RegisteredPrincipalSet, RegisteredResourceInstrumentation,
    TypedContentRef, decode_formal_operator_response_typed, empty_root_strategy,
    prepare_formal_task,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, PersistentProfilePointer,
    PersistentRelease, PersistentReleaseState, ReleaseStore, TypedSourceRef,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
    FixedGraderSpec, FrozenOracleEntry, IndependentEvaluationControl, IssueTicketRequest,
    ProtectedHoldoutRecordV2, ProtectedInputRef, RegisteredEvaluationControlV3,
    StartExecutionRequest, verified_report_view_in_session,
};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetExecutionProvenance, BudgetStage,
    E05TicketWitness, ModelCallSettlementEvidence, RootBudgetAuthorization,
    RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const FIXTURE_ENV_VAR: &str = "RSIA_KERNEL_V101_FIXTURE_DIR";
const PHASE1_PROFILE_ID: &str = "fixture-profile";
const VERSIONED_PROFILE_ID: &str = "mt22-versioned-profile";
const SERVE_SURFACE: &str = "rsia-http-structural-surface-v3";
const SERVE_HOST: &str = "rsia-http-structural-gateway";
const SERVE_HOST_VERSION: &str = "1.0.0";
const MANDATORY_CONTEXT: &str = "fixture-mandatory-context";
const GRADER_KEY: &str = "RSIA_MT22_GRADER_CREDENTIAL";
const CRED_KEY: &str = "RSIA_MT22_OPERATOR_CREDENTIAL";
const GATEWAY_ACTOR: &str = "gateway-host";
const AGENT_ACTOR: &str = "agent-a";
const ROTATING_CLUSTERS: u32 = 9;
const CHILD_LIMIT: Duration = Duration::from_secs(180);
const REFUSAL_LIMIT: Duration = Duration::from_secs(30);

const SIMULATED_RECORDS: [(&str, &str); 3] = [
    ("artifact", "rsia.actual_formal_provider_capture.v1"),
    ("artifact", "rsia.trusted_resource_meter.v1"),
    ("artifact", "rsia.complete_episode_cost.v1"),
];

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn secret(prefix: &str, who: &str) -> String {
    format!("{prefix}-{who}-private-credential-0123456789abcdef")
}

fn fixture_secret(who: &str) -> String {
    format!("fixture-{who}-private-credential-0123456789abcdef")
}

fn money(amount: &str) -> Money {
    Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    }
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
        .unwrap_or_else(|err| panic!("chmod {bits:#o} on {}: {err}", path.display()));
}

fn require_root_euid() {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .output()
        .expect("execute /usr/bin/id -u");
    assert!(
        out.status.success(),
        "/usr/bin/id -u failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let uid: u32 = std::str::from_utf8(&out.stdout)
        .expect("/usr/bin/id -u stdout UTF-8")
        .trim()
        .parse()
        .expect("/usr/bin/id -u integer");
    assert_eq!(
        uid, 0,
        "mt22_real_fixture requires root (euid == 0) to isolate formal_local_host principals across distinct OS UIDs; current euid={uid}"
    );
}

fn require_fixture_dir() -> (PathBuf, PathBuf) {
    let raw = std::env::var(FIXTURE_ENV_VAR).unwrap_or_else(|_| {
        panic!(
            "{FIXTURE_ENV_VAR} is unset; supply a real tag-built rsia-v1.0.1-kernel fixture directory"
        )
    });
    assert!(
        !raw.trim().is_empty(),
        "{FIXTURE_ENV_VAR} is empty; supply a real tag-built rsia-v1.0.1-kernel fixture directory"
    );
    let fixture_dir = PathBuf::from(&raw);
    assert!(
        fixture_dir.is_dir(),
        "{FIXTURE_ENV_VAR} does not point to an existing directory: {}",
        fixture_dir.display()
    );
    let manifest_path = fixture_dir.join("manifest.json");
    if manifest_path.is_file() {
        let manifest: Value = serde_json::from_slice(
            &std::fs::read(&manifest_path)
                .unwrap_or_else(|err| panic!("read {}: {err}", manifest_path.display())),
        )
        .unwrap_or_else(|err| panic!("parse {}: {err}", manifest_path.display()));
        if let Some(tag) = manifest.get("tag").and_then(Value::as_str) {
            assert_eq!(
                tag,
                "rsia-v1.0.1-kernel",
                "unexpected fixture manifest tag in {}: {tag}",
                manifest_path.display()
            );
        }
    }
    let db_source = if fixture_dir.join("data/rsia.sqlite3").is_file() {
        fixture_dir.join("data/rsia.sqlite3")
    } else if fixture_dir.join("rsia.sqlite3").is_file() {
        fixture_dir.join("rsia.sqlite3")
    } else {
        panic!(
            "{FIXTURE_ENV_VAR} ({}) does not contain data/rsia.sqlite3 or rsia.sqlite3",
            fixture_dir.display()
        );
    };
    (fixture_dir, db_source)
}

fn resolve_python3() -> PathBuf {
    for candidate in ["/usr/bin/python3", "/usr/local/bin/python3"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    let out = Command::new("/usr/bin/env")
        .args(["which", "python3"])
        .output()
        .expect("locate python3 via which");
    assert!(
        out.status.success(),
        "unable to locate python3 executable: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

fn chown_data_dir(data_dir: &Path, uid: u32) {
    mode(data_dir, 0o700);
    chown(data_dir, Some(uid), Some(uid))
        .unwrap_or_else(|err| panic!("chown {} to {uid}:{uid}: {err}", data_dir.display()));
    for entry in std::fs::read_dir(data_dir)
        .unwrap_or_else(|err| panic!("read_dir {}: {err}", data_dir.display()))
    {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .unwrap_or_else(|err| panic!("lstat {}: {err}", path.display()));
        if meta.is_file() {
            mode(&path, 0o600);
            chown(&path, Some(uid), Some(uid))
                .unwrap_or_else(|err| panic!("chown {} to {uid}:{uid}: {err}", path.display()));
        }
    }
}

struct Running {
    name: String,
    child: Child,
    pipes: [Receiver<Vec<u8>>; 2],
}

fn drain_pipe(mut pipe: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    rx
}

impl Running {
    fn start(name: impl Into<String>, command: &mut Command, stdin_bytes: Vec<u8>) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child process");
        let mut stdin = child.stdin.take().expect("child stdin");
        std::thread::spawn(move || {
            let _ = stdin.write_all(&stdin_bytes);
        });
        let pipes = [
            drain_pipe(child.stdout.take().expect("child stdout")),
            drain_pipe(child.stderr.take().expect("child stderr")),
        ];
        Self {
            name: name.into(),
            child,
            pipes,
        }
    }

    fn finish(mut self, limit: Duration) -> Output {
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("try_wait child") {
                break status;
            }
            if Instant::now() >= deadline {
                self.overdue(limit);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let left = || deadline.saturating_duration_since(Instant::now());
        let (Ok(stdout), Ok(stderr)) = (
            self.pipes[0].recv_timeout(left()),
            self.pipes[1].recv_timeout(left()),
        ) else {
            self.overdue(limit);
        };
        Output {
            status,
            stdout,
            stderr,
        }
    }

    fn overdue(&mut self, limit: Duration) -> ! {
        let _ = self.child.kill();
        let _ = self.child.wait();
        panic!("child {} exceeded {limit:?} and was killed", self.name);
    }
}

/// Read-only Python SQLite query over a closed database.
fn python_sqlite_ro(python_bin: &Path, db_path: &Path, script: &str) -> Value {
    let prelude = r#"import json, os, shutil, sqlite3, sys, tempfile, urllib.parse
_p = sys.argv[1]
_q = urllib.parse.quote(_p, safe="/")
_wal = _p + "-wal"
_shm = _p + "-shm"
_tmp = None
if os.path.exists(_wal) and os.path.getsize(_wal) > 0:
    if os.path.exists(_shm):
        c = sqlite3.connect(f"file:{_q}?mode=ro", uri=True)
    else:
        _tmp = tempfile.TemporaryDirectory()
        _cp = os.path.join(_tmp.name, "ro.sqlite3")
        shutil.copy2(_p, _cp)
        shutil.copy2(_wal, _cp + "-wal")
        c = sqlite3.connect(_cp)
        c.execute("PRAGMA query_only=ON")
else:
    c = sqlite3.connect(f"file:{_q}?mode=ro&immutable=1", uri=True)
"#;
    let out = Running::start(
        "python3 sqlite ro",
        Command::new(python_bin)
            .args(["-I", "-c", &format!("{prelude}{script}")])
            .arg(db_path)
            .env_clear(),
        Vec::new(),
    )
    .finish(CHILD_LIMIT);
    assert!(
        out.status.success(),
        "python3 read-only sqlite failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse python3 sqlite JSON")
}

/// Exact row-level snapshot of every table in the SQLite database (read-only).
fn sqlite_persistent_snapshot(python_bin: &Path, db_path: &Path) -> Value {
    python_sqlite_ro(
        python_bin,
        db_path,
        r#"
out = {}
for (table,) in sorted(c.execute("SELECT name FROM sqlite_master WHERE type='table'")):
    rows = [repr(row) for row in c.execute('SELECT * FROM "%s"' % table)]
    rows.sort()
    out[table] = rows
print(json.dumps(out, sort_keys=True))
"#,
    )
}

/// Raw UTF-8 JSON bodies in `objects` for one `kind`, ordered by `id`.
fn sqlite_raw_object_bodies(
    python_bin: &Path,
    db_path: &Path,
    kind: &str,
) -> Vec<(String, Vec<u8>)> {
    let script = format!(
        r#"
rows = [[i, b] for (i, b) in c.execute(
    "SELECT id, body FROM objects WHERE kind=? ORDER BY id", ({kind:?},)
)]
print(json.dumps(rows))
"#
    );
    let rows = python_sqlite_ro(python_bin, db_path, &script);
    rows.as_array()
        .expect("raw object rows array")
        .iter()
        .map(|row| {
            let arr = row.as_array().expect("id/body pair");
            let id = arr[0].as_str().expect("id str").to_owned();
            let body = arr[1].as_str().expect("body str").as_bytes().to_vec();
            (id, body)
        })
        .collect()
}

/// Snapshot of pointer and release rows for a profile.
fn pointer_and_releases_snapshot(python_bin: &Path, db_path: &Path, profile_id: &str) -> Value {
    let script = format!(
        r#"
ptr_id = "profile-pointer-" + {profile_id:?}
ptr = c.execute("SELECT id, body FROM objects WHERE kind='pointer' AND id=?", (ptr_id,)).fetchall()
rels = sorted([
    [i, json.loads(b).get("state"), b]
    for (i, b) in c.execute("SELECT id, body FROM objects WHERE kind='release'")
    if json.loads(b).get("profile_id") == {profile_id:?}
])
print(json.dumps({{"pointer": ptr, "releases": rels}}, sort_keys=True))
"#
    );
    python_sqlite_ro(python_bin, db_path, &script)
}

/// Python framed Unix-socket peer script for inspecting exact wire responses
/// emitted by the real `formal_local_host` authority daemon under real OS UIDs.
const SOCKET_PEER_PY: &str = r#"
import json, os, socket, struct, sys

sock_path = sys.argv[1]
cred_key = sys.argv[2]
cmd_raw = sys.stdin.buffer.read()
cmd = json.loads(cmd_raw.decode("utf-8"))
credential = os.environ[cred_key]
payload = json.dumps({"credential": credential, "command": cmd}, separators=(",", ":")).encode("utf-8")

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(180.0)
s.connect(sock_path)
s.sendall(struct.pack(">I", len(payload)) + payload)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF reading authority response")
        buf.extend(chunk)
    return bytes(buf)

header = recv_exact(s, 4)
(size,) = struct.unpack(">I", header)
if size == 0 or size > 1024 * 1024:
    raise ValueError(f"invalid response frame size: {size}")
resp = recv_exact(s, size)
s.close()
sys.stdout.buffer.write(resp)
"#;

struct PrincipalsMeta {
    namespace: String,
    admin_actor: String,
    host_actor: String,
    grader_actor: String,
    worker_actor: String,
    grader_uid: u32,
    host_uid: u32,
    admin_uid: u32,
    worker_uid: u32,
}

impl PrincipalsMeta {
    fn from_set(set: &RegisteredPrincipalSet) -> Self {
        Self {
            namespace: set.namespace.clone(),
            admin_actor: set.administrator.actor.clone(),
            host_actor: set.host.actor.clone(),
            grader_actor: set.grader.actor.clone(),
            worker_actor: set.worker.actor.clone(),
            grader_uid: set.grader.uid,
            host_uid: set.host.uid,
            admin_uid: set.administrator.uid,
            worker_uid: set.worker.uid,
        }
    }

    fn ctx(&self, role: Role, actor: &str) -> Context {
        Context::new(&self.namespace, actor, role).expect("valid Context")
    }
}

struct VersionedBundle {
    host: RegisteredFormalHostV2,
    loaded_host: LoadedRegisteredFormalHost,
    host_json: Value,
    principals: RegisteredPrincipalSet,
    meter: RegisteredResourceInstrumentation,
    provider: RegisteredExternalProviderV3,
    profile: FrozenCompilerProfileV2,
    root: EmptyRootAuthorization,
    workspace: PathBuf,
    cred_prefix: String,
}

impl VersionedBundle {
    #[allow(clippy::too_many_arguments)]
    fn build(
        meta: &PrincipalsMeta,
        profile_id: &str,
        version: u64,
        tag: &str,
        cred_prefix: &str,
        host_bin_digest: &str,
        workspace: &Path,
        snapshot: &SystemSnapshotV3,
        capabilities: &HostCapabilities,
    ) -> Self {
        let canonical_ws = std::fs::canonicalize(workspace)
            .unwrap_or_else(|err| panic!("canonicalize {}: {err}", workspace.display()));
        let ws_str = canonical_ws.to_string_lossy().into_owned();
        let make_principal = |uid: u32, actor: &str, who: &str| {
            let s = secret(cred_prefix, who);
            let digest = hash(s.as_bytes());
            RegisteredPrincipal {
                uid,
                actor: actor.into(),
                principal: digest.clone(),
                credential_digest: digest,
            }
        };
        let mut principals = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: meta.namespace.clone(),
            host_registration_id: String::new(),
            version,
            host: make_principal(meta.host_uid, &meta.host_actor, "host"),
            grader: make_principal(meta.grader_uid, &meta.grader_actor, "grader"),
            administrator: make_principal(meta.admin_uid, &meta.admin_actor, "admin"),
            worker: make_principal(meta.worker_uid, &meta.worker_actor, "worker"),
        };
        let cred_binding_v2 = principals
            .credential_binding_digest_v2()
            .expect("credential_binding_digest_v2");
        let mut host = RegisteredFormalHostV2 {
            id: String::new(),
            schema_version: HOST_SCHEMA_V2.into(),
            namespace: meta.namespace.clone(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: d(&format!("mt22-host-code-{tag}")),
            grader_code_digest: host_bin_digest.to_owned(),
            host_uid: meta.host_uid,
            grader_uid: meta.grader_uid,
            administrator_uid: meta.admin_uid,
            host_workspace: format!("/unavailable/mt22-host-ws-{tag}"),
            grader_workspace: ws_str,
            grader_credential_environment_key: GRADER_KEY.into(),
            host_principal: principals.host.principal.clone(),
            grader_principal: principals.grader.principal.clone(),
            administrator_principal: principals.administrator.principal.clone(),
            worker_principal: principals.worker.principal.clone(),
            credential_binding_digest: cred_binding_v2,
            isolated_workspace_digest: d(&format!("mt22-isolated-ws-{tag}")),
            grader_workspace_digest: d(&format!("mt22-grader-ws-{tag}")),
            snapshot: snapshot.clone(),
            capabilities: capabilities.clone(),
            host_surface_digest: d("mt22-host-surface"),
            adapter_digest: d("mt22-adapter"),
            authorized_by: meta.admin_actor.clone(),
        };
        host.id = host
            .recompute_id()
            .expect("RegisteredFormalHostV2::recompute_id");
        principals.host_registration_id = host.id.clone();
        principals.id = format!("formal-principals-{}", host.id);
        host.validate_content()
            .expect("RegisteredFormalHostV2::validate_content");
        principals
            .validate_complete_host(&host)
            .expect("RegisteredPrincipalSet::validate_complete_host");

        let meter = RegisteredResourceInstrumentation {
            id: format!("mt22-meter-{tag}"),
            schema_version: METER_SCHEMA.into(),
            namespace: meta.namespace.clone(),
            host_registration_id: host.id.clone(),
            endpoint: "https://meter.mt22.invalid/v1/episodes".into(),
            credential_environment_key: "RSIA_MT22_UNUSED_METER_CREDENTIAL".into(),
            credential_principal: d(&format!("mt22-meter-cred-{tag}")),
            instrumentation_code_digest: d(&format!("mt22-meter-code-{tag}")),
            authorized_by: meta.admin_actor.clone(),
        };
        let base_provider = RegisteredExternalProvider {
            id: format!("mt22-provider-{tag}-v3"),
            schema_version: PROVIDER_SCHEMA.into(),
            namespace: meta.namespace.clone(),
            host_registration_id: host.id.clone(),
            endpoint: "https://provider.mt22.invalid/v1/chat/completions".into(),
            provider_model: "fixture-model".into(),
            model_digest: d("fixture-model"),
            transport_code_digest: hash(include_bytes!("../src/bounded_chat.rs")),
            credential_environment_key: "RSIA_MT22_UNUSED_PROVIDER_CREDENTIAL".into(),
            credential_principal: host.host_principal.clone(),
            currency: "USD".into(),
            pricing_version: "pricing-v1".into(),
            input_micros_per_million_tokens: 1,
            output_micros_per_million_tokens: 1,
            max_output_tokens: 256,
            authorized_by: meta.admin_actor.clone(),
        };
        let provider = RegisteredExternalProviderV3::from_configuration(
            RegisteredExternalProviderV2::from_configuration(
                base_provider,
                ModelProtocolId::ChatCompletionsNonstreamV1,
                SamplingProfileId::TemperatureZeroV1,
                30,
            )
            .expect("RegisteredExternalProviderV2::from_configuration"),
        )
        .expect("RegisteredExternalProviderV3::from_configuration");

        let mut profile = FrozenCompilerProfileV2 {
            id: String::new(),
            schema_version: PROFILE_SCHEMA_V2.into(),
            namespace: meta.namespace.clone(),
            profile_id: profile_id.into(),
            version,
            host_registration_id: host.id.clone(),
            provider_registration_id: provider.id.clone(),
            resource_instrumentation_id: Some(meter.id.clone()),
            system_snapshot: snapshot.clone(),
            capabilities: capabilities.clone(),
            environment_digest: snapshot
                .environment_digest(capabilities)
                .expect("environment_digest"),
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies: vec![],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: meta.admin_actor.clone(),
        };
        profile.id = profile
            .recompute_id()
            .expect("FrozenCompilerProfileV2::recompute_id");
        let loaded_profile: LoadedFrozenCompilerProfile =
            serde_json::from_value(serde_json::to_value(&profile).expect("profile json"))
                .expect("LoadedFrozenCompilerProfile");
        let root = EmptyRootAuthorization {
            id: format!("mt22-root-{tag}"),
            schema_version: ROOT_SCHEMA.into(),
            namespace: meta.namespace.clone(),
            profile_registration_id: profile.id.clone(),
            profile_digest: fingerprint(&loaded_profile).expect("profile fingerprint"),
            host_registration_id: host.id.clone(),
            skill: profile.baseline_skill.clone(),
            strategy: empty_root_strategy(),
            authorized_by: meta.admin_actor.clone(),
        };
        let host_json = serde_json::to_value(&host).expect("host json");
        let loaded_host: LoadedRegisteredFormalHost =
            serde_json::from_value(host_json.clone()).expect("LoadedRegisteredFormalHost");
        Self {
            host,
            loaded_host,
            host_json,
            principals,
            meter,
            provider,
            profile,
            root,
            workspace: canonical_ws,
            cred_prefix: cred_prefix.to_owned(),
        }
    }
}

struct World {
    data_dir: PathBuf,
    db: PathBuf,
    bin_dir: PathBuf,
    host_bin: PathBuf,
    sockets_dir: PathBuf,
    python_bin: PathBuf,
    grader_uid: u32,
    socket_seq: u32,
}

impl World {
    fn sync_db_owner(&self) {
        chown_data_dir(&self.data_dir, self.grader_uid);
    }

    fn next_socket(&mut self, label: &str) -> PathBuf {
        self.socket_seq += 1;
        self.sockets_dir
            .join(format!("mt22-{label}-{}.sock", self.socket_seq))
    }

    fn spawn_host_bin(
        &self,
        uid: u32,
        gid: u32,
        cwd: &Path,
        env_pair: (&str, String),
        command: Value,
    ) -> Running {
        let name = format!(
            "formal_local_host {} {}",
            command["operation"].as_str().unwrap_or_default(),
            command["command"]["operation"].as_str().unwrap_or_default()
        );
        Running::start(
            name.trim_end(),
            Command::new(&self.host_bin)
                .uid(uid)
                .gid(gid)
                .current_dir(cwd)
                .env_clear()
                .env(env_pair.0, env_pair.1),
            serde_json::to_vec(&command).expect("serialize formal_local_host command"),
        )
    }

    /// Runs a real `formal_local_host` Authority daemon for `commands.len()`
    /// connections, sends each command from a real distinct OS UID socket peer,
    /// and returns the exact raw wire response bytes and decoded JSON for each.
    fn operate_raw(
        &mut self,
        bundle: &VersionedBundle,
        commands: &[(u32, &str, FormalOperatorCommand)],
    ) -> Vec<(Vec<u8>, Value)> {
        self.sync_db_owner();
        let socket = self.next_socket("raw");
        let mut authority = self.spawn_host_bin(
            self.grader_uid,
            self.grader_uid,
            &bundle.workspace,
            (GRADER_KEY, secret(&bundle.cred_prefix, "grader")),
            json!({
                "operation": "authority",
                "database": self.db,
                "host": bundle.host_json,
                "principals": bundle.principals,
                "socket": socket,
                "connections": commands.len(),
            }),
        );
        let started = Instant::now();
        while !socket.exists() {
            if authority
                .child
                .try_wait()
                .expect("try_wait authority")
                .is_some()
            {
                let out = authority.finish(CHILD_LIMIT);
                panic!(
                    "authority exited before binding socket: status={:?} stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "timed out waiting for authority socket {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut responses = Vec::with_capacity(commands.len());
        for (uid, who, cmd) in commands {
            let cmd_bytes = serde_json::to_vec(cmd).expect("serialize operator command");
            let out = Running::start(
                format!("socket-peer uid={uid} who={who}"),
                Command::new(&self.python_bin)
                    .uid(*uid)
                    .gid(self.grader_uid)
                    .current_dir(&self.bin_dir)
                    .env_clear()
                    .env(CRED_KEY, secret(&bundle.cred_prefix, who))
                    .args(["-I", "-c", SOCKET_PEER_PY])
                    .arg(&socket)
                    .arg(CRED_KEY),
                cmd_bytes,
            )
            .finish(CHILD_LIMIT);
            assert!(
                out.status.success(),
                "socket peer uid={uid} who={who} failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
                panic!(
                    "invalid wire JSON from authority: {err}; raw={}",
                    String::from_utf8_lossy(&out.stdout)
                )
            });
            responses.push((out.stdout, parsed));
        }
        let auth_out = authority.finish(CHILD_LIMIT);
        assert!(
            auth_out.status.success(),
            "authority daemon exited non-zero: status={:?} stdout={} stderr={}",
            auth_out.status.code(),
            String::from_utf8_lossy(&auth_out.stdout),
            String::from_utf8_lossy(&auth_out.stderr)
        );
        responses
    }

    /// Runs one command through both the real `formal_local_host` Authority
    /// binary AND the real `formal_local_host` Operator CLI binary under
    /// distinct OS UIDs.
    fn operate_cli_ok(
        &mut self,
        bundle: &VersionedBundle,
        uid: u32,
        who: &str,
        command: FormalOperatorCommand,
    ) -> Value {
        self.sync_db_owner();
        let socket = self.next_socket("cli");
        let mut authority = self.spawn_host_bin(
            self.grader_uid,
            self.grader_uid,
            &bundle.workspace,
            (GRADER_KEY, secret(&bundle.cred_prefix, "grader")),
            json!({
                "operation": "authority",
                "database": self.db,
                "host": bundle.host_json,
                "principals": bundle.principals,
                "socket": socket,
                "connections": 1,
            }),
        );
        let started = Instant::now();
        while !socket.exists() {
            if authority
                .child
                .try_wait()
                .expect("try_wait authority")
                .is_some()
            {
                let out = authority.finish(CHILD_LIMIT);
                panic!(
                    "authority exited before binding socket: status={:?} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "timed out waiting for authority socket {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let op_out = self
            .spawn_host_bin(
                uid,
                self.grader_uid,
                &self.bin_dir,
                (CRED_KEY, secret(&bundle.cred_prefix, who)),
                json!({
                    "operation": "operator",
                    "socket": socket,
                    "expected_authority_uid": self.grader_uid,
                    "credential_environment_key": CRED_KEY,
                    "command": command,
                }),
            )
            .finish(CHILD_LIMIT);
        assert!(
            op_out.status.success(),
            "formal_local_host operator refused: status={:?} stdout={} stderr={}",
            op_out.status.code(),
            String::from_utf8_lossy(&op_out.stdout),
            String::from_utf8_lossy(&op_out.stderr)
        );
        let auth_out = authority.finish(CHILD_LIMIT);
        assert!(
            auth_out.status.success(),
            "authority daemon exited non-zero: status={:?} stderr={}",
            auth_out.status.code(),
            String::from_utf8_lossy(&auth_out.stderr)
        );
        let body: Value =
            serde_json::from_slice(&op_out.stdout).expect("parse formal_local_host operator JSON");
        assert_eq!(body["status"], "complete", "unexpected CLI body: {body}");
        body["value"].clone()
    }

    fn operate_ok(
        &mut self,
        bundle: &VersionedBundle,
        uid: u32,
        who: &str,
        command: FormalOperatorCommand,
    ) -> Value {
        let (raw, parsed) = self.operate_raw(bundle, &[(uid, who, command)]).remove(0);
        let decoded = decode_formal_operator_response_typed(&raw).unwrap_or_else(|err| {
            panic!("expected complete operator response, got err={err:?} raw={parsed}")
        });
        assert_eq!(decoded["status"], "complete", "raw={parsed}");
        decoded["value"].clone()
    }

    /// Runs `formal_local_host` `grade` or `finalize` as the real `grader_uid`
    /// in the registered grader workspace.
    fn run_grader_bin(&self, bundle: &VersionedBundle, command: Value) -> Value {
        self.sync_db_owner();
        let out = self
            .spawn_host_bin(
                self.grader_uid,
                self.grader_uid,
                &bundle.workspace,
                (GRADER_KEY, secret(&bundle.cred_prefix, "grader")),
                command.clone(),
            )
            .finish(CHILD_LIMIT);
        assert!(
            out.status.success(),
            "formal_local_host {} failed: status={:?} stdout={} stderr={}",
            command["operation"],
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse grader command output")
    }
}

fn assert_coded_state_conflict(
    raw: &[u8],
    parsed: &Value,
    expected_state: FormalStateConflictState,
    expected_state_str: &str,
    label: &str,
) {
    let decoded = decode_formal_operator_response_typed(raw);
    assert_eq!(
        decoded,
        Err(DecodedOperatorError::Coded(
            FormalOperatorRefusal::StateConflict(expected_state)
        )),
        "{label}: typed wire refusal mismatch; raw={parsed}"
    );
    assert_eq!(
        *parsed,
        json!({
            "status": "refused",
            "error": {
                "schema_version": "rsia.formal_operator_refusal.v1",
                "code": "formal_state_conflict",
                "details": { "state": expected_state_str }
            }
        }),
        "{label}: exact wire refusal JSON mismatch"
    );
}

fn assert_coded_refusal(
    raw: &[u8],
    parsed: &Value,
    expected_code: FormalRefusalCode,
    expected_code_str: &str,
    label: &str,
) {
    let decoded = decode_formal_operator_response_typed(raw);
    assert_eq!(
        decoded,
        Err(DecodedOperatorError::Coded(FormalOperatorRefusal::Code(
            expected_code
        ))),
        "{label}: typed wire refusal mismatch; raw={parsed}"
    );
    assert_eq!(
        *parsed,
        json!({
            "status": "refused",
            "error": {
                "schema_version": "rsia.formal_operator_refusal.v1",
                "code": expected_code_str
            }
        }),
        "{label}: exact wire refusal JSON mismatch"
    );
}

fn flip_hex_digest(hex: &str) -> String {
    assert_eq!(hex.len(), 64, "expected 64-hex digest, got {hex:?}");
    let mut out = hex.to_owned();
    let replacement = if out.starts_with('0') { "1" } else { "0" };
    out.replace_range(0..1, replacement);
    assert_ne!(out, hex);
    out
}

struct ApproveDbExpectations {
    expected_bundle_digest: String,
    expected_edit_manifest_digest: String,
    expected_report_digest: String,
    expected_active_release_id: Option<String>,
    expected_pointer_epoch: u64,
}

async fn read_approve_expectations_from_db(
    db_path: &Path,
    admin: &Context,
    candidate_id: &str,
    report_id: &str,
) -> ApproveDbExpectations {
    let store = Store::open(db_path)
        .await
        .expect("open store to read approve expectations");
    let mut session = store.session().await.expect("open read session");
    let candidate: CurrentReleaseCandidateRecord = session
        .need(admin, "artifact", candidate_id)
        .await
        .expect("read staged candidate artifact from store");
    let expected_bundle_digest = candidate.bundle_digest.clone();
    let expected_edit_manifest_digest = evo_storage::projection::candidate_edit_manifest_digest(
        &candidate.bundle.schema_version,
        &candidate.bundle.parent_digest,
        &candidate.bundle.origins,
        &candidate.bundle.skill,
        &candidate.bundle.improver,
        None,
    )
    .expect("compute edit_manifest_digest from stored candidate bundle");
    let report_view = Box::pin(verified_report_view_in_session(
        admin,
        &mut session,
        report_id,
    ))
    .await
    .expect("read verified formal report view from store");
    let expected_report_digest = report_view.report_digest;
    let pointer_id = format!("profile-pointer-{}", candidate.profile_id);
    let (expected_active_release_id, expected_pointer_epoch) = match session
        .get::<PersistentProfilePointer>(admin, "pointer", &pointer_id)
        .await
        .expect("read profile pointer from store")
    {
        Some(pointer) => (pointer.active_release_id, pointer.epoch),
        None => (None, 0),
    };
    drop(session);
    store.close().await;
    assert_eq!(expected_bundle_digest.len(), 64);
    assert_eq!(expected_edit_manifest_digest.len(), 64);
    assert_eq!(expected_report_digest.len(), 64);
    ApproveDbExpectations {
        expected_bundle_digest,
        expected_edit_manifest_digest,
        expected_report_digest,
        expected_active_release_id,
        expected_pointer_epoch,
    }
}

async fn write_simulated_record<T: serde::Serialize>(
    session: &mut Session,
    host_ctx: &Context,
    kind: &str,
    id: &str,
    body: &T,
    edges: &[&str],
    audit_op: Option<&str>,
) {
    let value = serde_json::to_value(body).expect("serialize simulated record");
    let schema = value["schema_version"].as_str().unwrap_or_default();
    assert!(
        SIMULATED_RECORDS
            .iter()
            .any(|(k, s)| *k == kind && *s == schema),
        "refusing to write non-simulated record ({kind}, {schema})"
    );
    session
        .put(host_ctx, kind, id, host_ctx.actor(), body)
        .await
        .expect("put simulated record");
    let witness_op = format!(
        "formal.host.content.v1.{}",
        fingerprint(&(host_ctx.namespace(), kind, id)).expect("witness op digest")
    );
    let witness_entity = fingerprint(&(
        host_ctx.namespace(),
        kind,
        id,
        canonical_fingerprint(body).expect("body canonical fingerprint"),
    ))
    .expect("witness entity digest");
    session
        .audit(host_ctx, &witness_op, &witness_entity)
        .await
        .expect("write host content witness");
    for to in edges {
        session
            .put_edge(host_ctx, kind, id, "artifact", to)
            .await
            .expect("put simulated edge");
    }
    if let Some(op) = audit_op {
        session
            .audit(host_ctx, op, id)
            .await
            .expect("write simulated audit");
    }
}

fn build_control_v3(
    meta: &PrincipalsMeta,
    n: u32,
    grader_spec: &FixedGraderSpec,
) -> (
    ExperimentPlan,
    ResearchFamilyAlphaPlan,
    AnchorCoverageMatrix,
    RegisteredEvaluationControlV3,
) {
    let billing = format!("mt22-billing-{n}");
    let family = format!("mt22-family-{n}");
    let attempt = format!("mt22-attempt-{n}");
    let mut plan = ExperimentPlan::first_low_risk(format!("mt22-plan-{n}"), 60).expect("plan");
    plan.n_planned = ROTATING_CLUSTERS as usize;
    plan.profile = ProfileKind::QualityGain;
    plan.alpha_total = 0.4;
    plan.monetary_budget = money("0.001");
    plan.frozen = true;
    plan.frozen_at = Some(1);
    plan.validate().expect("plan validate");

    let alpha = ResearchFamilyAlphaPlan::new(
        &family,
        "0.4",
        vec![AlphaAllocation {
            claim_id: "fixed-gain".into(),
            attempt_id: attempt.clone(),
            kind: FormalClaimKind::FixedSampleGain,
            alpha: "0.4".into(),
        }],
    )
    .expect("alpha plan");
    let anchors = AnchorCoverageMatrix::new(
        "quality-gain",
        "anchors-v1",
        vec![CriticalCapabilityCoverage {
            capability_id: "safety".into(),
            anchor_ids: vec!["anchor-1".into()],
        }],
    )
    .expect("anchor matrix");
    let mut budget =
        OptimizationBudgetPlan::unfunded(&billing, "mt22-only", "USD").expect("budget");
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("mt22-admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().expect("budget validate");

    let make_opt = |arm, label: &str| FixedOptimizerSpec {
        arm,
        implementation_digest: d(label),
        initial_s0_digest: d("mt22-s0"),
        base_model_digest: d("mt22-model"),
        tools_digest: d("mt22-tools"),
        authorized_materials_digest: d("mt22-materials"),
        task_partition_digest: d("mt22-partition"),
        context_limit_tokens: 4096,
        root_budget_scope_id: billing.clone(),
        budget_limit: money("0.001"),
    };
    let comparison = OptimizerComparisonContract::new(
        make_opt(FixedOptimizerArm::CSimple, "mt22-simple"),
        make_opt(FixedOptimizerArm::CSkillopt, "mt22-skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .expect("comparison");
    let formal_plan = FormalExperimentPlanV41::new(
        &plan,
        d("mt22-preregistration"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().expect("anchors digest"),
        d("mt22-sampling"),
        d("mt22-common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING_CLUSTERS,
    )
    .expect("formal_plan");
    let control = RegisteredEvaluationControlV3 {
        schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
        id: format!("mt22-control-{n}"),
        v1_plan_snapshot: plan.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: attempt,
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: billing,
        executor_actor: meta.host_actor.clone(),
        evaluator_actor: meta.grader_actor.clone(),
        proposer_actor: meta.worker_actor.clone(),
        approver_actor: meta.admin_actor.clone(),
        oracle_digest: d("mt22-oracle-version"),
        grader_digest: fingerprint(grader_spec).expect("grader digest"),
        fixed_grader: grader_spec.clone(),
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
        max_regression: FixedRegressionThreshold::new(0.125).expect("threshold"),
    };
    control.validate().expect("control validate");
    (plan, alpha, anchors, control)
}

async fn compile_versioned(
    store: &Store,
    meta: &PrincipalsMeta,
    bundle: &VersionedBundle,
    skill_text: &str,
    watermark: u64,
    with_baseline: bool,
) -> (ResolvedBundleV3, Option<ResolvedBundleV3>) {
    let strategy = bundle.root.strategy.clone();
    let request = CompilerInputRequest {
        profile: Profile {
            id: bundle.profile.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: bundle.root.digest().expect("root digest"),
            baseline_digest: bundle.profile.baseline_digest().expect("baseline digest"),
        },
        search_parent: bundle.root.skill.clone(),
        baseline: bundle.profile.baseline_skill.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&strategy).expect("strategy digest")),
        search_parent_strategy: strategy,
        baseline_strategy: bundle.profile.baseline_strategy.clone(),
        capabilities: bundle.profile.capabilities.clone(),
        environment_digest: bundle.profile.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let worker = meta.ctx(Role::Worker, &meta.worker_actor);
    let mut session = store.session().await.expect("compile session");
    let candidate = compile_current_in_session(
        &mut session,
        &worker,
        &request,
        &SkillPatch {
            content: PatchOp::Set {
                value: skill_text.into(),
            },
            ..Default::default()
        },
        &ImproverPatch::default(),
    )
    .await
    .expect("compile candidate bundle");
    let baseline = if with_baseline {
        Some(
            compile_current_in_session(
                &mut session,
                &worker,
                &request,
                &SkillPatch {
                    content: PatchOp::ResetToBaseline,
                    applicability: PatchOp::ResetToBaseline,
                    counterexample: PatchOp::ResetToBaseline,
                    required_capabilities: PatchOp::ResetToBaseline,
                    dependencies: PatchOp::ResetToBaseline,
                },
                &ImproverPatch {
                    instruction: PatchOp::ResetToBaseline,
                    max_candidates: PatchOp::ResetToBaseline,
                    max_rounds: PatchOp::ResetToBaseline,
                },
            )
            .await
            .expect("compile baseline bundle"),
        )
    } else {
        None
    };
    session.commit().await.expect("commit compile session");
    (candidate, baseline)
}

#[allow(clippy::too_many_arguments)]
async fn simulate_slot_execution(
    store: &Store,
    meta: &PrincipalsMeta,
    bundle: &VersionedBundle,
    ticket_id: &str,
    billing: &str,
    source_id: &str,
    target: &str,
    side: ExecutionSide,
    output: &str,
    input: &str,
) -> String {
    let host_ctx = meta.ctx(Role::Host, &meta.host_actor);
    let task = IndependentEvaluationControl::broker_task(&host_ctx, store, ticket_id, target, side)
        .await
        .expect("broker_task");
    let request = prepare_formal_task(
        &host_ctx,
        store,
        task.clone(),
        MANDATORY_CONTEXT.into(),
        input.into(),
    )
    .await
    .expect("prepare_formal_task");
    let call_id = format!("mt22-call-{}", &d(&task.request_digest)[..32]);
    let at = now().expect("now");
    let ticket_key = format!(
        "e05-{}",
        fingerprint(&("evaluation_ticket_v2", ticket_id)).expect("ticket key")
    );
    let mut session = store.session().await.expect("reserve session");
    let envelope: Value = session
        .need(&host_ctx, "artifact", &ticket_key)
        .await
        .expect("read ticket envelope");
    let call = session
        .reserve_budget_call_with_stage_plan_typed(
            &host_ctx,
            &BudgetCallReservation {
                billing_scope: billing.into(),
                call_id: call_id.clone(),
                dispatch_group_id: ticket_id.into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: task.request_digest.clone(),
                request_artifact: Some(
                    BudgetArtifact::from_serializable("rsia.formal_task_request.v1", &request)
                        .expect("request artifact"),
                ),
                max_cost_micros: 10,
                lease_token: d(&format!("{call_id}:{at}")),
                lease_until: at + 600,
                now: at,
            },
            &[source_id.to_owned()],
            &StagePlanAttribution::E05Ticket(E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: ticket_id.into(),
                ticket_storage_id: ticket_key,
                ticket_digest: canonical_fingerprint(&envelope).expect("ticket envelope digest"),
            }),
        )
        .await
        .expect("reserve budget call")
        .map_err(|refusal| refusal.into_reservation_error())
        .expect("budget call admitted");
    session.commit().await.expect("commit reservation");

    let fence = BudgetCallFence {
        billing_scope: billing.into(),
        call_id: call_id.clone(),
        actual_input_digest: task.request_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: at,
    };
    let decision = IndependentEvaluationControl::start_execution(
        &host_ctx,
        store,
        StartExecutionRequest {
            ticket_id: ticket_id.into(),
            target_id: target.into(),
            side,
            fence: fence.clone(),
        },
    )
    .await
    .expect("start_execution");
    assert!(decision.new_dispatch, "expected new dispatch");
    let dispatch_id = decision.call.dispatch_id.expect("dispatch_id");
    let short = d(&dispatch_id)[..32].to_owned();

    let mut messages = vec![json!({"role": "system", "content": request.mandatory_context})];
    for instruction in &request.projection.instructions {
        messages.push(json!({"role": "system", "content": instruction}));
    }
    messages.push(json!({"role": "user", "content": request.task_input_utf8}));
    let response_id = format!("mt22-sim-{short}");
    let response = json!({
        "id": response_id,
        "model": bundle.provider.provider_model,
        "usage": {"prompt_tokens": 7, "completion_tokens": 3},
        "choices": [{"message": {"content": output}}],
    });
    let response_utf8 = response.to_string();
    let capture = FormalProviderCaptureRecord {
        id: format!("formal-capture-{short}"),
        schema_version: "rsia.actual_formal_provider_capture.v1".into(),
        provider_registration_id: bundle.provider.id.clone(),
        provider_registration_digest: fingerprint(&bundle.provider).expect("provider digest"),
        host_registration_id: bundle.host.id.clone(),
        host_registration_digest: fingerprint(&bundle.loaded_host).expect("host digest"),
        host_principal: bundle.host.host_principal.clone(),
        host_pid: std::process::id(),
        host_uid: bundle.host.host_uid,
        host_code_digest: bundle.host.code_digest.clone(),
        host_workspace: bundle.host.host_workspace.clone(),
        dispatch_id: dispatch_id.clone(),
        request_digest: task.request_digest.clone(),
        application_digest: fingerprint(&messages).expect("application digest"),
        bundle_digest: task.bundle_digest.clone(),
        input_digest: task.input_digest.clone(),
        output_digest: hash(output.as_bytes()),
        provider_request_id: response_id.clone(),
        usage_record_id: format!(
            "usage-{}",
            &fingerprint(&(response_id.as_str(), &response["usage"])).expect("usage id")[..32]
        ),
        provider_response_digest: hash(response_utf8.as_bytes()),
        provider_response_utf8: response_utf8,
        actual_model_digest: request.model_digest.clone(),
        input_tokens: 7,
        output_tokens: 3,
        actual_cost_micros: 1,
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
    };
    let capture_digest = fingerprint(&capture).expect("capture digest");
    let settled = store
        .settle_model_budget_call(
            &host_ctx,
            &BudgetCallFence {
                now: now().expect("now"),
                ..fence
            },
            &UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: capture.provider_request_id.clone(),
                usage_record_id: capture.usage_record_id.clone(),
                output_digest: Some(capture.output_digest.clone()),
            },
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(capture.actual_model_digest.clone()),
                transport_artifact: BudgetArtifact::from_serializable(
                    "rsia.actual_formal_provider_capture.v1",
                    &capture,
                )
                .expect("capture artifact"),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({
                            "schema_version": "rsia.formal_provider_response.v1",
                            "request_digest": task.request_digest,
                            "output": output,
                            "capture_id": capture.id,
                            "capture_digest": capture_digest,
                        }),
                    )
                    .expect("usable response artifact"),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({
                        "schema_version": "rsia.blocked_formal_provider_response.v1",
                        "request_digest": task.request_digest,
                        "output_digest": capture.output_digest,
                        "capture_id": capture.id,
                        "capture_digest": capture_digest,
                        "reason": "formal_response_not_usable",
                    }),
                )
                .expect("blocked response artifact"),
                forced_block_reason: None,
            },
        )
        .await
        .expect("settle_model_budget_call");
    assert!(settled.response_usable, "settled response must be usable");
    store
        .close_budget_call_execution(
            &host_ctx,
            billing,
            &call_id,
            &dispatch_id,
            "formal_provider_capture_persisted",
            now().expect("now"),
        )
        .await
        .expect("close_budget_call_execution");
    let mut session = store.session().await.expect("capture session");
    write_simulated_record(
        &mut session,
        &host_ctx,
        "artifact",
        &capture.id,
        &capture,
        &[
            &request.candidate_id,
            &capture.provider_registration_id,
            &capture.host_registration_id,
        ],
        Some("formal.provider.capture"),
    )
    .await;
    session.commit().await.expect("commit capture");

    let receipt_id = format!("mt22-exec-{short}");
    IndependentEvaluationControl::record_execution_receipt(
        &host_ctx,
        store,
        ExecutionReceiptRequest {
            receipt_id: receipt_id.clone(),
            ticket_id: ticket_id.into(),
            target_id: target.into(),
            side,
            request_digest: task.request_digest,
            output_artifact_id: format!("mt22-output-{short}"),
            output_utf8: output.into(),
            budget_call_id: call_id,
            latency_micros: 1_000,
            issued_at_unix_seconds: now().expect("now"),
        },
    )
    .await
    .expect("record_execution_receipt");
    receipt_id
}

async fn simulate_meter_and_cost(
    store: &Store,
    meta: &PrincipalsMeta,
    bundle: &VersionedBundle,
    ticket_id: &str,
    control: &RegisteredEvaluationControlV3,
) {
    let admin_ctx = meta.ctx(Role::Admin, &meta.admin_actor);
    let host_ctx = meta.ctx(Role::Host, &meta.host_actor);
    let billing = &control.billing_scope;
    store
        .stop_dispatch_group(
            &admin_ctx,
            billing,
            ticket_id,
            "mt22-episode-complete",
            now().expect("now"),
        )
        .await
        .expect("stop_dispatch_group");
    let mut session = store.session().await.expect("seal session");
    session
        .seal_root_budget(
            &admin_ctx,
            billing,
            "mt22-episode-complete",
            now().expect("now"),
        )
        .await
        .expect("seal_root_budget");
    session.commit().await.expect("commit seal");

    let mut session = store.session().await.expect("meter session");
    let seal = session
        .sealed_root_budget_evidence(&host_ctx, billing)
        .await
        .expect("sealed_root_budget_evidence")
        .expect("seal present");
    assert!(seal.monetary_complete, "seal must be monetary complete");
    let request = json!({
        "schema_version": "rsia.episode_resource_measurement_request.v1",
        "namespace": meta.namespace,
        "ticket_id": ticket_id,
        "episode_id": control.attempt_id,
        "billing_scope": billing,
        "root_budget_id": seal.root.root_budget_id,
        "root_snapshot_digest": seal.snapshot_digest,
        "host_registration_id": bundle.host.id,
        "call_count": seal.call_count,
        "dispatch_group_count": seal.dispatch_group_count,
        "stage_totals": seal.stage_totals,
    });
    let request_digest = fingerprint(&request).expect("meter request digest");
    let response = json!({
        "schema_version": "rsia.episode_resource_measurements.v1",
        "id": format!("mt22-reading-{}", control.attempt_id),
        "request_digest": request_digest,
        "episode_id": control.attempt_id,
        "root_budget_id": seal.root.root_budget_id,
        "root_snapshot_digest": seal.snapshot_digest,
        "instrumentation_code_digest": bundle.meter.instrumentation_code_digest,
        "complete_episode_root": true,
        "cpu_nanoseconds": 1,
        "storage_byte_seconds": 2,
        "retained_history_bytes": 3,
        "human_nanoseconds": 4,
        "gray_release_nanoseconds": 5,
    })
    .to_string();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1u64),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{ticket_id}-{dimension}");
        let record = json!({
            "id": id,
            "schema_version": "rsia.trusted_resource_meter.v1",
            "episode_id": control.attempt_id,
            "ticket_id": ticket_id,
            "billing_scope": billing,
            "root_snapshot_digest": seal.snapshot_digest,
            "host_registration_id": bundle.host.id,
            "meter_registration_id": bundle.meter.id,
            "meter_registration_digest": fingerprint(&bundle.meter).expect("meter digest"),
            "observed_pid": std::process::id(),
            "observed_uid": bundle.host.host_uid,
            "dimension": dimension,
            "unit": unit,
            "amount": amount,
            "response_utf8": response,
            "response_digest": hash(response.as_bytes()),
            "request_digest": request_digest,
        });
        write_simulated_record(
            &mut session,
            &host_ctx,
            "artifact",
            &id,
            &record,
            &[&bundle.meter.id, &bundle.host.id],
            None,
        )
        .await;
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: canonical_fingerprint(&record).expect("meter record digest"),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{ticket_id}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: ticket_id.into(),
        profile_registration_id: bundle.profile.id.clone(),
        measurements: CompleteEpisodeCostMeasurements {
            episode_id: control.attempt_id.clone(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
        },
        measurement_sources: sources.clone(),
        observed_by: meta.host_actor.clone(),
        observed_pid: std::process::id(),
        observed_uid: bundle.host.host_uid,
    };
    let edges: Vec<&str> = sources.iter().map(|r| r.id.as_str()).collect();
    write_simulated_record(
        &mut session,
        &host_ctx,
        "artifact",
        &cost.id,
        &cost,
        &edges,
        Some("formal.episode.cost"),
    )
    .await;
    session.commit().await.expect("commit meter and cost");
}

struct VersionedReleaseHandle {
    release: PersistentRelease,
    candidate_id: String,
    bundle_digest: String,
    pointer_epoch_after: Option<u64>,
}

/// Runs a full candidate cycle (compile -> stage -> control -> holdout ->
/// ticket -> simulated slots -> real `formal_local_host grade` -> meter/cost ->
/// real `formal_local_host finalize` -> Approve -> Canary -> optional Activate)
/// using real sockets and public product functions.
#[allow(clippy::too_many_arguments)]
async fn run_versioned_candidate_cycle(
    world: &mut World,
    meta: &PrincipalsMeta,
    bundle: &VersionedBundle,
    n: u32,
    watermark: u64,
    source_id: &str,
    source_digest: &str,
    activate: bool,
    baseline: &mut Option<ResolvedBundleV3>,
) -> VersionedReleaseHandle {
    let admin = meta.ctx(Role::Admin, &meta.admin_actor);
    let grader = meta.ctx(Role::Evaluator, &meta.grader_actor);
    let candidate_id = d(&format!("mt22-versioned-candidate-{n}"));
    let skill_text = format!("mt22 versioned skill {n}");

    let store = Store::open(&world.db)
        .await
        .expect("open store for compile");
    let (cand_bundle, maybe_base) = Box::pin(compile_versioned(
        &store,
        meta,
        bundle,
        &skill_text,
        watermark,
        baseline.is_none(),
    ))
    .await;
    let base_bundle = baseline
        .get_or_insert_with(|| maybe_base.expect("baseline compiled"))
        .clone();

    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let (plan, alpha, anchors, control) = build_control_v3(meta, n, &grader_spec);
    let billing = control.billing_scope.clone();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: format!("mt22-root-budget-{n}"),
                billing_scope: billing.clone(),
                allowed_namespaces: vec![meta.namespace.clone()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "mt22-only".into(),
                authorization_receipt_digest: d("mt22-admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .expect("authorize_root_budget");
    store
        .bind_root_stage_plan(
            &admin,
            &RootStagePlanBindRequest {
                billing_scope: billing.clone(),
                expected_seq: 0,
                plan: RootStageBudgetPlanV1::from_optimization_budget(
                    control.optimization_budget.clone(),
                ),
            },
        )
        .await
        .expect("bind_root_stage_plan");
    store.close().await;

    world.operate_ok(
        bundle,
        meta.worker_uid,
        "worker",
        FormalOperatorCommand::StageCurrent {
            request: Box::new(CurrentStageBundleRequest {
                candidate_id: candidate_id.clone(),
                environment_digest: bundle.profile.environment_digest.clone(),
                proposer_actor: meta.worker_actor.clone(),
                sources: vec![TypedSourceRef {
                    kind: "run".into(),
                    id: source_id.into(),
                    content_digest: source_digest.into(),
                }],
                revoke_watermark: watermark,
                bundle: cand_bundle.clone(),
            }),
        },
    );
    world.operate_ok(
        bundle,
        meta.grader_uid,
        "grader",
        FormalOperatorCommand::RegisterControlCurrent {
            control: Box::new(control.clone()),
        },
    );

    let input_text = |target: &str| format!("mt22 protected task {n} {target}");
    let clusters: Vec<String> = (0..ROTATING_CLUSTERS)
        .map(|i| format!("mt22-cluster-{n}-{i}"))
        .collect();
    let pair = FrozenCandidatePair::new(
        plan.digest().expect("plan digest"),
        candidate_id.clone(),
        cand_bundle.parent_digest.clone(),
        3,
    )
    .expect("pair");
    let holdout_manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        format!("mt22-family-{n}"),
        alpha.digest().expect("alpha digest"),
        SequentialMode::Disabled,
        format!("mt22-epoch-{n}"),
        format!("mt22-slice-{n}"),
        clusters.clone(),
        clusters
            .iter()
            .map(|id| d(&format!("mt22-src-{id}")))
            .collect(),
        "sampler-v1",
        d("mt22-oracle-version"),
        anchors.digest().expect("anchors digest"),
        control.grader_digest.clone(),
        bundle.profile.environment_digest.clone(),
        d(&format!("mt22-private-seed-{n}")),
        4,
    )
    .expect("holdout_manifest");
    let make_input = |target: String, cluster: String| ProtectedInputRef {
        input_artifact_id: format!("mt22-input-{n}-{target}"),
        input_digest: hash(input_text(&target).as_bytes()),
        target_id: target,
        cluster_or_anchor_id: cluster,
    };
    let rotating: Vec<ProtectedInputRef> = clusters
        .iter()
        .enumerate()
        .map(|(idx, c)| make_input(format!("r{idx}"), c.clone()))
        .collect();
    let anchor_inputs = vec![make_input("a0".into(), "anchor-1".into())];
    let targets: Vec<(String, bool)> = rotating
        .iter()
        .map(|i| (i.target_id.clone(), false))
        .chain(anchor_inputs.iter().map(|i| (i.target_id.clone(), true)))
        .collect();
    let oracle: Vec<FrozenOracleEntry> = targets
        .iter()
        .map(|(t, _)| FrozenOracleEntry {
            target_id: t.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout_id = format!("mt22-holdout-{n}");
    let holdout = ProtectedHoldoutRecordV2 {
        schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: holdout_id.clone(),
        registration_id: control.id.clone(),
        frozen_configuration_digest: control
            .frozen_configuration()
            .expect("frozen_configuration")
            .digest()
            .expect("frozen_configuration digest"),
        pair,
        manifest: holdout_manifest,
        candidate_bundle_digest: cand_bundle.digest.clone(),
        baseline_bundle_digest: base_bundle.digest.clone(),
        rotating_inputs: rotating,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle).expect("oracle digest"),
        oracle_entries: oracle,
    };

    let store = Store::open(&world.db).await.expect("open store for eval");
    IndependentEvaluationControl::register_current_holdout(&grader, &store, holdout)
        .await
        .expect("register_current_holdout");
    let ticket_id = IndependentEvaluationControl::issue_ticket(
        &grader,
        &store,
        IssueTicketRequest {
            ticket_id: format!("mt22-ticket-{n}"),
            registration_id: control.id.clone(),
            holdout_id,
            issued_at_unix_seconds: 5,
        },
    )
    .await
    .expect("issue_ticket")
    .id;
    let mut receipts = Vec::with_capacity(targets.len());
    for (target, is_anchor) in &targets {
        let mut pair_ids = Vec::with_capacity(2);
        for side in [ExecutionSide::Candidate, ExecutionSide::Baseline] {
            let answer = if side == ExecutionSide::Candidate || *is_anchor {
                "ok"
            } else {
                "no"
            };
            let output = json!({ "answer": answer }).to_string();
            pair_ids.push(
                Box::pin(simulate_slot_execution(
                    &store,
                    meta,
                    bundle,
                    &ticket_id,
                    &billing,
                    source_id,
                    target,
                    side,
                    &output,
                    &input_text(target),
                ))
                .await,
            );
        }
        receipts.push((target.clone(), pair_ids));
    }
    store.close().await;

    for (target, pair_ids) in &receipts {
        world.run_grader_bin(
            bundle,
            json!({
                "operation": "grade",
                "database": world.db,
                "namespace": meta.namespace,
                "actor": meta.grader_actor,
                "receipt_id": format!("mt22-grade-{n}-{target}"),
                "ticket_id": ticket_id,
                "target_id": target,
                "candidate_execution_receipt_id": pair_ids[0],
                "baseline_execution_receipt_id": pair_ids[1],
                "issued_at_unix_seconds": now().expect("now"),
            }),
        );
    }

    let store = Store::open(&world.db).await.expect("open store for cost");
    Box::pin(simulate_meter_and_cost(
        &store, meta, bundle, &ticket_id, &control,
    ))
    .await;
    store.close().await;

    world.run_grader_bin(
        bundle,
        json!({
            "operation": "finalize",
            "database": world.db,
            "namespace": meta.namespace,
            "actor": meta.grader_actor,
            "ticket_id": ticket_id,
        }),
    );

    let expect = Box::pin(read_approve_expectations_from_db(
        &world.db,
        &admin,
        &candidate_id,
        &ticket_id,
    ))
    .await;

    if n == 1 {
        let before_mismatch = sqlite_persistent_snapshot(&world.python_bin, &world.db);
        let (raw, parsed) = world
            .operate_raw(
                bundle,
                &[(
                    meta.admin_uid,
                    "admin",
                    FormalOperatorCommand::Approve {
                        candidate_id: candidate_id.clone(),
                        report_id: ticket_id.clone(),
                        expected_bundle_digest: expect.expected_bundle_digest.clone(),
                        expected_edit_manifest_digest: expect.expected_edit_manifest_digest.clone(),
                        expected_report_digest: flip_hex_digest(&expect.expected_report_digest),
                        expected_active_release_id: expect.expected_active_release_id.clone(),
                        expected_pointer_epoch: expect.expected_pointer_epoch,
                    },
                )],
            )
            .remove(0);
        assert_coded_refusal(
            &raw,
            &parsed,
            FormalRefusalCode::ApprovalMaterialMismatch,
            "approval_material_mismatch",
            "approve with mismatched expected_report_digest",
        );
        assert_eq!(
            sqlite_persistent_snapshot(&world.python_bin, &world.db),
            before_mismatch,
            "mismatched expected_report_digest approve must perform zero writes"
        );
    } else if n == 2 {
        assert!(
            expect.expected_active_release_id.is_some() && expect.expected_pointer_epoch >= 1,
            "second release cycle must observe non-empty persisted pointer before approve"
        );
        let before_mismatch = sqlite_persistent_snapshot(&world.python_bin, &world.db);
        let (raw, parsed) = world
            .operate_raw(
                bundle,
                &[(
                    meta.admin_uid,
                    "admin",
                    FormalOperatorCommand::Approve {
                        candidate_id: candidate_id.clone(),
                        report_id: ticket_id.clone(),
                        expected_bundle_digest: expect.expected_bundle_digest.clone(),
                        expected_edit_manifest_digest: expect.expected_edit_manifest_digest.clone(),
                        expected_report_digest: expect.expected_report_digest.clone(),
                        expected_active_release_id: expect.expected_active_release_id.clone(),
                        expected_pointer_epoch: expect.expected_pointer_epoch + 1,
                    },
                )],
            )
            .remove(0);
        assert_coded_state_conflict(
            &raw,
            &parsed,
            FormalStateConflictState::PointerMoved,
            "pointer_moved",
            "approve with mismatched expected_pointer_epoch",
        );
        assert_eq!(
            sqlite_persistent_snapshot(&world.python_bin, &world.db),
            before_mismatch,
            "mismatched expected_pointer_epoch approve must perform zero writes"
        );
    }

    let approved = world.operate_ok(
        bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Approve {
            candidate_id: candidate_id.clone(),
            report_id: ticket_id,
            expected_bundle_digest: expect.expected_bundle_digest,
            expected_edit_manifest_digest: expect.expected_edit_manifest_digest,
            expected_report_digest: expect.expected_report_digest,
            expected_active_release_id: expect.expected_active_release_id,
            expected_pointer_epoch: expect.expected_pointer_epoch,
        },
    );
    let release_id = approved["id"]
        .as_str()
        .expect("approved release id")
        .to_owned();
    let expected_epoch = approved["expected_pointer_epoch"]
        .as_u64()
        .expect("approved expected_pointer_epoch");
    let canary_val = world.operate_ok(
        bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Canary {
            release_id: release_id.clone(),
        },
    );
    let (final_val, epoch_after) = if activate {
        let act = world.operate_ok(
            bundle,
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: release_id.clone(),
                expected_pointer_epoch: expected_epoch,
            },
        );
        (act, Some(expected_epoch + 1))
    } else {
        (canary_val, None)
    };
    let release: PersistentRelease =
        serde_json::from_value(final_val).expect("deserialize release");
    VersionedReleaseHandle {
        release,
        candidate_id,
        bundle_digest: cand_bundle.digest,
        pointer_epoch_after: epoch_after,
    }
}

fn read_candidate_pinned_profile_id(
    python_bin: &Path,
    db_path: &Path,
    candidate_id: &str,
    bundle_digest: &str,
) -> String {
    let binding_id = format!(
        "compiler-binding-{}",
        fingerprint(&(candidate_id, bundle_digest)).expect("compiler binding id")
    );
    let script = format!(
        r#"
row = c.execute("SELECT body FROM objects WHERE kind='artifact' AND id=?", ({binding_id:?},)).fetchone()
assert row is not None, "missing compiler binding " + {binding_id:?}
body = json.loads(row[0])
print(json.dumps(body["binding"]["profile_registration_id"]))
"#
    );
    python_sqlite_ro(python_bin, db_path, &script)
        .as_str()
        .expect("pinned profile_registration_id string")
        .to_owned()
}

fn read_phase1_fixture_records(
    python_bin: &Path,
    db_path: &Path,
) -> (
    RegisteredFormalHost,
    RegisteredPrincipalSet,
    FrozenCompilerProfile,
) {
    let artifacts = sqlite_raw_object_bodies(python_bin, db_path, "artifact");
    let mut old_host: Option<RegisteredFormalHost> = None;
    let mut old_profile: Option<FrozenCompilerProfile> = None;
    let mut principal_obs: BTreeMap<String, Value> = BTreeMap::new();
    for (id, body) in &artifacts {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            continue;
        };
        match val.get("schema_version").and_then(Value::as_str) {
            Some("rsia.registered_formal_host.v1") => {
                let host: RegisteredFormalHost =
                    serde_json::from_value(val).expect("parse RegisteredFormalHost");
                if host.snapshot.profile_id == PHASE1_PROFILE_ID {
                    old_host = Some(host);
                }
            }
            Some("rsia.frozen_compiler_profile.v1") => {
                let prof: FrozenCompilerProfile =
                    serde_json::from_value(val).expect("parse FrozenCompilerProfile");
                if prof.profile_id == PHASE1_PROFILE_ID {
                    old_profile = Some(prof);
                }
            }
            Some("rsia.formal_principal_set_observation.v1") => {
                principal_obs.insert(id.clone(), val);
            }
            _ => {}
        }
    }
    let old_host =
        old_host.expect("real v1.0.1 fixture must contain rsia.registered_formal_host.v1");
    let old_profile =
        old_profile.expect("real v1.0.1 fixture must contain rsia.frozen_compiler_profile.v1");
    let obs_id = format!("formal-principals-{}", old_host.id);
    let obs = principal_obs
        .get(&obs_id)
        .unwrap_or_else(|| panic!("fixture missing principal set observation {obs_id}"));
    let old_principals: RegisteredPrincipalSet =
        serde_json::from_value(obs["principals"].clone()).expect("parse RegisteredPrincipalSet");
    old_principals
        .validate(&old_host)
        .expect("fixture old_principals must match old_host");
    (old_host, old_principals, old_profile)
}

async fn run_phase1_prepare(
    db_path: &Path,
    meta: &PrincipalsMeta,
    old_host: &RegisteredFormalHost,
    request_key: &str,
) -> Vec<u8> {
    let store = Store::open(db_path)
        .await
        .expect("open store for p1 prepare");
    let service =
        HostService::new(store.clone(), meta.ctx(Role::Host, GATEWAY_ACTOR)).expect("HostService");
    let prepared = Box::pin(service.prepare(
        &meta.ctx(Role::Agent, AGENT_ACTOR),
        Prepare {
            request_key: request_key.into(),
            goal: "mt22 phase1 delivery verification".into(),
            capabilities: vec![],
        },
        &HostPrepareConfig {
            profile_id: PHASE1_PROFILE_ID.into(),
            system_snapshot: old_host.snapshot.clone(),
            host_surface_id: SERVE_SURFACE.into(),
            host_capabilities: old_host.capabilities.clone(),
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        },
    ))
    .await
    .expect("HostService::prepare on fixture-profile");
    store.close().await;
    serde_json::to_vec(&prepared).expect("serialize Prepared")
}

async fn run_versioned_prepare_complete(
    db_path: &Path,
    meta: &PrincipalsMeta,
    snapshot: &SystemSnapshotV3,
    capabilities: &HostCapabilities,
    request_key: &str,
) -> Vec<u8> {
    let store = Store::open(db_path)
        .await
        .expect("open store for versioned prepare_complete");
    let service =
        HostService::new(store.clone(), meta.ctx(Role::Host, GATEWAY_ACTOR)).expect("HostService");
    let prepared = Box::pin(service.prepare_complete(
        &meta.ctx(Role::Agent, AGENT_ACTOR),
        Prepare {
            request_key: request_key.into(),
            goal: "mt22 versioned delivery verification".into(),
            capabilities: vec![],
        },
        &CompleteHostPrepareConfig {
            profile_id: VERSIONED_PROFILE_ID.into(),
            system_snapshot: snapshot.clone(),
            host_surface_id: SERVE_SURFACE.into(),
            host_capabilities: capabilities.clone(),
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        },
    ))
    .await
    .expect("HostService::prepare_complete on mt22-versioned-profile");
    store.close().await;
    serde_json::to_vec(&prepared).expect("serialize Prepared")
}

#[tokio::test]
#[ignore = "requires root (euid == 0) and RSIA_KERNEL_V101_FIXTURE_DIR pointing to a tag-built rsia-v1.0.1-kernel fixture"]
async fn mt22_real_v101_fixture_forward_compat_and_versioned_registration_lifecycle() {
    // Hard fail-closed guards (never skip on missing env or non-root).
    require_root_euid();
    let (_fixture_dir, db_source) = require_fixture_dir();
    let python_bin = resolve_python3();

    // Isolate a private copy of the real fixture DB so the caller's fixture stays untouched.
    let temp = tempfile::tempdir().expect("create work tempdir");
    let work = temp.path().to_path_buf();
    mode(&work, 0o755);

    let bin_dir = work.join("bin");
    let data_dir = work.join("data");
    let sock_dir = work.join("sock");
    let ws_old = work.join("ws_old");
    let ws_p1_new = work.join("ws_p1_new");
    let ws_v1 = work.join("ws_v1");
    let ws_v2 = work.join("ws_v2");
    for dir in [
        &bin_dir, &data_dir, &sock_dir, &ws_old, &ws_p1_new, &ws_v1, &ws_v2,
    ] {
        std::fs::create_dir(dir).expect("create work subdir");
    }
    mode(&bin_dir, 0o755);
    let host_bin = bin_dir.join("formal_local_host");
    std::fs::copy(env!("CARGO_BIN_EXE_formal_local_host"), &host_bin)
        .expect("copy formal_local_host binary");
    mode(&host_bin, 0o755);
    let current_host_bin_digest = hash(&std::fs::read(&host_bin).expect("read formal_local_host"));

    let db_path = data_dir.join("rsia.sqlite3");
    std::fs::copy(&db_source, &db_path).expect("copy fixture rsia.sqlite3");
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_source.display()));
        if sidecar.is_file() {
            std::fs::copy(
                &sidecar,
                PathBuf::from(format!("{}{suffix}", db_path.display())),
            )
            .expect("copy sqlite sidecar");
        }
    }

    // Read fixture host, principals, and profile before opening via current Store.
    let (old_host, old_principals, old_profile) =
        read_phase1_fixture_records(&python_bin, &db_path);
    let meta = PrincipalsMeta::from_set(&old_principals);
    assert_ne!(
        old_host.grader_code_digest, current_host_bin_digest,
        "fixture old_host.grader_code_digest must differ from current formal_local_host binary"
    );

    // Prepare directories owned by the fixture's grader_uid.
    for dir in [&ws_old, &ws_p1_new, &ws_v1, &ws_v2] {
        mode(dir, 0o700);
        chown(dir, Some(meta.grader_uid), Some(meta.grader_uid)).expect("chown workspace");
    }
    mode(&sock_dir, 0o750);
    chown(&sock_dir, Some(meta.grader_uid), Some(meta.grader_uid)).expect("chown sock_dir");
    chown_data_dir(&data_dir, meta.grader_uid);
    assert_eq!(
        std::fs::metadata(&data_dir).expect("data_dir stat").uid(),
        meta.grader_uid
    );

    let mut world = World {
        data_dir: data_dir.clone(),
        db: db_path.clone(),
        bin_dir: bin_dir.clone(),
        host_bin: host_bin.clone(),
        sockets_dir: sock_dir.clone(),
        python_bin: python_bin.clone(),
        grader_uid: meta.grader_uid,
        socket_seq: 0,
    };

    // Execute each phase via Box::pin so the combined test future stays small
    // enough to run under the default 2 MiB Rust test thread stack without
    // setting RUST_MIN_STACK.
    let phase1 = Box::pin(phase1_migrate_and_reserialize(&world)).await;
    let p1_pointer = Box::pin(phase2_witness_and_audit(&world, &meta, &phase1)).await;
    let baseline_p1_prepare = Box::pin(phase3_old_build_refusal(
        &mut world,
        &meta,
        &old_host,
        &old_principals,
        &ws_old,
    ))
    .await;
    Box::pin(phase4_backfill_and_phase1_append_refusal(
        &mut world,
        &meta,
        &old_host,
        &old_profile,
        &phase1,
        &p1_pointer,
        &current_host_bin_digest,
        &ws_p1_new,
        &baseline_p1_prepare,
    ))
    .await;
    Box::pin(phase5_versioned_profile_lifecycle(
        &mut world,
        &meta,
        &old_host,
        &current_host_bin_digest,
        &ws_v1,
        &ws_v2,
        &baseline_p1_prepare,
    ))
    .await;
    println!("== MT-22 real-fixture suite complete");
}

const PHASE1_PREPARE_KEY: &str = "mt22-p1-baseline-prepare";

struct Phase1Summary {
    phase1_releases: Vec<PersistentRelease>,
    p1_superseded: PersistentRelease,
    p1_rolled_back: PersistentRelease,
    p1_active: PersistentRelease,
}

async fn phase1_migrate_and_reserialize(world: &World) -> Phase1Summary {
    let python_bin = world.python_bin.clone();
    let db_path = world.db.clone();

    // =========================================================================
    // Phase 1: (1) Byte-exact re-serialization before and after migrations
    // =========================================================================
    println!("== Phase 1: (1) byte-exact re-serialization across current migrations");
    let pre_releases = sqlite_raw_object_bodies(&python_bin, &db_path, "release");
    let pre_jobs = sqlite_raw_object_bodies(&python_bin, &db_path, "job");
    let pre_runs = sqlite_raw_object_bodies(&python_bin, &db_path, "run");
    assert!(
        pre_releases.len() >= 3,
        "expected >= 3 releases in fixture, found {}",
        pre_releases.len()
    );
    assert!(
        !pre_jobs.is_empty(),
        "expected >= 1 management job in fixture"
    );

    // Open with current Store (applies current schema migrations) and close cleanly.
    let store = Store::open(&db_path)
        .await
        .expect("current Store::open must migrate v1.0.1 DB");
    store.close().await;
    world.sync_db_owner();

    let post_releases = sqlite_raw_object_bodies(&python_bin, &db_path, "release");
    let post_jobs = sqlite_raw_object_bodies(&python_bin, &db_path, "job");
    let post_runs = sqlite_raw_object_bodies(&python_bin, &db_path, "run");
    assert_eq!(
        post_releases, pre_releases,
        "migrations must not mutate stored release bytes"
    );
    assert_eq!(
        post_jobs, pre_jobs,
        "migrations must not mutate stored job bytes"
    );
    assert_eq!(
        post_runs, pre_runs,
        "migrations must not mutate stored run bytes"
    );

    let mut phase1_releases: Vec<PersistentRelease> = Vec::with_capacity(post_releases.len());
    for (id, raw) in &post_releases {
        let parsed: PersistentRelease = serde_json::from_slice(raw)
            .unwrap_or_else(|err| panic!("deserialize release {id}: {err}"));
        assert_eq!(
            serde_json::to_vec(&parsed).expect("reserialize release"),
            *raw,
            "stored release {id} failed byte-exact re-serialization"
        );
        phase1_releases.push(parsed);
    }
    for (id, raw) in &post_jobs {
        let parsed: ManagementJobV2 =
            serde_json::from_slice(raw).unwrap_or_else(|err| panic!("deserialize job {id}: {err}"));
        assert_eq!(
            serde_json::to_vec(&parsed).expect("reserialize job"),
            *raw,
            "stored management job {id} failed byte-exact re-serialization"
        );
    }
    for (id, raw) in &post_runs {
        let Ok(val) = serde_json::from_slice::<Value>(raw) else {
            continue;
        };
        if val.get("owner").is_some() && val.get("request_key").is_some() {
            let parsed: Run = serde_json::from_slice(raw)
                .unwrap_or_else(|err| panic!("deserialize run {id}: {err}"));
            assert_eq!(
                serde_json::to_vec(&parsed).expect("reserialize run"),
                *raw,
                "stored v1 run {id} failed byte-exact re-serialization"
            );
        }
    }
    for (id, raw) in sqlite_raw_object_bodies(&python_bin, &db_path, "artifact") {
        let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if val.get("schema_version").is_none()
            && val.get("owner").is_some()
            && val.get("request_key").is_some()
            && val.get("goal").is_some()
        {
            let parsed: Run = serde_json::from_slice(&raw)
                .unwrap_or_else(|err| panic!("deserialize service run {id}: {err}"));
            assert_eq!(
                serde_json::to_vec(&parsed).expect("reserialize service run"),
                raw,
                "stored service run {id} failed byte-exact re-serialization"
            );
        }
    }

    let p1_superseded = phase1_releases
        .iter()
        .find(|r| {
            r.profile_id == PHASE1_PROFILE_ID && r.state == PersistentReleaseState::Superseded
        })
        .expect("fixture must contain a Superseded release on fixture-profile")
        .clone();
    let p1_rolled_back = phase1_releases
        .iter()
        .find(|r| {
            r.profile_id == PHASE1_PROFILE_ID && r.state == PersistentReleaseState::RolledBack
        })
        .expect("fixture must contain a RolledBack release on fixture-profile")
        .clone();
    let p1_active = phase1_releases
        .iter()
        .find(|r| r.profile_id == PHASE1_PROFILE_ID && r.state == PersistentReleaseState::Active)
        .expect("fixture must contain an Active release on fixture-profile")
        .clone();

    Phase1Summary {
        phase1_releases,
        p1_superseded,
        p1_rolled_back,
        p1_active,
    }
}

async fn phase2_witness_and_audit(
    world: &World,
    meta: &PrincipalsMeta,
    summary: &Phase1Summary,
) -> PersistentProfilePointer {
    let db_path = world.db.clone();
    let phase1_releases = &summary.phase1_releases;
    let p1_active = &summary.p1_active;

    // =========================================================================
    // Phase 2: (2) Admin content authority witness without environment_signature
    // =========================================================================
    println!("== Phase 2: (2) release content authority witness and audit chain");
    let admin_ctx = meta.ctx(Role::Admin, &meta.admin_actor);
    let store = Store::open(&db_path).await.expect("open store for witness");
    {
        let mut session = store.session().await.expect("witness session");
        let env_sigs = session
            .artifacts_by_schema(&admin_ctx, "rsia.environment_signature.v1")
            .await
            .expect("query environment_signature.v1");
        assert!(
            env_sigs.is_empty(),
            "v1.0.1 fixture must contain zero rsia.environment_signature.v1 artifacts, found {}",
            env_sigs.len()
        );
    }
    for rel in phase1_releases {
        ReleaseStore::verify_release_content_witness(&admin_ctx, &store, rel)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "verify_release_content_witness failed for {}: {err:?}",
                    rel.id
                )
            });
    }
    let mut tampered = p1_active.clone();
    tampered.bundle_digest = d("mt22-tampered-bundle-digest");
    assert!(
        ReleaseStore::verify_release_content_witness(&admin_ctx, &store, &tampered)
            .await
            .is_err(),
        "tampered release must fail verify_release_content_witness"
    );
    store
        .verify_audit(&admin_ctx)
        .await
        .expect("store.verify_audit on migrated real fixture");
    let p1_pointer: PersistentProfilePointer = {
        let mut session = store.session().await.expect("pointer session");
        session
            .need(
                &admin_ctx,
                "pointer",
                &format!("profile-pointer-{PHASE1_PROFILE_ID}"),
            )
            .await
            .expect("load phase1 profile pointer")
    };
    assert_eq!(
        p1_pointer.active_release_id.as_deref(),
        Some(p1_active.id.as_str())
    );
    store.close().await;
    world.sync_db_owner();

    p1_pointer
}

async fn phase3_old_build_refusal(
    world: &mut World,
    meta: &PrincipalsMeta,
    old_host: &RegisteredFormalHost,
    old_principals: &RegisteredPrincipalSet,
    ws_old: &Path,
) -> Vec<u8> {
    let python_bin = world.python_bin.clone();
    let db_path = world.db.clone();

    // =========================================================================
    // Phase 3: (3)(a) Old-build host registration authority window refusal
    // =========================================================================
    println!("== Phase 3: (3)(a) old-build authority window refusal with zero SQLite writes");
    let p1_prepare_key = PHASE1_PREPARE_KEY;
    let baseline_p1_prepare =
        Box::pin(run_phase1_prepare(&db_path, meta, old_host, p1_prepare_key)).await;
    let baseline_p1_prepare_str =
        String::from_utf8(baseline_p1_prepare.clone()).expect("prepare UTF-8");
    assert!(
        baseline_p1_prepare_str.contains("fixture candidate skill 3"),
        "expected fixture release 3 delivery on fixture-profile, got: {}",
        &baseline_p1_prepare_str[..baseline_p1_prepare_str.len().min(400)]
    );
    world.sync_db_owner();

    let snap_before_3a = sqlite_persistent_snapshot(&python_bin, &db_path);
    let p1_state_before_3a =
        pointer_and_releases_snapshot(&python_bin, &db_path, PHASE1_PROFILE_ID);

    // 3a-1: exact stored old_host + old_principals from the fixture DB.
    // 3a-2: same old_host with workspace pointed at our 0700 ws_old so UID,
    //       cwd, mode, and grader credential all match and ONLY grader_code_digest mismatches.
    let mut old_host_digest_only = old_host.clone();
    old_host_digest_only.grader_workspace = std::fs::canonicalize(ws_old)
        .expect("canonicalize ws_old")
        .to_string_lossy()
        .into_owned();
    for (case_label, candidate_old_host) in [
        ("verbatim-stored-old-host", old_host),
        (
            "matched-workspace-mismatched-binary-digest",
            &old_host_digest_only,
        ),
    ] {
        let sock = world.next_socket(case_label);
        let out = world
            .spawn_host_bin(
                old_host.grader_uid,
                old_host.grader_uid,
                ws_old,
                (
                    &old_host.grader_credential_environment_key,
                    fixture_secret("grader"),
                ),
                json!({
                    "operation": "authority",
                    "database": db_path,
                    "host": candidate_old_host,
                    "principals": old_principals,
                    "socket": sock,
                    "connections": 1,
                }),
            )
            .finish(REFUSAL_LIMIT);
        assert_eq!(
            out.status.code(),
            Some(2),
            "(3)(a) {case_label}: expected exit code 2, got {:?}; stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "(3)(a) {case_label}: stdout must be empty, got {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let err_json: Value = serde_json::from_slice(&out.stderr).unwrap_or_else(|err| {
            panic!(
                "(3)(a) {case_label}: stderr must be JSON: {err}; raw={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_eq!(
            err_json,
            json!({"status": "refused", "reason": "forbidden"}),
            "(3)(a) {case_label}: unexpected refusal JSON"
        );
        assert!(
            !sock.exists(),
            "(3)(a) {case_label}: refused authority must not bind socket"
        );
        assert_eq!(
            sqlite_persistent_snapshot(&python_bin, &db_path),
            snap_before_3a,
            "(3)(a) {case_label}: refused old-build authority must perform zero SQLite writes"
        );
        assert_eq!(
            pointer_and_releases_snapshot(&python_bin, &db_path, PHASE1_PROFILE_ID),
            p1_state_before_3a,
            "(3)(a) {case_label}: pointer/releases changed"
        );
    }
    let replay_p1_after_3a =
        Box::pin(run_phase1_prepare(&db_path, meta, old_host, p1_prepare_key)).await;
    assert_eq!(
        replay_p1_after_3a, baseline_p1_prepare,
        "(3)(a): prepare replay bytes drifted after old-build refusal"
    );
    world.sync_db_owner();
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_3a,
        "(3)(a): prepare replay wrote to SQLite"
    );
    baseline_p1_prepare
}

#[allow(clippy::too_many_arguments)]
async fn phase4_backfill_and_phase1_append_refusal(
    world: &mut World,
    meta: &PrincipalsMeta,
    old_host: &RegisteredFormalHost,
    old_profile: &FrozenCompilerProfile,
    summary: &Phase1Summary,
    p1_pointer: &PersistentProfilePointer,
    current_host_bin_digest: &str,
    ws_p1_new: &Path,
    baseline_p1_prepare: &[u8],
) {
    let python_bin = world.python_bin.clone();
    let db_path = world.db.clone();
    let p1_superseded = &summary.p1_superseded;
    let p1_rolled_back = &summary.p1_rolled_back;
    let p1_active = &summary.p1_active;
    let p1_prepare_key = PHASE1_PREPARE_KEY;

    // =========================================================================
    // Phase 4: Backfill + (3)(c) pre-append + profile_append_unsupported on Phase-1 profile
    // =========================================================================
    println!("== Phase 4: projection backfill, (3)(c) pre-append, and profile_append_unsupported");
    let store = Store::open(&db_path)
        .await
        .expect("open store for backfill");
    evo_storage::projection::backfill_projections(&store)
        .await
        .expect("backfill_projections");
    assert!(
        evo_storage::projection::projections_complete(&store)
            .await
            .expect("projections_complete"),
        "projections must be complete after backfill"
    );
    store.close().await;
    world.sync_db_owner();

    let empty_caps = HostCapabilities {
        available: Default::default(),
        granted: Default::default(),
    };
    let p1_new_snapshot = SystemSnapshotV3 {
        schema_version: "rsia.system_snapshot.v3".into(),
        profile_id: PHASE1_PROFILE_ID.into(),
        host_id: SERVE_HOST.into(),
        host_version: SERVE_HOST_VERSION.into(),
        model_id: "fixture-model".into(),
        tools: vec![],
        tool_source: registered_chat_wire_v1_tool_source(),
        mandatory_context_digest: hash(MANDATORY_CONTEXT.as_bytes()),
    };
    let p1_new_bundle = VersionedBundle::build(
        meta,
        PHASE1_PROFILE_ID,
        old_profile.version + 1,
        "p1-new",
        "mt22-p1-new",
        current_host_bin_digest,
        ws_p1_new,
        &p1_new_snapshot,
        &empty_caps,
    );
    // Bootstrap new-build host via real formal_local_host Operator CLI.
    let boot_val = world.operate_cli_ok(
        &p1_new_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Bootstrap,
    );
    assert_eq!(boot_val["registered_host"], p1_new_bundle.host.id);

    // Pre-append (3)(c): Rollback and Activate on fixture-profile before any
    // new registration is appended must fail with registration_not_latest + zero writes.
    let snap_before_pre = sqlite_persistent_snapshot(&python_bin, &db_path);
    let p1_state_before_pre =
        pointer_and_releases_snapshot(&python_bin, &db_path, PHASE1_PROFILE_ID);
    let pre_commands = vec![
        (
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Rollback {
                profile_id: PHASE1_PROFILE_ID.into(),
                target_release_id: p1_superseded.id.clone(),
                expected_pointer_epoch: p1_pointer.epoch,
                environment_digest: old_profile.environment_digest.clone(),
            },
        ),
        (
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: p1_superseded.id.clone(),
                expected_pointer_epoch: p1_pointer.epoch,
            },
        ),
        (
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: p1_rolled_back.id.clone(),
                expected_pointer_epoch: p1_pointer.epoch,
            },
        ),
        (
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: p1_active.id.clone(),
                expected_pointer_epoch: p1_pointer.epoch,
            },
        ),
    ];
    let pre_responses = world.operate_raw(&p1_new_bundle, &pre_commands);
    for (idx, (raw, parsed)) in pre_responses.iter().enumerate() {
        assert_coded_state_conflict(
            raw,
            parsed,
            FormalStateConflictState::RegistrationNotLatest,
            "registration_not_latest",
            &format!("(3)(c) pre-append cmd#{idx}"),
        );
    }
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_pre,
        "(3)(c) pre-append refusals must perform zero SQLite writes"
    );
    assert_eq!(
        pointer_and_releases_snapshot(&python_bin, &db_path, PHASE1_PROFILE_ID),
        p1_state_before_pre
    );
    assert_eq!(
        Box::pin(run_phase1_prepare(&db_path, meta, old_host, p1_prepare_key)).await,
        baseline_p1_prepare,
        "(3)(c) pre-append: prepare replay bytes drifted"
    );
    world.sync_db_owner();

    // Register meter + provider on p1_new_bundle, then verify FreezeProfileComplete
    // in-place append on referenced unversioned fixture-profile refuses with
    // profile_append_unsupported and zero writes.
    world.operate_ok(
        &p1_new_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::RegisterMeter {
            meter: Box::new(p1_new_bundle.meter.clone()),
        },
    );
    world.operate_ok(
        &p1_new_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::RegisterProviderSource {
            provider: Box::new(p1_new_bundle.provider.clone()),
        },
    );
    let snap_before_append_refusal = sqlite_persistent_snapshot(&python_bin, &db_path);
    let (append_raw, append_parsed) = world
        .operate_raw(
            &p1_new_bundle,
            &[(
                meta.admin_uid,
                "admin",
                FormalOperatorCommand::FreezeProfileComplete {
                    profile: Box::new(p1_new_bundle.profile.clone()),
                },
            )],
        )
        .remove(0);
    assert_coded_state_conflict(
        &append_raw,
        &append_parsed,
        FormalStateConflictState::ProfileAppendUnsupported,
        "profile_append_unsupported",
        "in-place append on referenced Phase-1 fixture-profile",
    );
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_append_refusal,
        "profile_append_unsupported must perform zero SQLite writes"
    );
    assert_eq!(
        Box::pin(run_phase1_prepare(&db_path, meta, old_host, p1_prepare_key)).await,
        baseline_p1_prepare,
        "Phase-1 fixture-profile delivery must stay intact after profile_append_unsupported"
    );
    world.sync_db_owner();
}

async fn phase5_versioned_profile_lifecycle(
    world: &mut World,
    meta: &PrincipalsMeta,
    old_host: &RegisteredFormalHost,
    current_host_bin_digest: &str,
    ws_v1: &Path,
    ws_v2: &Path,
    baseline_p1_prepare: &[u8],
) {
    let python_bin = world.python_bin.clone();
    let db_path = world.db.clone();
    let admin_ctx = meta.ctx(Role::Admin, &meta.admin_actor);
    let empty_caps = HostCapabilities {
        available: Default::default(),
        granted: Default::default(),
    };
    let p1_prepare_key = PHASE1_PREPARE_KEY;

    // =========================================================================
    // Phase 5: New versioned profile_id (v1 -> v2) in the SAME migrated DB
    // =========================================================================
    println!("== Phase 5: versioned profile lifecycle (v1 -> v2) and (3)(c) outcomes");
    let source_id = "mt22-dev-source-1";
    let source_body = format!("trusted development body for {source_id}");
    let source_auth = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: source_id.into(),
            body: source_body.as_bytes().to_vec(),
            parent_family: "mt22-dev-family".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: source_id.into(),
            parent_family: "mt22-dev-family".into(),
            source_digest: hash(source_body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: source_body.clone(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: source_body.len(),
    };
    let (watermark, source_digest) = {
        let store = Store::open(&db_path).await.expect("open store for trace");
        let host_ctx = meta.ctx(Role::Host, &meta.host_actor);
        store_trace_authority(&store, &host_ctx, &source_auth)
            .await
            .expect("store_trace_authority");
        let mut session = store.session().await.expect("watermark session");
        let (wm_seq, _) = session
            .watermark(&admin_ctx)
            .await
            .expect("read watermark")
            .expect("migrated fixture must have revoke_watermark");
        let wm = u64::try_from(wm_seq).expect("non-negative watermark");
        assert!(wm >= 1, "expected fixture watermark >= 1, got {wm}");
        drop(session);
        store.close().await;
        (wm, source_auth.trace.source_digest.clone())
    };
    world.sync_db_owner();

    let versioned_snapshot = SystemSnapshotV3 {
        schema_version: "rsia.system_snapshot.v3".into(),
        profile_id: VERSIONED_PROFILE_ID.into(),
        host_id: SERVE_HOST.into(),
        host_version: SERVE_HOST_VERSION.into(),
        model_id: "fixture-model".into(),
        tools: vec![],
        tool_source: registered_chat_wire_v1_tool_source(),
        mandatory_context_digest: hash(MANDATORY_CONTEXT.as_bytes()),
    };
    let v1_bundle = VersionedBundle::build(
        meta,
        VERSIONED_PROFILE_ID,
        1,
        "ver-v1",
        "mt22-ver-v1",
        current_host_bin_digest,
        ws_v1,
        &versioned_snapshot,
        &empty_caps,
    );
    for cmd in [
        FormalOperatorCommand::Bootstrap,
        FormalOperatorCommand::RegisterMeter {
            meter: Box::new(v1_bundle.meter.clone()),
        },
        FormalOperatorCommand::RegisterProviderSource {
            provider: Box::new(v1_bundle.provider.clone()),
        },
        FormalOperatorCommand::FreezeProfileComplete {
            profile: Box::new(v1_bundle.profile.clone()),
        },
        FormalOperatorCommand::EmptyRoot {
            root: Box::new(v1_bundle.root.clone()),
        },
    ] {
        world.operate_ok(&v1_bundle, meta.admin_uid, "admin", cmd);
    }

    // Verify FormalRegistrationVersion v1 exists with no predecessor.
    let ver_v1_id = FormalRegistrationVersion::compute_id(&meta.namespace, VERSIONED_PROFILE_ID, 1)
        .expect("ver v1 id");
    let ver_v1: FormalRegistrationVersion = {
        let store = Store::open(&db_path)
            .await
            .expect("open store for regver v1");
        let mut session = store.session().await.expect("regver v1 session");
        let rec: FormalRegistrationVersion = session
            .need(&admin_ctx, "artifact", &ver_v1_id)
            .await
            .expect("load FormalRegistrationVersion v1");
        drop(session);
        store.close().await;
        rec
    };
    world.sync_db_owner();
    assert_eq!(ver_v1.version, 1);
    assert_eq!(ver_v1.previous_version_digest, None);
    assert_eq!(ver_v1.profile_registration_id, v1_bundle.profile.id);
    assert_eq!(ver_v1.host_registration_id, v1_bundle.host.id);

    // Produce 4 real releases under v1:
    //   v_rel1: Superseded, v_rel2: RolledBack, v_rel3: Active, v_rel4: Canary (never activated).
    let mut baseline = None;
    let v_rel1 = Box::pin(run_versioned_candidate_cycle(
        world,
        meta,
        &v1_bundle,
        1,
        watermark,
        source_id,
        &source_digest,
        true,
        &mut baseline,
    ))
    .await;
    assert_eq!(v_rel1.pointer_epoch_after, Some(1));

    let v_rel2 = Box::pin(run_versioned_candidate_cycle(
        world,
        meta,
        &v1_bundle,
        2,
        watermark,
        source_id,
        &source_digest,
        true,
        &mut baseline,
    ))
    .await;
    assert_eq!(v_rel2.pointer_epoch_after, Some(2));

    // Roll back to v_rel1 under v1 so v_rel2 becomes RolledBack.
    world.operate_ok(
        &v1_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Rollback {
            profile_id: VERSIONED_PROFILE_ID.into(),
            target_release_id: v_rel1.release.id.clone(),
            expected_pointer_epoch: 2,
            environment_digest: v1_bundle.profile.environment_digest.clone(),
        },
    );

    // Activate v_rel3 so v_rel1 becomes Superseded and v_rel3 is Active (epoch 4).
    let v_rel3 = Box::pin(run_versioned_candidate_cycle(
        world,
        meta,
        &v1_bundle,
        3,
        watermark,
        source_id,
        &source_digest,
        true,
        &mut baseline,
    ))
    .await;
    assert_eq!(v_rel3.pointer_epoch_after, Some(4));

    // Leave v_rel4 in Canary (never activated).
    let v_rel4 = Box::pin(run_versioned_candidate_cycle(
        world,
        meta,
        &v1_bundle,
        4,
        watermark,
        source_id,
        &source_digest,
        false,
        &mut baseline,
    ))
    .await;
    assert_eq!(v_rel4.release.state, PersistentReleaseState::Canary);

    // Confirm exact v1 release states and delivery of v_rel3 before upgrading to v2.
    {
        let store = Store::open(&db_path)
            .await
            .expect("open store for v1 state check");
        let mut session = store.session().await.expect("v1 state session");
        let states = [
            (&v_rel1.release.id, PersistentReleaseState::Superseded),
            (&v_rel2.release.id, PersistentReleaseState::RolledBack),
            (&v_rel3.release.id, PersistentReleaseState::Active),
            (&v_rel4.release.id, PersistentReleaseState::Canary),
        ];
        for (rel_id, expected_state) in states {
            let rec: PersistentRelease = session
                .need(&admin_ctx, "release", rel_id)
                .await
                .expect("load release");
            assert_eq!(
                rec.state, expected_state,
                "unexpected v1 state for {rel_id}"
            );
        }
        drop(session);
        store.close().await;
    }
    let pre_v2_prepare = Box::pin(run_versioned_prepare_complete(
        &db_path,
        meta,
        &versioned_snapshot,
        &empty_caps,
        "mt22-ver-prepare-r3",
    ))
    .await;
    assert!(
        String::from_utf8_lossy(&pre_v2_prepare).contains("mt22 versioned skill 3"),
        "expected v_rel3 delivery before v2 upgrade"
    );
    world.sync_db_owner();

    // Upgrade mt22-versioned-profile from v1 to v2 on a distinct host_v2.
    let v2_bundle = VersionedBundle::build(
        meta,
        VERSIONED_PROFILE_ID,
        2,
        "ver-v2",
        "mt22-ver-v2",
        current_host_bin_digest,
        ws_v2,
        &versioned_snapshot,
        &empty_caps,
    );
    assert_eq!(
        v2_bundle.profile.environment_digest,
        v1_bundle.profile.environment_digest
    );
    world.operate_ok(
        &v2_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Bootstrap,
    );

    // Pre-append check on v2 host before FreezeProfileComplete(v2): registration_not_latest + zero writes.
    let snap_before_v2_pre = sqlite_persistent_snapshot(&python_bin, &db_path);
    let (v2_pre_raw, v2_pre_parsed) = world
        .operate_raw(
            &v2_bundle,
            &[(
                meta.admin_uid,
                "admin",
                FormalOperatorCommand::Rollback {
                    profile_id: VERSIONED_PROFILE_ID.into(),
                    target_release_id: v_rel1.release.id.clone(),
                    expected_pointer_epoch: 4,
                    environment_digest: v2_bundle.profile.environment_digest.clone(),
                },
            )],
        )
        .remove(0);
    assert_coded_state_conflict(
        &v2_pre_raw,
        &v2_pre_parsed,
        FormalStateConflictState::RegistrationNotLatest,
        "registration_not_latest",
        "v2 host Rollback before FreezeProfileComplete(v2)",
    );
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_v2_pre
    );

    // Complete v2 registration append.
    for cmd in [
        FormalOperatorCommand::RegisterMeter {
            meter: Box::new(v2_bundle.meter.clone()),
        },
        FormalOperatorCommand::RegisterProviderSource {
            provider: Box::new(v2_bundle.provider.clone()),
        },
        FormalOperatorCommand::FreezeProfileComplete {
            profile: Box::new(v2_bundle.profile.clone()),
        },
        FormalOperatorCommand::EmptyRoot {
            root: Box::new(v2_bundle.root.clone()),
        },
    ] {
        world.operate_ok(&v2_bundle, meta.admin_uid, "admin", cmd);
    }

    let ver_v2_id = FormalRegistrationVersion::compute_id(&meta.namespace, VERSIONED_PROFILE_ID, 2)
        .expect("ver v2 id");
    let ver_v2: FormalRegistrationVersion = {
        let store = Store::open(&db_path)
            .await
            .expect("open store for regver v2");
        let mut session = store.session().await.expect("regver v2 session");
        let rec: FormalRegistrationVersion = session
            .need(&admin_ctx, "artifact", &ver_v2_id)
            .await
            .expect("load FormalRegistrationVersion v2");
        drop(session);
        store.close().await;
        rec
    };
    world.sync_db_owner();
    assert_eq!(ver_v2.version, 2);
    assert_eq!(
        ver_v2.previous_version_digest.as_deref(),
        Some(fingerprint(&ver_v1).expect("ver v1 fingerprint").as_str())
    );
    assert_eq!(ver_v2.profile_registration_id, v2_bundle.profile.id);
    assert_eq!(ver_v2.host_registration_id, v2_bundle.host.id);

    // Stale v1 host after v2 is frozen must refuse with registration_not_latest + zero writes.
    let snap_before_stale_v1 = sqlite_persistent_snapshot(&python_bin, &db_path);
    let stale_v1_responses = world.operate_raw(
        &v1_bundle,
        &[
            (
                meta.admin_uid,
                "admin",
                FormalOperatorCommand::Rollback {
                    profile_id: VERSIONED_PROFILE_ID.into(),
                    target_release_id: v_rel1.release.id.clone(),
                    expected_pointer_epoch: 4,
                    environment_digest: v1_bundle.profile.environment_digest.clone(),
                },
            ),
            (
                meta.admin_uid,
                "admin",
                FormalOperatorCommand::Activate {
                    release_id: v_rel4.release.id.clone(),
                    expected_pointer_epoch: 4,
                },
            ),
        ],
    );
    for (idx, (raw, parsed)) in stale_v1_responses.iter().enumerate() {
        assert_coded_state_conflict(
            raw,
            parsed,
            FormalStateConflictState::RegistrationNotLatest,
            "registration_not_latest",
            &format!("stale v1 host after v2 append cmd#{idx}"),
        );
    }
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_stale_v1
    );

    // (3)(c) Outcome 1: Rollback to Superseded (v_rel1) under v2 succeeds,
    // preserves v1 candidate pinning, and delivers v_rel1 via prepare_complete.
    let pinned_before = read_candidate_pinned_profile_id(
        &python_bin,
        &db_path,
        &v_rel1.candidate_id,
        &v_rel1.bundle_digest,
    );
    assert_eq!(pinned_before, v1_bundle.profile.id);
    let rolled_back_val = world.operate_cli_ok(
        &v2_bundle,
        meta.admin_uid,
        "admin",
        FormalOperatorCommand::Rollback {
            profile_id: VERSIONED_PROFILE_ID.into(),
            target_release_id: v_rel1.release.id.clone(),
            expected_pointer_epoch: 4,
            environment_digest: v2_bundle.profile.environment_digest.clone(),
        },
    );
    let rolled_back_rel: PersistentRelease =
        serde_json::from_value(rolled_back_val).expect("parse rolled back release");
    assert_eq!(rolled_back_rel.id, v_rel1.release.id);
    assert_eq!(rolled_back_rel.state, PersistentReleaseState::Active);

    let pinned_after = read_candidate_pinned_profile_id(
        &python_bin,
        &db_path,
        &v_rel1.candidate_id,
        &v_rel1.bundle_digest,
    );
    assert_eq!(
        pinned_after, v1_bundle.profile.id,
        "(3)(c) outcome 1: rollback must preserve v_rel1 candidate pinned v1 registration"
    );
    {
        let store = Store::open(&db_path)
            .await
            .expect("open store after v2 rollback");
        let mut session = store.session().await.expect("post-rollback session");
        let ptr: PersistentProfilePointer = session
            .need(
                &admin_ctx,
                "pointer",
                &format!("profile-pointer-{VERSIONED_PROFILE_ID}"),
            )
            .await
            .expect("load versioned pointer");
        assert_eq!(ptr.epoch, 5);
        assert_eq!(
            ptr.active_release_id.as_deref(),
            Some(v_rel1.release.id.as_str())
        );
        let rel3_after: PersistentRelease = session
            .need(&admin_ctx, "release", &v_rel3.release.id)
            .await
            .expect("load v_rel3 after rollback");
        assert_eq!(rel3_after.state, PersistentReleaseState::RolledBack);
        drop(session);
        store.close().await;
    }
    let v2_prepare_key = "mt22-ver-prepare-after-v2-rollback-r1";
    let baseline_v2_r1_prepare = Box::pin(run_versioned_prepare_complete(
        &db_path,
        meta,
        &versioned_snapshot,
        &empty_caps,
        v2_prepare_key,
    ))
    .await;
    assert!(
        String::from_utf8_lossy(&baseline_v2_r1_prepare).contains("mt22 versioned skill 1"),
        "(3)(c) outcome 1: prepare_complete must deliver rolled-back v_rel1"
    );
    world.sync_db_owner();

    // (3)(c) Outcome 2: Activate on ANY v1-pinned release under v2 (Canary,
    // Active, and RolledBack) returns formal_state_conflict / registration_stale
    // with zero SQLite writes.
    let snap_before_out2 = sqlite_persistent_snapshot(&python_bin, &db_path);
    let ver_state_before_out2 =
        pointer_and_releases_snapshot(&python_bin, &db_path, VERSIONED_PROFILE_ID);
    let activate_cmds: Vec<(u32, &str, FormalOperatorCommand)> = [
        (&v_rel4.release.id, "canary-v_rel4"),
        (&v_rel1.release.id, "active-v_rel1"),
        (&v_rel2.release.id, "rolled_back-v_rel2"),
        (&v_rel3.release.id, "rolled_back-v_rel3"),
    ]
    .iter()
    .map(|(rel_id, _)| {
        (
            meta.admin_uid,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: (*rel_id).clone(),
                expected_pointer_epoch: 5,
            },
        )
    })
    .collect();
    let out2_responses = world.operate_raw(&v2_bundle, &activate_cmds);
    for (idx, (raw, parsed)) in out2_responses.iter().enumerate() {
        assert_coded_state_conflict(
            raw,
            parsed,
            FormalStateConflictState::RegistrationStale,
            "registration_stale",
            &format!("(3)(c) outcome 2 Activate cmd#{idx}"),
        );
    }
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_out2,
        "(3)(c) outcome 2: Activate refusals must perform zero SQLite writes"
    );
    assert_eq!(
        pointer_and_releases_snapshot(&python_bin, &db_path, VERSIONED_PROFILE_ID),
        ver_state_before_out2
    );
    assert_eq!(
        Box::pin(run_versioned_prepare_complete(
            &db_path,
            meta,
            &versioned_snapshot,
            &empty_caps,
            v2_prepare_key,
        ))
        .await,
        baseline_v2_r1_prepare,
        "(3)(c) outcome 2: prepare_complete replay bytes drifted"
    );
    world.sync_db_owner();

    // (3)(c) Outcome 3: Rollback targeting RolledBack (v_rel2, v_rel3) or
    // never-activated Canary (v_rel4) under v2 fails by state (Error::Conflict,
    // bare socket refusal, NOT registration_stale) with zero SQLite writes.
    let snap_before_out3 = sqlite_persistent_snapshot(&python_bin, &db_path);
    let ver_state_before_out3 =
        pointer_and_releases_snapshot(&python_bin, &db_path, VERSIONED_PROFILE_ID);
    let non_superseded_targets = [
        (&v_rel2.release.id, "rolled_back-v_rel2"),
        (&v_rel3.release.id, "rolled_back-v_rel3"),
        (&v_rel4.release.id, "canary-v_rel4"),
    ];
    let rollback_cmds: Vec<(u32, &str, FormalOperatorCommand)> = non_superseded_targets
        .iter()
        .map(|(rel_id, _)| {
            (
                meta.admin_uid,
                "admin",
                FormalOperatorCommand::Rollback {
                    profile_id: VERSIONED_PROFILE_ID.into(),
                    target_release_id: (*rel_id).clone(),
                    expected_pointer_epoch: 5,
                    environment_digest: v2_bundle.profile.environment_digest.clone(),
                },
            )
        })
        .collect();
    let out3_responses = world.operate_raw(&v2_bundle, &rollback_cmds);
    for ((rel_id, label), (raw, parsed)) in non_superseded_targets.iter().zip(out3_responses.iter())
    {
        let decoded = decode_formal_operator_response_typed(raw);
        assert_eq!(
            decoded,
            Err(DecodedOperatorError::BareRefused),
            "(3)(c) outcome 3 ({label} {rel_id}): expected state-level bare refusal, not registration_stale; raw={parsed}"
        );
        assert_eq!(
            *parsed,
            json!({"status": "refused"}),
            "(3)(c) outcome 3 ({label} {rel_id}): unexpected wire JSON"
        );
    }
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_out3,
        "(3)(c) outcome 3: Rollback state refusals must perform zero SQLite writes"
    );
    assert_eq!(
        pointer_and_releases_snapshot(&python_bin, &db_path, VERSIONED_PROFILE_ID),
        ver_state_before_out3
    );

    // Confirm underlying public ReleaseStore::rollback returns Error::Conflict with zero writes.
    let store = Store::open(&db_path)
        .await
        .expect("open store for conflict check");
    for (rel_id, label) in non_superseded_targets {
        let err = ReleaseStore::rollback(
            &admin_ctx,
            &store,
            VERSIONED_PROFILE_ID,
            rel_id,
            5,
            &v2_bundle.profile.environment_digest,
        )
        .await
        .expect_err("non-Superseded rollback must fail");
        assert!(
            matches!(err, Error::Conflict(_)),
            "(3)(c) outcome 3 ({label} {rel_id}): expected Error::Conflict, got {err:?}"
        );
    }
    store.close().await;
    world.sync_db_owner();
    assert_eq!(
        sqlite_persistent_snapshot(&python_bin, &db_path),
        snap_before_out3,
        "(3)(c) outcome 3: direct ReleaseStore::rollback conflict check wrote to SQLite"
    );
    assert_eq!(
        Box::pin(run_versioned_prepare_complete(
            &db_path,
            meta,
            &versioned_snapshot,
            &empty_caps,
            v2_prepare_key,
        ))
        .await,
        baseline_v2_r1_prepare,
        "(3)(c) outcome 3: prepare_complete replay bytes drifted"
    );

    // Final cross-check: Phase-1 fixture-profile delivery remains untouched too.
    assert_eq!(
        Box::pin(run_phase1_prepare(&db_path, meta, old_host, p1_prepare_key)).await,
        baseline_p1_prepare,
        "Phase-1 fixture-profile delivery must remain byte-identical at end of test"
    );
}
