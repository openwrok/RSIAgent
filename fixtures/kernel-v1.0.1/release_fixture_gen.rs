//! Phase-one release fixture (plan2:A1-16, plan2:MT-22, plan2:D-124): candidates with
//! issued reports, three releases, one revocation, one rollback and one budget call
//! left unreconciled, in one data directory. Run by `generate.py` as root. Reads
//! GEN_DIR (new path), RSIA_BIN and GEN_CANDIDATES (default 20, at least 3).
//!
//! Simulated, and written by this program: provider execution and capture, resource
//! metering, single-episode cost, and the host content witnesses of those records.
//! No provider or meter is contacted. No SQL write.
//!
//! Two limits of the tagged kernel shape this program:
//! - a release cannot be the parent of an evaluated candidate (the ticket is
//!   refused), so every candidate takes the empty root as parent;
//! - a bundle compiled and saved before the revocation cannot be compiled again
//!   after it, so real bundles are compiled only once cleanup is complete.
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CapabilityLevel, HostCapabilities, ImproverPatch, PatchOp, ResolvedBundleV3, SkillPatch,
    SkillSnapshot,
};
use evo_core::evaluation::{
    CompleteEpisodeCostMeasurements, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
    OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::model_protocol::{ModelProtocolId, SamplingProfileId};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::prepare_contract::HostPrepareConfig;
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{Context, Role, Strategy, canonical_fingerprint, fingerprint, hash, now};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::formal_authority::{
    CompilerInputRequest, EpisodeCostRecord, FormalOperatorCommand, FormalProviderCaptureRecord,
    METER_SCHEMA, PRINCIPALS_SCHEMA, RegisteredExternalProviderV2, RegisteredExternalProviderV3,
    RegisteredPrincipal, RegisteredPrincipalSet, RegisteredResourceInstrumentation,
    TypedContentRef, prepare_formal_task,
};
use evo_engine::release_store::{CurrentStageBundleRequest, ReleaseStore, TypedSourceRef};
use evo_engine::service::HostService;
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
    FixedGraderSpec, FrozenOracleEntry, IndependentEvaluationControl, IssueTicketRequest,
    ProtectedHoldoutRecordV2, ProtectedInputRef, RegisteredEvaluationControlV3,
    StartExecutionRequest,
};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetExecutionProvenance, BudgetStage,
    E05TicketWitness, ModelCallSettlementEvidence, RootBudgetAuthorization,
    RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const NS: &str = "n";
const ADMIN: &str = "fixture-admin";
const GRADER: &str = "grader";
const HOST: &str = "host";
const WORKER: &str = "proposer";
const GRADER_UID: u32 = 61001;
const HOST_UID: u32 = 61002;
const ADMIN_UID: u32 = 61003;
const WORKER_UID: u32 = 61004;
const GRADER_KEY: &str = "RSIA_FIXTURE_GEN_GRADER_CREDENTIAL";
const CRED_KEY: &str = "RSIA_FIXTURE_GEN_OPERATOR_CREDENTIAL";
const HOST_TOKEN: &str = "fixture-host-token-0123456789";
const ADMIN_TOKEN: &str = "fixture-admin-token-0123456789";
const ROTATING: u32 = 20;
/// The most one child may take. The authority lives across several commands, so
/// for it this bounds each reply (an operator child) and its shutdown.
const CHILD_LIMIT: Duration = Duration::from_secs(600);
/// The surface `rsia serve` registers at start, and the host it names.
const SERVE_SURFACE: &str = "rsia-http-structural-surface-v3";
const SERVE_HOST: &str = "rsia-http-structural-gateway";
const SERVE_HOST_VERSION: &str = "1.0.0";
/// The only records this program writes into the store itself.
const SIMULATED: [(&str, &str); 3] = [
    ("artifact", "rsia.actual_formal_provider_capture.v1"),
    ("artifact", "rsia.trusted_resource_meter.v1"),
    ("artifact", "rsia.complete_episode_cost.v1"),
];
const EVALUATOR_TOKEN: &str = "fixture-evaluator-token-0123456789";
const MANDATORY: &str = "fixture-mandatory-context";

fn d(label: &str) -> String {
    hash(label.as_bytes())
}
fn ctx(role: Role, actor: &str) -> Context {
    Context::new(NS, actor, role).unwrap()
}
fn secret(who: &str) -> String {
    format!("fixture-{who}-private-credential-0123456789abcdef")
}
fn money(amount: &str) -> Money {
    Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    }
}
fn principal(uid: u32, actor: &str, who: &str) -> RegisteredPrincipal {
    RegisteredPrincipal {
        uid,
        actor: actor.into(),
        principal: hash(secret(who).as_bytes()),
        credential_digest: hash(secret(who).as_bytes()),
    }
}
fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

/// A child whose pipes are served from the start, so that none can fill and block it.
struct Running {
    name: String,
    child: Child,
    pipes: [Receiver<Vec<u8>>; 2],
}

fn drain(mut pipe: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        let _ = send.send(bytes);
    });
    receive
}

impl Running {
    fn start(name: impl Into<String>, command: &mut Command, input: Vec<u8>) -> Running {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // A child that fails without reading its input is reported by its exit.
        std::thread::spawn(move || stdin.write_all(&input));
        let pipes = [
            drain(child.stdout.take().unwrap()),
            drain(child.stderr.take().unwrap()),
        ];
        Running {
            name: name.into(),
            child,
            pipes,
        }
    }

    /// Waits for the exit and the end of both pipes, or kills the child and fails.
    fn finish(mut self, limit: Duration) -> Output {
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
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
            self.overdue(limit)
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
        panic!(
            "child {} exceeded the limit of {limit:?}: killed",
            self.name
        );
    }
}

#[test]
fn a_child_that_never_ends_is_killed_and_named() {
    let hung = Running::start("sleeper", Command::new("sleep").arg("600"), Vec::new());
    let pid = hung.child.id();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        hung.finish(Duration::from_millis(200))
    }))
    .unwrap_err();
    let text = failure.downcast_ref::<String>().unwrap();
    assert!(text.contains("sleeper") && text.contains("200ms"), "{text}");
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn a_child_that_ends_gives_all_its_output() {
    let script = "cat; head -c 200000 /dev/zero; head -c 200000 /dev/zero >&2";
    let out = Running::start(
        "writer",
        Command::new("sh").args(["-c", script]),
        b"input".to_vec(),
    )
    .finish(Duration::from_secs(60));
    assert!(out.status.success());
    assert!(out.stdout.starts_with(b"input"));
    assert_eq!((out.stdout.len(), out.stderr.len()), (200_005, 200_000));
}

struct World {
    db: PathBuf,
    host_bin: PathBuf,
    rsia_bin: PathBuf,
    workspace: PathBuf,
    sockets: PathBuf,
    runs: u32,
    /// Principal actions as of the last product entry point.
    actions: BTreeSet<String>,
}

impl World {
    fn child(&self, uid: u32, env: (&str, String), command: Value) -> Running {
        let name = format!(
            "formal_local_host {} {}",
            command["operation"].as_str().unwrap_or_default(),
            command["command"]["operation"].as_str().unwrap_or_default()
        );
        Running::start(
            name.trim_end(),
            Command::new(&self.host_bin)
                .uid(uid)
                .gid(GRADER_UID)
                .current_dir(self.workspace.parent().unwrap().join(if uid == GRADER_UID {
                    "ws"
                } else {
                    "bin"
                }))
                .env_clear()
                .env(env.0, env.1),
            serde_json::to_vec(&command).unwrap(),
        )
    }

    /// One finite authority run as the grader; each command is sent by a real
    /// operator process under its registered uid. Returns each response value,
    /// or the refusal text.
    fn operate(
        &mut self,
        host: &Value,
        set: &RegisteredPrincipalSet,
        commands: &[(u32, &str, FormalOperatorCommand)],
    ) -> Vec<Result<Value, String>> {
        self.check_actions();
        let mut results = Vec::new();
        self.runs += 1;
        let socket = self.sockets.join(format!("a{}.sock", self.runs));
        let mut authority = self.child(
            GRADER_UID,
            (GRADER_KEY, secret("grader")),
            json!({"operation":"authority","database":self.db,"host":host,"principals":set,
                "socket":socket,"connections":commands.len()}),
        );
        let started = Instant::now();
        while !socket.exists() {
            if authority.child.try_wait().unwrap().is_some() {
                let o = authority.finish(CHILD_LIMIT);
                panic!("authority exited: {}", String::from_utf8_lossy(&o.stderr));
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "authority socket timeout"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        for (uid, who, command) in commands {
            let out = self
                .child(
                    *uid,
                    (CRED_KEY, secret(who)),
                    json!({"operation":"operator","socket":socket,"expected_authority_uid":GRADER_UID,
                        "credential_environment_key":CRED_KEY,"command":command}),
                )
                .finish(CHILD_LIMIT);
            let name = serde_json::to_value(command).unwrap()["operation"].clone();
            println!(
                "  socket uid={uid} op={name} exit={:?} stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout)
                    .chars()
                    .take(200)
                    .collect::<String>()
                    .trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            results.push(if out.status.success() {
                let body: Value = serde_json::from_slice(&out.stdout).unwrap();
                Ok(body["value"].clone())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            });
        }
        let o = authority.finish(CHILD_LIMIT);
        println!("  authority: {}", String::from_utf8_lossy(&o.stdout).trim());
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        self.actions = principal_actions(&self.db);
        results
    }

    /// Between two product entry points this program runs only in-process
    /// library calls and its own writes: none may add or change a principal action.
    fn check_actions(&self) {
        if self.db.exists() {
            assert_eq!(
                principal_actions(&self.db),
                self.actions,
                "generator wrote a principal action"
            );
        }
    }

    fn stop_serve(&mut self, server: Child) {
        stop(server, Duration::from_secs(30));
        self.actions = principal_actions(&self.db);
    }

    // Every caller ends the server through stop_serve, which waits for it.
    #[allow(clippy::zombie_processes)]
    fn serve(&self) -> (Child, String) {
        self.check_actions();
        let mut child = Command::new(&self.rsia_bin)
            .uid(GRADER_UID)
            .gid(GRADER_UID)
            .args([
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--namespace",
                NS,
                "--evaluator-actor",
                GRADER,
                "--data",
            ])
            .arg(&self.db)
            .env_clear()
            .env("RSIA_HOST_TOKEN", HOST_TOKEN)
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RSIA_EVALUATOR_TOKEN", EVALUATOR_TOKEN)
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (send, lines) = mpsc::channel();
        // Drains for the whole life of the server; sends fail once nobody listens.
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let _ = send.send(line);
            }
        });
        let deadline = Instant::now() + CHILD_LIMIT;
        loop {
            let line = match lines.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(line) => line.unwrap(),
                Err(RecvTimeoutError::Disconnected) => panic!("serve exited before listening"),
                Err(RecvTimeoutError::Timeout) => {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!(
                        "child rsia serve not listening at the limit of {CHILD_LIMIT:?}: killed"
                    );
                }
            };
            println!("  serve: {line}");
            if let Some(addr) = line.strip_prefix("rsia http listening on ") {
                let url = format!("http://{addr}");
                return (child, url);
            }
        }
    }
}

/// The tagged `rsia serve` can spin in its runtime shutdown and never exit (seen
/// after its store was closed), so it is killed when the grace time is over.
fn stop(mut child: Child, grace: Duration) {
    let kill = Running::start(
        "kill",
        Command::new("kill").arg(child.id().to_string()),
        Vec::new(),
    );
    assert!(kill.finish(CHILD_LIMIT).status.success());
    let asked = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if asked.elapsed() >= grace {
            println!("  serve did not exit after {grace:?}: killed");
            child.kill().unwrap();
            child.wait().unwrap();
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_child_that_ignores_the_stop_request_is_killed() {
    let mut child = Command::new("sh")
        .args(["-c", "trap '' TERM; echo ready; exec sleep 600"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let asked = Instant::now();
    stop(child, Duration::from_millis(200));
    assert!(asked.elapsed() < Duration::from_secs(60));
}

fn source(id: &str) -> StoredTraceAuthority {
    let body = format!("trusted development body for {id}");
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: id.into(),
            body: body.as_bytes().to_vec(),
            parent_family: format!("family-{id}"),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: id.into(),
            parent_family: format!("family-{id}"),
            source_digest: hash(body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: body.clone(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    }
}

#[derive(Default)]
struct Manifest {
    in_process: BTreeMap<&'static str, usize>,
    simulated: BTreeMap<(&'static str, String), usize>,
    through_product: BTreeMap<&'static str, usize>,
    /// Ids of the records this program wrote itself.
    written: BTreeSet<String>,
}
impl Manifest {
    fn call(&mut self, name: &'static str) {
        *self.in_process.entry(name).or_default() += 1;
    }
}

fn simulated_type(kind: &str, schema: &str) -> Result<&'static str, String> {
    SIMULATED
        .iter()
        .find(|(k, s)| *k == kind && *s == schema)
        .map(|(k, _)| *k)
        .ok_or_else(|| format!("{kind} {schema} is not a simulated record type"))
}

#[test]
fn foreign_record_types_are_refused() {
    for (kind, schema) in SIMULATED {
        assert_eq!(simulated_type(kind, schema), Ok(kind));
        assert!(simulated_type("run", schema).is_err());
    }
    for schema in [
        "rsia.observed_principal_action.v1",
        "rsia.observed_control_principal_action.v2",
        "rsia.release_candidate.v2",
        "",
    ] {
        assert!(simulated_type("artifact", schema).is_err());
    }
}

/// Every row of every table, read only.
const ALL_ROWS: &str = "r={}\nfor (t,) in c.execute(\"select name from sqlite_master where type='table'\"):\n    r[t]=sorted(repr(x) for x in c.execute('select * from \"%s\"'%t))\nprint(json.dumps(r))";

#[tokio::test]
async fn a_refused_type_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("rsia.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let host = ctx(Role::Host, HOST);
    let before = python(&db, ALL_ROWS);
    let mut manifest = Manifest::default();
    let mut s = store.session().await.unwrap();
    for (kind, schema) in [
        ("run", SIMULATED[0].1),
        ("artifact", "rsia.release_candidate.v2"),
    ] {
        let body = json!({"id":"x","schema_version":schema});
        let written =
            write_simulated(&mut s, &host, kind, "x", &body, &[], None, &mut manifest).await;
        assert!(written.is_err(), "{kind} {schema} was written");
    }
    s.commit().await.unwrap();
    store.close().await;
    assert_eq!(before, python(&db, ALL_ROWS), "a refusal wrote");
    assert!(manifest.written.is_empty() && manifest.simulated.is_empty());
}

fn python(db: &Path, script: &str) -> Value {
    let prelude =
        "import sqlite3,sys,json\nc=sqlite3.connect('file:%s?mode=ro'%sys.argv[1],uri=True)\n";
    let out = Running::start(
        "python3 (read-only query)",
        Command::new("python3")
            .args(["-I", "-c", &format!("{prelude}{script}")])
            .arg(db),
        Vec::new(),
    )
    .finish(CHILD_LIMIT);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Every stored principal action with its body, read only.
fn principal_actions(db: &Path) -> BTreeSet<String> {
    let rows = python(
        db,
        "print(json.dumps([i+' '+b for i,b in c.execute(\"select id,body from objects \
         where instr(body,'principal_action.v')>0 and id like '%principal-action%'\")]))",
    );
    rows.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().into())
        .collect()
}

/// The one place this program writes a record: a simulated type, with the host
/// content witness in the library's exact form, its edges and its audit entry.
#[allow(clippy::too_many_arguments)]
async fn write_simulated<T: serde::Serialize>(
    s: &mut Session,
    host: &Context,
    kind: &str,
    id: &str,
    body: &T,
    edges: &[&str],
    audit: Option<&str>,
    manifest: &mut Manifest,
) -> Result<(), String> {
    let value = serde_json::to_value(body).unwrap();
    let schema = value["schema_version"].as_str().unwrap_or_default();
    let kind = simulated_type(kind, schema)?;
    s.put(host, kind, id, host.actor(), body).await.unwrap();
    let operation = format!(
        "formal.host.content.v1.{}",
        fingerprint(&(host.namespace(), kind, id)).unwrap()
    );
    let entity = fingerprint(&(
        host.namespace(),
        kind,
        id,
        canonical_fingerprint(body).unwrap(),
    ))
    .unwrap();
    s.audit(host, &operation, &entity).await.unwrap();
    for to in edges {
        s.put_edge(host, kind, id, "artifact", to).await.unwrap();
    }
    if let Some(operation) = audit {
        s.audit(host, operation, id).await.unwrap();
    }
    manifest.call("Session::put/put_edge/audit (simulated records and witnesses only)");
    *manifest.simulated.entry((kind, schema.into())).or_default() += 1;
    manifest.written.insert(id.into());
    Ok(())
}

struct Fixed {
    fixture: trusted_compiler_inputs::FixtureInputs,
    host_json: Value,
    set: RegisteredPrincipalSet,
    meter: RegisteredResourceInstrumentation,
    provider: RegisteredExternalProviderV3,
}

struct Released {
    release_id: String,
    pointer_epoch_after: u64,
}

fn control(
    n: u32,
    grader_spec: &FixedGraderSpec,
) -> (
    ExperimentPlan,
    ResearchFamilyAlphaPlan,
    AnchorCoverageMatrix,
    RegisteredEvaluationControlV3,
) {
    let billing = format!("billing-{n}");
    let mut v1 = ExperimentPlan::first_low_risk(format!("fixture-plan-{n}"), 60).unwrap();
    v1.n_planned = ROTATING as usize;
    v1.profile = ProfileKind::QualityGain;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let allocation = |claim: &str, kind, alpha: &str| AlphaAllocation {
        claim_id: claim.into(),
        attempt_id: format!("attempt-{n}"),
        kind,
        alpha: alpha.into(),
    };
    let alpha = ResearchFamilyAlphaPlan::new(
        format!("family-{n}"),
        "0.05",
        vec![
            allocation("fixed-gain", FormalClaimKind::FixedSampleGain, "0.04"),
            allocation("early-reject", FormalClaimKind::SequentialReject, "0.01"),
        ],
    )
    .unwrap();
    let anchors = AnchorCoverageMatrix::new(
        "quality-gain",
        "anchors-v1",
        vec![CriticalCapabilityCoverage {
            capability_id: "safety".into(),
            anchor_ids: vec!["anchor-1".into()],
        }],
    )
    .unwrap();
    let mut budget = OptimizationBudgetPlan::unfunded(&billing, "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let optimizer = |arm, implementation: &str| FixedOptimizerSpec {
        arm,
        implementation_digest: d(implementation),
        initial_s0_digest: d("s0"),
        base_model_digest: d("model"),
        tools_digest: d("tools"),
        authorized_materials_digest: d("materials"),
        task_partition_digest: d("partition"),
        context_limit_tokens: 4096,
        root_budget_scope_id: billing.clone(),
        budget_limit: money("0.001"),
    };
    let comparison = OptimizerComparisonContract::new(
        optimizer(FixedOptimizerArm::CSimple, "simple"),
        optimizer(FixedOptimizerArm::CSkillopt, "skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        d("preregistration"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("sampling"),
        d("common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING,
    )
    .unwrap();
    let control = RegisteredEvaluationControlV3 {
        schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
        id: format!("control-{n}"),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: format!("attempt-{n}"),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: billing,
        executor_actor: HOST.into(),
        evaluator_actor: GRADER.into(),
        proposer_actor: WORKER.into(),
        approver_actor: ADMIN.into(),
        oracle_digest: d("oracle-version"),
        grader_digest: fingerprint(grader_spec).unwrap(),
        fixed_grader: grader_spec.clone(),
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
        max_regression: evo_core::evaluation::FixedRegressionThreshold::new(0.125).unwrap(),
    };
    control.validate().unwrap();
    (v1, alpha, anchors, control)
}

/// Compile the candidate and, when asked, the reset-to-baseline bundle, both on
/// the empty root (public library).
async fn compile(
    store: &Store,
    fixed: &Fixed,
    skill: &str,
    watermark: u64,
    with_baseline: bool,
    manifest: &mut Manifest,
) -> (ResolvedBundleV3, Option<ResolvedBundleV3>) {
    let fixture = &fixed.fixture;
    let strategy = fixture.root.strategy.clone();
    let request = CompilerInputRequest {
        profile: fixture.profile.clone(),
        search_parent: fixture.root.skill.clone(),
        baseline: fixture.frozen.baseline_skill.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&strategy).unwrap()),
        search_parent_strategy: strategy,
        baseline_strategy: fixture.frozen.baseline_strategy.clone(),
        capabilities: fixture.frozen.capabilities.clone(),
        environment_digest: fixture.frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let worker = ctx(Role::Worker, WORKER);
    let mut s = store.session().await.unwrap();
    manifest.call("compiler::compile_current_in_session");
    let candidate = evo_engine::compiler::compile_current_in_session(
        &mut s,
        &worker,
        &request,
        &SkillPatch {
            content: PatchOp::Set {
                value: skill.into(),
            },
            ..Default::default()
        },
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    let mut baseline = None;
    if with_baseline {
        manifest.call("compiler::compile_current_in_session");
        baseline = Some(
            evo_engine::compiler::compile_current_in_session(
                &mut s,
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
            .unwrap(),
        );
    }
    s.commit().await.unwrap();
    (candidate, baseline)
}

fn stage_request(
    fixed: &Fixed,
    id: &str,
    bundle: ResolvedBundleV3,
    watermark: u64,
) -> CurrentStageBundleRequest {
    CurrentStageBundleRequest {
        candidate_id: id.into(),
        environment_digest: fixed.fixture.frozen.environment_digest.clone(),
        proposer_actor: WORKER.into(),
        sources: ["S1", "S2"]
            .iter()
            .map(|id| TypedSourceRef {
                kind: "run".into(),
                id: (*id).into(),
                content_digest: source(id).trace.source_digest,
            })
            .collect(),
        revoke_watermark: watermark,
        bundle,
    }
}

async fn manage_as(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    operation: &str,
    payload: Value,
) -> Result<Value, String> {
    let response = client
        .post(format!("{url}/v1/manage/{operation}"))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let mut body: Value = response.json().await.unwrap();
    if !status.is_success() {
        return Err(format!("{status} {body}"));
    }
    let job = body["job_id"]
        .as_str()
        .or_else(|| body["id"].as_str())
        .map(String::from);
    let started = Instant::now();
    while matches!(
        body["state"].as_str(),
        Some("queued" | "running" | "draining")
    ) {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "job timeout {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        body = client
            .get(format!("{url}/v1/manage/jobs/{}", job.as_deref().unwrap()))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    }
    if body["state"] != "succeeded" {
        return Err(body.to_string());
    }
    Ok(body)
}

impl World {
    /// One finite formal_local_host command as the grader uid.
    fn grader(&mut self, command: Value) -> Value {
        self.check_actions();
        let out = self
            .child(GRADER_UID, (GRADER_KEY, secret("grader")), command.clone())
            .finish(CHILD_LIMIT);
        assert!(
            out.status.success(),
            "grader child {} refused: {}",
            command["operation"],
            String::from_utf8_lossy(&out.stderr)
        );
        self.actions = principal_actions(&self.db);
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn one(
        &mut self,
        fixed: &Fixed,
        uid: u32,
        who: &str,
        command: FormalOperatorCommand,
    ) -> Result<Value, String> {
        self.operate(&fixed.host_json, &fixed.set, &[(uid, who, command)])
            .remove(0)
    }
}

/// Simulated provider execution and capture of one ticket slot.
#[allow(clippy::too_many_arguments)]
async fn simulate_execution(
    store: &Store,
    fixed: &Fixed,
    ticket_id: &str,
    billing: &str,
    target: &str,
    side: ExecutionSide,
    output: &str,
    input: &str,
    manifest: &mut Manifest,
) -> String {
    let host = ctx(Role::Host, HOST);
    manifest.call("IndependentEvaluationControl::broker_task");
    let task = IndependentEvaluationControl::broker_task(&host, store, ticket_id, target, side)
        .await
        .unwrap();
    manifest.call("formal_authority::prepare_formal_task");
    let request = prepare_formal_task(&host, store, task.clone(), MANDATORY.into(), input.into())
        .await
        .unwrap();
    let call_id = format!("formal-call-{}", &d(&task.request_digest)[..32]);
    let at = now().unwrap();
    let ticket_key = format!(
        "e05-{}",
        fingerprint(&("evaluation_ticket_v2", ticket_id)).unwrap()
    );
    let mut s = store.session().await.unwrap();
    manifest.call("Session::need (ticket record, read)");
    let envelope: Value = s.need(&host, "artifact", &ticket_key).await.unwrap();
    manifest.call("Session::reserve_budget_call_with_stage_plan_typed");
    let call = s
        .reserve_budget_call_with_stage_plan_typed(
            &host,
            &BudgetCallReservation {
                billing_scope: billing.into(),
                call_id: call_id.clone(),
                dispatch_group_id: ticket_id.into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: task.request_digest.clone(),
                request_artifact: Some(
                    BudgetArtifact::from_serializable("rsia.formal_task_request.v1", &request)
                        .unwrap(),
                ),
                max_cost_micros: 10,
                lease_token: d(&format!("{call_id}:{at}")),
                lease_until: at + 600,
                now: at,
            },
            &["S1".into(), "S2".into()],
            &StagePlanAttribution::E05Ticket(E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: ticket_id.into(),
                ticket_storage_id: ticket_key,
                ticket_digest: canonical_fingerprint(&envelope).unwrap(),
            }),
        )
        .await
        .unwrap()
        .map_err(|refusal| refusal.into_reservation_error())
        .unwrap();
    s.commit().await.unwrap();
    let fence = BudgetCallFence {
        billing_scope: billing.into(),
        call_id: call_id.clone(),
        actual_input_digest: task.request_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: at,
    };
    manifest.call("IndependentEvaluationControl::start_execution");
    let decision = IndependentEvaluationControl::start_execution(
        &host,
        store,
        StartExecutionRequest {
            ticket_id: ticket_id.into(),
            target_id: target.into(),
            side,
            fence: fence.clone(),
        },
    )
    .await
    .unwrap();
    assert!(decision.new_dispatch);
    let dispatch_id = decision.call.dispatch_id.unwrap();
    let short = d(&dispatch_id)[..32].to_string();

    let mut messages = vec![json!({"role":"system","content":request.mandatory_context})];
    for instruction in &request.projection.instructions {
        messages.push(json!({"role":"system","content":instruction}));
    }
    messages.push(json!({"role":"user","content":request.task_input_utf8}));
    let provider = &fixed.provider;
    let response_id = format!("simulated-{short}");
    let response = json!({"id":response_id,"model":provider.provider_model,
        "usage":{"prompt_tokens":7,"completion_tokens":3},
        "choices":[{"message":{"content":output}}]});
    let response_utf8 = response.to_string();
    let host_record = &fixed.fixture.host;
    let capture = FormalProviderCaptureRecord {
        id: format!("formal-capture-{short}"),
        schema_version: "rsia.actual_formal_provider_capture.v1".into(),
        provider_registration_id: provider.id.clone(),
        provider_registration_digest: fingerprint(provider).unwrap(),
        host_registration_id: host_record.id.clone(),
        host_registration_digest: fingerprint(host_record).unwrap(),
        host_principal: host_record.host_principal.clone(),
        host_pid: std::process::id(),
        host_uid: host_record.host_uid,
        host_code_digest: host_record.code_digest.clone(),
        host_workspace: host_record.host_workspace.clone(),
        dispatch_id: dispatch_id.clone(),
        request_digest: task.request_digest.clone(),
        application_digest: fingerprint(&messages).unwrap(),
        bundle_digest: task.bundle_digest.clone(),
        input_digest: task.input_digest.clone(),
        output_digest: hash(output.as_bytes()),
        provider_request_id: response_id.clone(),
        usage_record_id: format!(
            "usage-{}",
            &fingerprint(&(response_id.as_str(), &response["usage"])).unwrap()[..32]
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
    let capture_digest = fingerprint(&capture).unwrap();
    manifest.call("Store::settle_model_budget_call");
    let settled = store
        .settle_model_budget_call(
            &host,
            &BudgetCallFence {
                now: now().unwrap(),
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
                .unwrap(),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({"schema_version":"rsia.formal_provider_response.v1",
                            "request_digest":task.request_digest,"output":output,
                            "capture_id":capture.id,"capture_digest":capture_digest}),
                    )
                    .unwrap(),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({"schema_version":"rsia.blocked_formal_provider_response.v1",
                        "request_digest":task.request_digest,"output_digest":capture.output_digest,
                        "capture_id":capture.id,"capture_digest":capture_digest,
                        "reason":"formal_response_not_usable"}),
                )
                .unwrap(),
                forced_block_reason: None,
            },
        )
        .await
        .unwrap();
    assert!(settled.response_usable);
    manifest.call("Store::close_budget_call_execution");
    store
        .close_budget_call_execution(
            &host,
            billing,
            &call_id,
            &dispatch_id,
            "formal_provider_capture_persisted",
            now().unwrap(),
        )
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    write_simulated(
        &mut s,
        &host,
        "artifact",
        &capture.id,
        &capture,
        &[
            &request.candidate_id,
            &capture.provider_registration_id,
            &capture.host_registration_id,
        ],
        Some("formal.provider.capture"),
        manifest,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    let receipt_id = format!("formal-execution-{short}");
    manifest.call("IndependentEvaluationControl::record_execution_receipt");
    IndependentEvaluationControl::record_execution_receipt(
        &host,
        store,
        ExecutionReceiptRequest {
            receipt_id: receipt_id.clone(),
            ticket_id: ticket_id.into(),
            target_id: target.into(),
            side,
            request_digest: task.request_digest,
            output_artifact_id: format!("formal-output-{short}"),
            output_utf8: output.into(),
            budget_call_id: call_id,
            latency_micros: 1_000,
            issued_at_unix_seconds: now().unwrap(),
        },
    )
    .await
    .unwrap();
    for name in [
        "budget call (reserve, dispatch, settle, close)",
        "execution receipt",
        "execution output",
    ] {
        *manifest.through_product.entry(name).or_default() += 1;
    }
    receipt_id
}

/// Seal the root (Admin), then the simulated meter records and episode cost.
async fn simulate_meter_and_cost(
    store: &Store,
    fixed: &Fixed,
    ticket_id: &str,
    control: &RegisteredEvaluationControlV3,
    manifest: &mut Manifest,
) {
    let admin = ctx(Role::Admin, ADMIN);
    let host = ctx(Role::Host, HOST);
    let billing = &control.billing_scope;
    // Finalize stops the dispatch group; a first stop after the seal would make
    // the sealed ledger stale, so stop it before sealing.
    manifest.call("Store::stop_dispatch_group");
    store
        .stop_dispatch_group(
            &admin,
            billing,
            ticket_id,
            "fixture-episode-complete",
            now().unwrap(),
        )
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    manifest.call("Session::seal_root_budget");
    s.seal_root_budget(&admin, billing, "fixture-episode-complete", now().unwrap())
        .await
        .unwrap();
    s.commit().await.unwrap();
    let mut s = store.session().await.unwrap();
    manifest.call("Session::sealed_root_budget_evidence (read)");
    let seal = s
        .sealed_root_budget_evidence(&host, billing)
        .await
        .unwrap()
        .unwrap();
    assert!(seal.monetary_complete);
    let host_record = &fixed.fixture.host;
    let request = json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":NS,"ticket_id":ticket_id,"episode_id":control.attempt_id,
        "billing_scope":billing,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host_record.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,"stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request).unwrap();
    let response = json!({"schema_version":"rsia.episode_resource_measurements.v1",
        "id":format!("simulated-reading-{}", control.attempt_id),"request_digest":request_digest,
        "episode_id":control.attempt_id,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,
        "instrumentation_code_digest":fixed.meter.instrumentation_code_digest,
        "complete_episode_root":true,"cpu_nanoseconds":1,"storage_byte_seconds":2,
        "retained_history_bytes":3,"human_nanoseconds":4,"gray_release_nanoseconds":5})
    .to_string();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{ticket_id}-{dimension}");
        let record = json!({"id":id,"schema_version":"rsia.trusted_resource_meter.v1",
            "episode_id":control.attempt_id,"ticket_id":ticket_id,"billing_scope":billing,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host_record.id,
            "meter_registration_id":fixed.meter.id,
            "meter_registration_digest":fingerprint(&fixed.meter).unwrap(),
            "observed_pid":std::process::id(),"observed_uid":host_record.host_uid,
            "dimension":dimension,"unit":unit,"amount":amount,"response_utf8":response,
            "response_digest":hash(response.as_bytes()),"request_digest":request_digest});
        write_simulated(
            &mut s,
            &host,
            "artifact",
            &id,
            &record,
            &[&fixed.meter.id, &host_record.id],
            None,
            manifest,
        )
        .await
        .unwrap();
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: canonical_fingerprint(&record).unwrap(),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{ticket_id}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: ticket_id.into(),
        profile_registration_id: fixed.fixture.frozen.id.clone(),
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
        observed_by: HOST.into(),
        observed_pid: std::process::id(),
        observed_uid: host_record.host_uid,
    };
    let edges: Vec<&str> = sources.iter().map(|r| r.id.as_str()).collect();
    write_simulated(
        &mut s,
        &host,
        "artifact",
        &cost.id,
        &cost,
        &edges,
        Some("formal.episode.cost"),
        manifest,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

/// One call of a budget of its own, left for reconciliation: dispatched, its usage
/// unknown, its execution closed (public library).
async fn leave_one_call_uncertain(store: &Store, manifest: &mut Manifest) {
    let admin = ctx(Role::Admin, ADMIN);
    let host = ctx(Role::Host, HOST);
    let billing = "billing-unreconciled";
    let call_id = "unreconciled-call";
    manifest.call("Store::authorize_root_budget");
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-unreconciled".into(),
                billing_scope: billing.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let at = now().unwrap();
    manifest.call("Store::reserve_budget_call");
    let call = store
        .reserve_budget_call(
            &host,
            &BudgetCallReservation {
                billing_scope: billing.into(),
                call_id: call_id.into(),
                dispatch_group_id: "unreconciled-group".into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: d("unreconciled-input"),
                request_artifact: None,
                max_cost_micros: 10,
                lease_token: d(&format!("{call_id}:{at}")),
                lease_until: at + 600,
                now: at,
            },
        )
        .await
        .unwrap();
    let fence = BudgetCallFence {
        billing_scope: billing.into(),
        call_id: call_id.into(),
        actual_input_digest: call.actual_input_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: at,
    };
    manifest.call("Store::begin_budget_dispatch");
    let dispatched = store.begin_budget_dispatch(&host, &fence).await.unwrap();
    assert!(dispatched.new_dispatch);
    manifest.call("Store::mark_budget_call_uncertain");
    store
        .mark_budget_call_uncertain(&host, &fence, "fixture-usage-unknown")
        .await
        .unwrap();
    manifest.call("Store::close_budget_call_execution");
    store
        .close_budget_call_execution(
            &host,
            billing,
            call_id,
            &dispatched.call.dispatch_id.unwrap(),
            "fixture-execution-ended",
            at,
        )
        .await
        .unwrap();
}

/// One candidate from compile to its issued report and, with `promote`, on to
/// activation. Err is the first product refusal. `baseline` is compiled once: the
/// product refuses to save the same bundle again after the pointer has moved.
async fn candidate_cycle(
    world: &mut World,
    fixed: &Fixed,
    n: u32,
    promote: bool,
    baseline: &mut Option<ResolvedBundleV3>,
    client: &reqwest::Client,
    manifest: &mut Manifest,
) -> Result<Option<Released>, String> {
    let started = Instant::now();
    let grader = ctx(Role::Evaluator, GRADER);
    let admin = ctx(Role::Admin, ADMIN);
    let candidate_id = d(&format!("fixture-candidate-{n}"));
    let store = Store::open(&world.db).await.unwrap();
    let (bundle, compiled) = compile(
        &store,
        fixed,
        &format!("fixture candidate skill {n}"),
        1,
        baseline.is_none(),
        manifest,
    )
    .await;
    store.close().await;
    let baseline = baseline.get_or_insert_with(|| compiled.unwrap()).clone();
    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let (v1, alpha, anchors, control) = control(n, &grader_spec);
    let billing = control.billing_scope.clone();
    let store = Store::open(&world.db).await.unwrap();
    manifest.call("Store::authorize_root_budget");
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: format!("root-{n}"),
                billing_scope: billing.clone(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    manifest.call("Store::bind_root_stage_plan");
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
        .unwrap();
    store.close().await;
    world
        .one(
            fixed,
            WORKER_UID,
            "worker",
            FormalOperatorCommand::StageCurrent {
                request: Box::new(stage_request(fixed, &candidate_id, bundle.clone(), 1)),
            },
        )
        .map_err(|e| format!("stage: {e}"))?;
    world
        .one(
            fixed,
            GRADER_UID,
            "grader",
            FormalOperatorCommand::RegisterControlCurrent {
                control: Box::new(control.clone()),
            },
        )
        .map_err(|e| format!("register_control: {e}"))?;

    let input_text = |t: &str| format!("fixture protected task {n} {t}");
    let clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster-{n}-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        candidate_id.clone(),
        bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let holdout_manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        format!("family-{n}"),
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        format!("epoch-{n}"),
        format!("slice-{n}"),
        clusters.clone(),
        clusters
            .iter()
            .map(|id| d(&format!("source-{id}")))
            .collect(),
        "sampler-v1",
        d("oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        fixed.fixture.frozen.environment_digest.clone(),
        d(&format!("private-seed-{n}")),
        4,
    )
    .unwrap();
    let input = |target: String, cluster: String| ProtectedInputRef {
        input_artifact_id: format!("input-{n}-{target}"),
        input_digest: hash(input_text(&target).as_bytes()),
        target_id: target,
        cluster_or_anchor_id: cluster,
    };
    let rotating: Vec<_> = clusters
        .iter()
        .enumerate()
        .map(|(i, c)| input(format!("r{i}"), c.clone()))
        .collect();
    let anchor_inputs = vec![input("a0".into(), "anchor-1".into())];
    let targets: Vec<(String, bool)> = rotating
        .iter()
        .map(|i| (i.target_id.clone(), false))
        .chain(anchor_inputs.iter().map(|i| (i.target_id.clone(), true)))
        .collect();
    let oracle: Vec<_> = targets
        .iter()
        .map(|(t, _)| FrozenOracleEntry {
            target_id: t.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = ProtectedHoldoutRecordV2 {
        schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: format!("holdout-{n}"),
        registration_id: control.id.clone(),
        frozen_configuration_digest: control.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest: holdout_manifest,
        candidate_bundle_digest: bundle.digest.clone(),
        baseline_bundle_digest: baseline.digest.clone(),
        rotating_inputs: rotating,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle).unwrap(),
        oracle_entries: oracle,
    };
    let (server, url) = world.serve();
    let registered = manage_as(
        client,
        &url,
        EVALUATOR_TOKEN,
        "experiment.register",
        json!({
        "schema_version":"rsia.management.experiment_register.v2",
        "request_key":format!("experiment-{n}"),"control":control,"holdout":holdout}),
    )
    .await;
    world.stop_serve(server);
    let registered = registered.map_err(|e| format!("experiment.register: {e}"))?;
    println!(
        "  experiment.register: state={} step={}",
        registered["state"], registered["step"]
    );

    let store = Store::open(&world.db).await.unwrap();
    manifest.call("IndependentEvaluationControl::issue_ticket");
    let ticket = IndependentEvaluationControl::issue_ticket(
        &grader,
        &store,
        IssueTicketRequest {
            ticket_id: format!("ticket-{n}"),
            registration_id: control.id.clone(),
            holdout_id: format!("holdout-{n}"),
            issued_at_unix_seconds: 5,
        },
    )
    .await
    .map_err(|e| format!("issue_ticket: {e:?}"))?;
    let ticket_id = serde_json::to_value(&ticket).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    println!("  ticket {ticket_id}");
    let mut receipts = Vec::new();
    for (target, anchor) in &targets {
        let mut pair = Vec::new();
        for side in [ExecutionSide::Candidate, ExecutionSide::Baseline] {
            // Baseline misses the rotating tasks and passes the anchor.
            let answer = if side == ExecutionSide::Candidate || *anchor {
                "ok"
            } else {
                "no"
            };
            let output = json!({ "answer": answer }).to_string();
            pair.push(
                simulate_execution(
                    &store,
                    fixed,
                    &ticket_id,
                    &billing,
                    target,
                    side,
                    &output,
                    &input_text(target),
                    manifest,
                )
                .await,
            );
        }
        receipts.push((target.clone(), pair));
    }
    store.close().await;
    println!("  simulated executions done at {:?}", started.elapsed());
    for (target, pair) in &receipts {
        world.grader(
            json!({"operation":"grade","database":world.db,"namespace":NS,"actor":GRADER,
            "receipt_id":format!("grade-{n}-{target}"),"ticket_id":ticket_id,"target_id":target,
            "candidate_execution_receipt_id":pair[0],"baseline_execution_receipt_id":pair[1],
            "issued_at_unix_seconds":now().unwrap()}),
        );
    }
    println!(
        "  {} targets graded by the child at {:?}",
        receipts.len(),
        started.elapsed()
    );
    let store = Store::open(&world.db).await.unwrap();
    simulate_meter_and_cost(&store, fixed, &ticket_id, &control, manifest).await;
    store.close().await;
    let report = world.grader(
        json!({"operation":"finalize","database":world.db,"namespace":NS,
        "actor":GRADER,"ticket_id":ticket_id}),
    );
    println!(
        "  finalize: {}",
        report.to_string().chars().take(400).collect::<String>()
    );
    println!(
        "TIMING candidate {n}: compile to finalize {:?}",
        started.elapsed()
    );
    if !promote {
        return Ok(None);
    }

    let approved = world
        .one(
            fixed,
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::Approve {
                candidate_id: candidate_id.clone(),
                report_id: ticket_id.clone(),
            },
        )
        .map_err(|e| format!("approve: {e}"))?;
    let release_id = approved["id"].as_str().unwrap().to_string();
    let epoch = approved["expected_pointer_epoch"].as_u64().unwrap();
    world
        .one(
            fixed,
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::Canary {
                release_id: release_id.clone(),
            },
        )
        .map_err(|e| format!("canary: {e}"))?;
    world
        .one(
            fixed,
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::Activate {
                release_id: release_id.clone(),
                expected_pointer_epoch: epoch,
            },
        )
        .map_err(|e| format!("activate: {e}"))?;
    println!(
        "TIMING candidate {n}: compile to activate {:?}",
        started.elapsed()
    );
    Ok(Some(Released {
        release_id,
        pointer_epoch_after: epoch + 1,
    }))
}

fn provider_v3(
    base: &evo_engine::formal_authority::RegisteredExternalProvider,
) -> RegisteredExternalProviderV3 {
    let mut base = base.clone();
    base.id = format!("{}-v3", &base.id[..80]);
    base.endpoint = "https://provider.fixture.invalid/v1/chat/completions".into();
    base.transport_code_digest = hash(include_bytes!("../src/formal_authority.rs"));
    RegisteredExternalProviderV3::from_configuration(
        RegisteredExternalProviderV2::from_configuration(
            base,
            ModelProtocolId::ChatCompletionsNonstreamV1,
            SamplingProfileId::TemperatureZeroV1,
            30,
        )
        .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn generate_release_fixture() {
    let total = Instant::now();
    let base = PathBuf::from(std::env::var("GEN_DIR").unwrap());
    let candidates: u32 =
        std::env::var("GEN_CANDIDATES").map_or(20, |v| v.parse().expect("GEN_CANDIDATES"));
    assert!(candidates >= 3, "three candidates become releases");
    std::fs::create_dir(&base).unwrap();
    mode(&base, 0o755);
    for (name, bits, owner) in [
        ("bin", 0o755, 0),
        ("data", 0o700, GRADER_UID),
        ("ws", 0o700, GRADER_UID),
        ("sock", 0o750, GRADER_UID),
    ] {
        let p = base.join(name);
        std::fs::create_dir(&p).unwrap();
        mode(&p, bits);
        chown(
            &p,
            Some(owner),
            Some(if owner == 0 { 0 } else { GRADER_UID }),
        )
        .unwrap();
    }
    // Copies: the non-root uids cannot traverse the build directory.
    let host_bin = base.join("bin/formal_local_host");
    let rsia_bin = base.join("bin/rsia");
    std::fs::copy(env!("CARGO_BIN_EXE_formal_local_host"), &host_bin).unwrap();
    std::fs::copy(std::env::var("RSIA_BIN").unwrap(), &rsia_bin).unwrap();
    let mut world = World {
        db: base.join("data/rsia.sqlite3"),
        host_bin: host_bin.clone(),
        rsia_bin,
        workspace: base.join("ws"),
        sockets: base.join("sock"),
        runs: 0,
        actions: BTreeSet::new(),
    };
    let mut manifest = Manifest::default();

    let mut fixture = trusted_compiler_inputs::inputs(
        NS,
        "fixture-profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        &d("environment"),
    );
    let set = RegisteredPrincipalSet {
        id: format!("formal-principals-{}", fixture.host.id),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: fixture.host.id.clone(),
        version: 1,
        host: principal(HOST_UID, HOST, "host"),
        grader: principal(GRADER_UID, GRADER, "grader"),
        administrator: principal(ADMIN_UID, ADMIN, "admin"),
        worker: principal(WORKER_UID, WORKER, "worker"),
    };
    let host = &mut fixture.host;
    host.host_uid = HOST_UID;
    host.grader_uid = GRADER_UID;
    host.administrator_uid = ADMIN_UID;
    host.grader_workspace = std::fs::canonicalize(&world.workspace)
        .unwrap()
        .to_str()
        .unwrap()
        .into();
    host.grader_code_digest = hash(&std::fs::read(&host_bin).unwrap());
    host.grader_credential_environment_key = GRADER_KEY.into();
    host.host_principal = set.host.principal.clone();
    host.grader_principal = set.grader.principal.clone();
    host.administrator_principal = set.administrator.principal.clone();
    host.worker_principal = set.worker.principal.clone();
    host.credential_binding_digest = set.binding_digest().unwrap();
    set.validate(&fixture.host).unwrap();
    // The host is the one `rsia serve` registers its surface for at start.
    fixture.host.host_id = SERVE_HOST.into();
    fixture.host.host_version = SERVE_HOST_VERSION.into();
    fixture.host.snapshot.host_id = SERVE_HOST.into();
    fixture.host.snapshot.host_version = SERVE_HOST_VERSION.into();
    fixture.provider.credential_principal = fixture.host.host_principal.clone();
    fixture.provider.pricing_version = "pricing-v1".into();
    let meter = RegisteredResourceInstrumentation {
        id: "fixture-meter".into(),
        schema_version: METER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: fixture.host.id.clone(),
        endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
        credential_environment_key: "RSIA_FIXTURE_GEN_UNUSED_METER_CREDENTIAL".into(),
        credential_principal: d("fixture-meter-credential"),
        instrumentation_code_digest: d("fixture-meter-code"),
        authorized_by: ADMIN.into(),
    };
    // The public prepare takes only a v2 snapshot and matches the release on
    // its digest, so the host registers that snapshot.
    fixture.host.snapshot.schema_version = "rsia.system_snapshot.v2".into();
    fixture.frozen.system_snapshot = fixture.host.snapshot.clone();
    fixture.frozen.environment_digest = fixture.host.snapshot.digest().unwrap();
    fixture.frozen.resource_instrumentation_id = Some(meter.id.clone());

    let provider = provider_v3(&fixture.provider);
    fixture.frozen.provider_registration_id = provider.id.clone();
    fixture.root.profile_digest = fingerprint(&fixture.frozen).unwrap();
    fixture.profile.parent_digest = fixture.root.digest().unwrap();
    fixture.profile.baseline_digest = fixture.frozen.baseline_digest().unwrap();
    let host_json = serde_json::to_value(&fixture.host).unwrap();
    let fixed = Fixed {
        fixture,
        host_json,
        set,
        meter,
        provider,
    };

    println!("== registrations through the authority socket");
    let commands = vec![
        (ADMIN_UID, "admin", FormalOperatorCommand::Bootstrap),
        (
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::RegisterMeter {
                meter: Box::new(fixed.meter.clone()),
            },
        ),
        (
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::RegisterProviderSource {
                provider: Box::new(fixed.provider.clone()),
            },
        ),
        (
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::FreezeProfile {
                profile: Box::new(fixed.fixture.frozen.clone()),
            },
        ),
        (
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::EmptyRoot {
                root: Box::new(fixed.fixture.root.clone()),
            },
        ),
    ];
    for result in world.operate(&fixed.host_json, &fixed.set, &commands) {
        result.unwrap();
    }

    println!("== development sources via /v1/host/trace");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(CHILD_LIMIT)
        .build()
        .unwrap();
    let (server, url) = world.serve();
    for id in ["S1", "S2"] {
        let r = client
            .post(format!("{url}/v1/host/trace"))
            .bearer_auth(HOST_TOKEN)
            .json(&source(id))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
    world.stop_serve(server);

    println!("== stage with no watermark row must be refused with zero writes");
    let store = Store::open(&world.db).await.unwrap();
    let (early, _) = compile(
        &store,
        &fixed,
        "fixture early skill",
        0,
        false,
        &mut manifest,
    )
    .await;
    store.close().await;
    let before = python(&world.db, ALL_ROWS);
    let early = stage_request(&fixed, "candidate-early", early, 0);
    let refused = world.one(
        &fixed,
        WORKER_UID,
        "worker",
        FormalOperatorCommand::StageCurrent {
            request: Box::new(early.clone()),
        },
    );
    assert!(refused.is_err());
    // The socket names only a category; the same public call gives the text.
    let store = Store::open(&world.db).await.unwrap();
    manifest.call("ReleaseStore::stage_current_bundle (refusal text only)");
    let text = ReleaseStore::stage_current_bundle(&ctx(Role::Worker, WORKER), &store, early)
        .await
        .err();
    store.close().await;
    println!("  refusal: socket={refused:?} library={text:?}");
    assert!(format!("{text:?}").contains("missing source revoke watermark"));
    assert_eq!(before, python(&world.db, ALL_ROWS), "refusal wrote");

    println!("== retired trace, one revocation, cleanup");
    let (server, url) = world.serve();
    let r = client
        .post(format!("{url}/v1/host/trace"))
        .bearer_auth(HOST_TOKEN)
        .json(&source("retired-1"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let revoked = manage_as(&client, &url, ADMIN_TOKEN, "source.revoke", json!({"schema_version":"rsia.management.source_revoke.v1","request_key":"revoke-1","source_kind":"run","source_id":"retired-1"})).await.unwrap();
    let cleanup = revoked["result"]["cleanup_job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(pages <= 50, "cleanup did not complete");
        let page = manage_as(&client, &url, ADMIN_TOKEN, "cleanup.continue", json!({"schema_version":"rsia.management.cleanup_continue.v1","request_key":format!("cleanup-{pages}"),"cleanup_job_id":cleanup,"edge_page_limit":128})).await.unwrap();
        if page["result"]["cleanup_state"] == "complete" {
            break;
        }
    }
    world.stop_serve(server);
    println!("  cleanup_state=complete after {pages} page(s)");

    let mut baseline = None;
    let mut releases = Vec::new();
    for n in 1..=2 {
        let released = candidate_cycle(
            &mut world,
            &fixed,
            n,
            true,
            &mut baseline,
            &client,
            &mut manifest,
        )
        .await
        .unwrap_or_else(|e| panic!("release {n} stopped: {e}"));
        releases.push(released.unwrap());
    }
    let [first, second] = &releases[..] else {
        unreachable!()
    };

    println!("== rollback to release 1 through the socket");
    world
        .one(
            &fixed,
            ADMIN_UID,
            "admin",
            FormalOperatorCommand::Rollback {
                profile_id: fixed.fixture.profile.id.clone(),
                target_release_id: first.release_id.clone(),
                expected_pointer_epoch: second.pointer_epoch_after,
                environment_digest: fixed.fixture.frozen.environment_digest.clone(),
            },
        )
        .unwrap_or_else(|e| panic!("rollback: {e}"));

    println!("== release 3, after the rollback");
    candidate_cycle(
        &mut world,
        &fixed,
        3,
        true,
        &mut baseline,
        &client,
        &mut manifest,
    )
    .await
    .unwrap_or_else(|e| panic!("release 3 stopped: {e}"));

    println!("== candidates that stop at their report");
    for n in 4..=candidates {
        candidate_cycle(
            &mut world,
            &fixed,
            n,
            false,
            &mut baseline,
            &client,
            &mut manifest,
        )
        .await
        .unwrap_or_else(|e| panic!("candidate {n} stopped: {e}"));
    }

    println!("== prepare after activation");
    let store = Store::open(&world.db).await.unwrap();
    let snapshot = fixed.fixture.host.snapshot.clone();
    let gateway = ctx(Role::Host, "gateway-host");
    let service = HostService::new(store.clone(), gateway).unwrap();
    manifest.call("HostService::prepare");
    let prepared = service
        .prepare(
            &ctx(Role::Agent, "agent-a"),
            evo_core::Prepare {
                request_key: "fixture-prepare".into(),
                goal: "fixture delivery".into(),
                capabilities: vec![],
            },
            &HostPrepareConfig {
                profile_id: fixed.fixture.profile.id.clone(),
                system_snapshot: snapshot,
                host_surface_id: SERVE_SURFACE.into(),
                host_capabilities: HostCapabilities {
                    available: Default::default(),
                    granted: Default::default(),
                },
                evolution_enabled: true,
                capability_level: CapabilityLevel::ToolOnly,
            },
        )
        .await
        .unwrap();
    store.close().await;
    let prepared = serde_json::to_string(&prepared).unwrap();
    println!(
        "  prepared: {}",
        prepared.chars().take(600).collect::<String>()
    );
    assert!(
        prepared.contains("fixture candidate skill 3"),
        "release 3 not delivered"
    );

    println!("== one budget call left unreconciled");
    let store = Store::open(&world.db).await.unwrap();
    leave_one_call_uncertain(&store, &mut manifest).await;
    store.close().await;

    world.check_actions();
    let actions = principal_actions(&world.db);
    assert!(
        !actions
            .iter()
            .any(|row| manifest.written.contains(row.split(' ').next().unwrap())),
        "a principal action was written as a simulated record"
    );
    println!("== read-only checks");
    let summary = python(
        &world.db,
        r#"
rows=[(k,json.loads(b)) for k,b in c.execute('select kind,body from objects')]
def schema(j): return str(j.get('schema_version') or '') if isinstance(j,dict) else ''
n={}
for k,j in rows: n[schema(j)]=n.get(schema(j),0)+1
print(json.dumps({'integrity':[x[0] for x in c.execute('pragma integrity_check')],
 'foreign_keys':c.execute('pragma foreign_key_check').fetchall(),'schemas':n,
 'releases':[[j['candidate_id'],j['id'],j['state'],j['parent_digest']] for k,j in rows if k=='release'],
 'calls':c.execute('select state,execution_closed,count(*) from root_budget_calls group by 1,2').fetchall(),
 'uncertain':c.execute("select billing_scope,call_id,state,execution_closed from root_budget_calls where state!='finalized'").fetchall(),
 'open_jobs':sum(schema(j).startswith('rsia.management_job.') and j['state'] not in ('succeeded','failed','cancelled','blocked') for k,j in rows),
 'jobs':sum(schema(j).startswith('rsia.management_job.') for k,j in rows)}))"#,
    );
    assert_eq!(summary["integrity"], json!(["ok"]));
    assert_eq!(summary["foreign_keys"], json!([]));
    let stored = |schema: &str| summary["schemas"][schema].as_u64().unwrap_or(0);
    for ((_, schema), count) in &manifest.simulated {
        assert_eq!(stored(schema), *count as u64, "stored {schema}");
    }
    // Release n is the one whose candidate the n-th cycle made.
    let expected_root_digest = fixed.fixture.root.digest().unwrap();
    let stored_releases = summary["releases"].as_array().unwrap();
    let release_states: Vec<Value> = (1..=candidates)
        .flat_map(|n| {
            let candidate = d(&format!("fixture-candidate-{n}"));
            stored_releases
                .iter()
                .filter(move |r| r[0] == candidate.as_str())
                .map(move |r| {
                    assert_eq!(
                        r[3].as_str(),
                        Some(expected_root_digest.as_str()),
                        "release {n} ({}) parent_digest did not equal empty root",
                        r[1]
                    );
                    json!({"release": n, "id": r[1], "state": r[2]})
                })
        })
        .collect();
    assert_eq!(release_states.len(), stored_releases.len());
    assert_eq!(
        release_states
            .iter()
            .map(|r| (r["release"].as_u64().unwrap(), r["state"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        [(1, "superseded"), (2, "rolled_back"), (3, "active")]
    );
    // Every call is finalized and closed but the one left uncertain, closed too.
    let calls = summary["calls"].as_array().unwrap();
    let finalized: u64 = calls
        .iter()
        .filter(|row| row[0] == "finalized")
        .map(|row| row[2].as_u64().unwrap())
        .sum();
    assert_eq!(
        summary["calls"],
        json!([["finalized", 1, finalized], ["uncertain", 1, 1]])
    );
    assert!(finalized > 0);
    let left = &summary["uncertain"][0];
    assert!(summary["jobs"].as_u64().unwrap() > 0);
    assert_eq!(summary["open_jobs"], 0, "a management job is not terminal");
    let facts = json!({
        "candidates": stored("rsia.release_candidate.v2"),
        "reports": stored("rsia.issued_formal_authority.v3"),
        "releases": release_states.len(),
        "release_states": release_states,
        "budget_calls": {"finalized": finalized, "uncertain": 1},
        "unreconciled_reservation": {"billing_scope": left[0], "call_id": left[1],
            "state": left[2], "execution_closed": left[3] == 1},
        "simulated_records": manifest.simulated.iter().map(|((kind, schema), count)|
            json!({"kind": kind, "schema": schema, "count": count})).collect::<Vec<_>>(),
        "host_content_witnesses": manifest.written.len(),
        "simulated_through_product_functions": manifest.through_product,
        "in_process_public_functions": manifest.in_process,
    });
    assert_eq!(facts["candidates"], candidates);
    assert_eq!(facts["reports"], candidates);
    assert_eq!(facts["releases"], 3);
    std::fs::write(
        base.join("facts.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    println!("TIMING total {:?}", total.elapsed());
}
