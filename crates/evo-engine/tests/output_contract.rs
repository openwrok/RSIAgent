//! The output contracts of candidate generation and of ranking, and the model-side
//! edit structure (plan2:D-97, plan2:D-120, plan2:H2-13, plan2:H2-05).

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use async_trait::async_trait;
use evo_core::contract::{HostCapabilities, ImproverPatch, Profile, SkillSnapshot};
use evo_core::evidence::{
    EvidenceMember, EvidenceSet, ExecutionAttestation, Purpose, SourceCoverage, SourceSelection,
    TaskOrigin,
};
use evo_core::optimization::{
    ModelRequest, ModelRequestContext, ModelStage, OptimizationTrace, SkillFailureDiagnosis,
    SkillFailureKind, TraceOutcome, TrustedSourceBinding, parse_model_suggestions,
};
use evo_core::skill_edit::{
    EvidenceClosure, EvidenceRef, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    TrustedEditContext, compile_skill_edit_batch, skill_snapshot_digest,
};
use evo_core::{Context, Error, Result, Role, Strategy, fingerprint, hash};
use evo_engine::model::{
    ModelExecutionProvenance, ModelExecutionReceipt, ModelPort, ModelRejectionKind, ModelResponse,
    RejectedDispatch,
};
use evo_engine::optimization::{
    BundleCompileContext, DevRunner, DevelopmentManifest, DevelopmentRunReport,
    DevelopmentRunRequest, DevelopmentTask, OUTPUT_CONTRACT_V1, OptimizationStepOutcome,
    OptimizationStepRequest, RANKING_CONTRACT_V1, StageFact, StageFactKind, run_optimization_step,
    run_optimization_step_with_stage_models,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use trusted_compiler_inputs::StoreOptimizationJournal;

const NAMESPACE: &str = "tenant";
const MARK: &str = "RAW-ANSWER-MARK";
const PARENT: &str = "打开账本。\n记金额。\n";

/// The frozen file and the constant hold the same bytes; a changed text needs a new constant.
#[test]
fn the_contract_text_is_the_frozen_one() {
    let frozen: Value = serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n6-control-plane/vectors/output-contract.json"
    ))
    .unwrap();
    assert_eq!(frozen["constant"], "OUTPUT_CONTRACT_V1");
    assert_eq!(frozen["text"], OUTPUT_CONTRACT_V1);
    assert_eq!(frozen["utf8_bytes"], OUTPUT_CONTRACT_V1.len());
    assert_eq!(frozen["sha256"], hash(OUTPUT_CONTRACT_V1.as_bytes()));
}

/// The frozen file also names the place, role and label the text has in the request.
#[tokio::test]
async fn the_frozen_text_names_its_place_in_the_request() {
    let frozen: Value = serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n6-control-plane/vectors/output-contract.json"
    ))
    .unwrap();
    let world = World::new(skill(PARENT), 1);
    let model = answering(json!([good()]));
    world.run(&model).await;
    let input = &model.requests()[0].input;
    let part = &input[frozen["position"].as_u64().unwrap() as usize - 1];
    assert_eq!(serde_json::to_value(part.role).unwrap(), frozen["role"]);
    assert_eq!(part.label, frozen["message_label"].as_str().unwrap());
    assert_eq!(part.content, frozen["text"].as_str().unwrap());
}

// ---------------------------------------------------------------------------
// The step harness
// ---------------------------------------------------------------------------

type Answer = dyn Fn(&ModelRequest, &str) -> String + Send + Sync;

/// Answers every request with what `answer` says for the batch it is about.
struct Scripted {
    answer: Box<Answer>,
    requests: Mutex<Vec<ModelRequest>>,
}

impl Scripted {
    fn new(answer: impl Fn(&ModelRequest, &str) -> String + Send + Sync + 'static) -> Self {
        Self {
            answer: Box::new(answer),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl ModelPort for Scripted {
    async fn dispatch_bound(
        &self,
        request: evo_engine::model::BoundModelRequest,
    ) -> Result<ModelResponse> {
        request.validate()?;
        self.dispatch(request.request).await
    }

    async fn dispatch_compiler_bound(
        &self,
        request: evo_engine::model::ReadBoundModelRequest,
    ) -> Result<ModelResponse> {
        request.validate()?;
        self.dispatch(request.request.clone()).await
    }

    async fn dispatch(&self, request: ModelRequest) -> Result<ModelResponse> {
        self.requests.lock().unwrap().push(request.clone());
        let batch = request.input[1].label.clone();
        let output = (self.answer)(&request, &batch);
        Ok(ModelResponse::Completed {
            request_id: request.request_id,
            response_id: format!("response-{batch}"),
            actual_model_digest: request.model_digest,
            input_digest: request.input_digest,
            output_digest: hash(output.as_bytes()),
            output,
            execution_receipt: ModelExecutionReceipt {
                call_id: format!("call-{batch}"),
                dispatch_id: format!("dispatch-{batch}"),
                root_budget_id: "budget".into(),
                provider_request_id: format!("provider-{batch}"),
                usage_record_id: format!("usage-{batch}"),
                provenance: ModelExecutionProvenance::Fixture,
            },
        })
    }
}

struct PassingRunner;

#[async_trait]
impl DevRunner for PassingRunner {
    async fn run(&self, request: DevelopmentRunRequest) -> Result<DevelopmentRunReport> {
        Ok(DevelopmentRunReport {
            request_id: request.request_id,
            manifest_digest: request.manifest.digest,
            parent_bundle_digest: request.parent_bundle_digest,
            candidate_bundle_digest: request.candidate_bundle_digest,
            environment_digest: request.environment_digest,
            grader_digest: request.grader_digest,
            results: vec![evo_engine::optimization::PairedTaskResult {
                task_id: "task".into(),
                parent_score_micros: 400_000,
                candidate_score_micros: 600_000,
                parent_passed: true,
                candidate_passed: true,
                parent_execution_id: "parent-execution".into(),
                candidate_execution_id: "candidate-execution".into(),
                grader_receipt_digest: hash(b"grade"),
            }],
            execution_receipt_id: "development-execution".into(),
            usage_record_ids: vec!["development-usage".into()],
            provenance: evo_engine::optimization::DevelopmentExecutionProvenance::Fixture,
        })
    }
}

struct World {
    parent: SkillSnapshot,
    evidence: EvidenceSet,
    selection: SourceSelection,
    bindings: Vec<TrustedSourceBinding>,
    traces: Vec<OptimizationTrace>,
    edit_context: TrustedEditContext,
    profile: Profile,
    strategy: Strategy,
    improver: ImproverPatch,
    caps: HostCapabilities,
    revoked: BTreeSet<String>,
    max_suggestions: usize,
    allow_rank_call: bool,
}

fn source(run: &str) -> EvidenceRef {
    EvidenceRef {
        id: run.into(),
        digest: hash(run.as_bytes()),
    }
}

fn skill(content: &str) -> SkillSnapshot {
    SkillSnapshot {
        content: content.into(),
        applicability: "applies".into(),
        counterexample: String::new(),
        required_capabilities: vec![],
        dependencies: vec![],
    }
}

impl World {
    /// One reflection batch per run: a failed run first, then a successful one.
    fn new(parent: SkillSnapshot, batches: usize) -> Self {
        let runs = ["run-failure", "run-success"][..batches].to_vec();
        let families = ["family-a", "family-b"];
        let evidence = EvidenceSet::build(
            "evidence-set",
            runs.iter()
                .map(|run| EvidenceMember {
                    source_id: (*run).into(),
                    content_digest: hash(run.as_bytes()),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                })
                .collect(),
            SourceCoverage {
                discovery_exhausted: true,
                files_known: true,
                parsed_ok: batches as u64,
                bytes_read: 11 * batches as u64,
                ..SourceCoverage::default()
            },
            families[..batches].iter().map(|f| (*f).into()).collect(),
        )
        .unwrap();
        let traces = runs
            .iter()
            .zip(families)
            .map(|(run, family)| {
                let failed = *run == "run-failure";
                OptimizationTrace {
                    run_id: (*run).into(),
                    parent_family: family.into(),
                    source_digest: hash(run.as_bytes()),
                    purpose: Purpose::Development,
                    outcome: if failed {
                        TraceOutcome::TaskFailure
                    } else {
                        TraceOutcome::Success
                    },
                    diagnosis: failed.then(|| SkillFailureDiagnosis {
                        kind: SkillFailureKind::SkillDefect,
                        skill_id: "skill".into(),
                        bundle_digest: hash(b"parent-bundle"),
                        request_digest: hash(b"task-request"),
                        rule_id: Some("rule".into()),
                        support: vec![source(run)],
                        counterexamples: vec![],
                        reason: "fixture defect".into(),
                    }),
                    excerpt: (*run).into(),
                    seed: 1,
                }
            })
            .collect();
        let edit_context = TrustedEditContext::new(
            NAMESPACE,
            "profile",
            "skill",
            "v1",
            hash(b"approved-parent"),
            hash(b"baseline"),
            &parent,
            runs.iter().map(|run| source(run)),
        )
        .unwrap();
        Self {
            parent,
            evidence,
            selection: SourceSelection {
                roots: vec![],
                run_ids: runs.iter().map(|run| (*run).into()).collect(),
                purpose: Purpose::Development,
                allow_model_excerpts: true,
            },
            bindings: runs
                .iter()
                .zip(families)
                .map(|(run, family)| TrustedSourceBinding {
                    source_id: (*run).into(),
                    source_digest: hash(run.as_bytes()),
                    parent_family: family.into(),
                })
                .collect(),
            traces,
            edit_context,
            profile: Profile {
                id: "profile".into(),
                evolution_enabled: true,
                parent_digest: hash(b"approved-parent"),
                baseline_digest: hash(b"baseline"),
            },
            strategy: Strategy::default(),
            improver: ImproverPatch::default(),
            caps: HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            revoked: BTreeSet::new(),
            max_suggestions: 4,
            allow_rank_call: false,
        }
    }

    fn request(&self) -> OptimizationStepRequest<'_> {
        trusted_compiler_inputs::request(OptimizationStepRequest {
            evidence: &self.evidence,
            source_selection: &self.selection,
            source_bindings: &self.bindings,
            traces: self.traces.clone(),
            model_context: ModelRequestContext {
                request_id: "optimizer".into(),
                namespace: NAMESPACE.into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectFailure,
                episode_id: "episode".into(),
                step: 1,
                attempt: 1,
                parent_skill_digest: skill_snapshot_digest(&self.parent).unwrap(),
                bundle_digest: hash(b"parent-bundle"),
                source_closure: self.evidence_refs(),
                model_digest: hash(b"model"),
                tools_digest: hash(b"tools"),
                rules_digest: hash(b"rules"),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: 1,
                max_suggestions: self.max_suggestions,
            },
            parent_skill: &self.parent,
            edit_context: &self.edit_context,
            edit_batch_template: self.edit_template(),
            protected_ranges: &[],
            bundle_context: BundleCompileContext {
                profile: &self.profile,
                baseline: &self.parent,
                parent_strategy: &self.strategy,
                baseline_strategy: &self.strategy,
                improver_patch: &self.improver,
                caps: &self.caps,
                revoked: &self.revoked,
            },
            development_request: DevelopmentRunRequest {
                request_id: "dev".into(),
                namespace: NAMESPACE.into(),
                purpose: Purpose::Development,
                episode_id: "episode".into(),
                step: 1,
                attempt: 1,
                manifest: DevelopmentManifest::build(
                    "manifest",
                    vec![DevelopmentTask {
                        id: "task".into(),
                        parent_family: "family-a".into(),
                        input_digest: hash(b"task"),
                    }],
                )
                .unwrap(),
                parent_bundle_digest: hash(b"parent-bundle"),
                candidate_bundle_digest: hash(b"candidate-bundle"),
                environment_digest: hash(b"environment"),
                grader_digest: hash(b"grader"),
                rules_digest: hash(b"rules"),
                tools_digest: hash(b"tools"),
                revoke_watermark: 1,
                idempotency_key: "dev-idempotency".into(),
            },
            allow_rank_call: self.allow_rank_call,
        })
    }

    fn evidence_refs(&self) -> Vec<EvidenceRef> {
        self.selection.run_ids.iter().map(|r| source(r)).collect()
    }

    fn edit_template(&self) -> SkillEditBatch {
        SkillEditBatch {
            schema_version: SKILL_EDIT_SCHEMA.into(),
            compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
            namespace: NAMESPACE.into(),
            profile_id: "profile".into(),
            skill_id: "skill".into(),
            skill_version: "v1".into(),
            input_digest: skill_snapshot_digest(&self.parent).unwrap(),
            approved_parent_digest: hash(b"approved-parent"),
            safe_baseline_digest: hash(b"baseline"),
            evidence: EvidenceClosure {
                support: vec![],
                counterexamples: vec![],
                dependencies: vec![],
            },
            edits: vec![],
        }
    }

    /// Runs the step once on its own store and returns the facts it journalled.
    async fn run(&self, model: &dyn ModelPort) -> (OptimizationStepOutcome, Vec<StageFact>) {
        self.run_with(model, None).await
    }

    /// `run`, through the per-stage entry when a table is given.
    async fn run_with(
        &self,
        model: &dyn ModelPort,
        stages: Option<&BTreeMap<ModelStage, (String, String)>>,
    ) -> (OptimizationStepOutcome, Vec<StageFact>) {
        use evo_engine::evidence::{
            StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
        };
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(&directory.path().join("contract.sqlite3"))
            .await
            .unwrap();
        let host = Context::new(NAMESPACE, "host", Role::Host).unwrap();
        for trace in &self.traces {
            let authority = StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: trace.run_id.clone(),
                    body: trace.run_id.as_bytes().to_vec(),
                    parent_family: trace.parent_family.clone(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace: trace.clone(),
                excerpt_start: 0,
                excerpt_end: trace.run_id.len(),
            };
            store_trace_authority(&store, &host, &authority)
                .await
                .unwrap();
        }
        store_source_selection(&store, &host, &self.selection)
            .await
            .unwrap();
        let mut session = store.session().await.unwrap();
        session
            .bump_watermark(&host, "initial-watermark")
            .await
            .unwrap();
        session.commit().await.unwrap();
        let worker = Context::new(NAMESPACE, "worker", Role::Worker).unwrap();
        let journal =
            StoreOptimizationJournal::new(store.clone(), worker.clone(), "worker").unwrap();
        let outcome = match stages {
            None => {
                run_optimization_step(
                    Some(model),
                    Some(&PassingRunner),
                    Some(&journal),
                    self.request(),
                )
                .await
            }
            Some(stages) => {
                run_optimization_step_with_stage_models(
                    Some(model),
                    Some(&PassingRunner),
                    Some(&journal),
                    self.request(),
                    stages,
                )
                .await
            }
        }
        .unwrap();
        let mut session = store.session().await.unwrap();
        let facts: Vec<Value> = session.list(&worker, "artifact").await.unwrap();
        session.commit().await.unwrap();
        let facts = facts
            .into_iter()
            .filter_map(|value| serde_json::from_value(value).ok())
            .collect();
        (outcome, facts)
    }
}

// ---------------------------------------------------------------------------
// Model-side answers
// ---------------------------------------------------------------------------

fn suggestion(id: &str, run: &str, field: &str, operation: Value) -> Value {
    let batch = run.replace("run-", "reflection-");
    let reference = json!({"id": run, "digest": hash(run.as_bytes())});
    json!({
        "id": id,
        "hypothesis": "bounded fixture hypothesis",
        "batch_ids": [batch],
        "support": [reference],
        "counterexamples": [],
        "dependencies": [reference],
        "edit": {"field": field, "operation": operation},
    })
}

fn failure_edit(operation: Value) -> Value {
    suggestion("edit-1", "run-failure", "content", operation)
}

fn good() -> Value {
    failure_edit(json!({"op": "replace", "find": "打开账本", "text": "打开总账本"}))
}

fn answering(items: Value) -> Scripted {
    let answer = items.to_string();
    Scripted::new(move |_, _| answer.clone())
}

fn patched(mut item: Value, pointer: &str, value: Value) -> Value {
    *item.pointer_mut(pointer).unwrap() = value;
    item
}

fn without(mut item: Value, key: &str) -> Value {
    item.as_object_mut().unwrap().remove(key);
    item
}

fn with(mut item: Value, key: &str, value: Value) -> Value {
    item[key] = value;
    item
}

fn class_of(outcome: &OptimizationStepOutcome) -> &'static str {
    match outcome {
        OptimizationStepOutcome::Rejected { class }
        | OptimizationStepOutcome::NoChange { class }
        | OptimizationStepOutcome::Uncertain { class } => class.code(),
        _ => "candidate",
    }
}

fn compiled_output(facts: &[StageFact]) -> Option<SkillSnapshot> {
    facts
        .iter()
        .find(|fact| fact.kind == StageFactKind::EditCompiled)
        .map(|fact| serde_json::from_value(fact.payload["output"].clone()).unwrap())
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_request_has_five_parts_and_the_last_is_the_output_contract() {
    let world = World::new(skill(PARENT), 1);
    let model = answering(json!([good()]));
    let (outcome, facts) = world.run(&model).await;
    assert!(matches!(
        outcome,
        OptimizationStepOutcome::CurrentCandidate { .. }
    ));
    let request = &model.requests()[0];
    assert_eq!(request.input.len(), 5);
    assert_eq!(
        request
            .input
            .iter()
            .filter(|part| part.role == evo_core::optimization::ModelInputRole::System)
            .count(),
        3
    );
    let last = &request.input[4];
    assert_eq!(last.role, evo_core::optimization::ModelInputRole::System);
    assert_eq!(last.label, "output-contract");
    assert_eq!(last.content.as_bytes(), OUTPUT_CONTRACT_V1.as_bytes());

    // The stage fact's input digest covers the contract: another text is another digest.
    let prepared = facts
        .iter()
        .find(|fact| fact.kind == StageFactKind::RequestPrepared)
        .unwrap();
    assert_eq!(prepared.input_digest, request.input_digest);
    let digest_of = |input: &[evo_core::optimization::ModelInputPart]| {
        fingerprint(&(input, request.source_closure.as_slice())).unwrap()
    };
    assert_eq!(digest_of(&request.input), prepared.input_digest);
    let mut other = request.input.clone();
    assert!(other[4].content.starts_with('A'));
    other[4].content.replace_range(..1, "a");
    assert_eq!(other[4].content.len(), OUTPUT_CONTRACT_V1.len());
    assert_ne!(digest_of(&other), prepared.input_digest);
}

#[tokio::test]
async fn the_per_batch_limit_is_the_configured_one_capped_by_the_pool() {
    for (configured, batches, ranked, expected) in [
        (8, 1, false, 4),
        (8, 2, false, 2),
        (8, 1, true, 8),
        (8, 2, true, 4),
        (1, 2, true, 1),
        (1, 1, false, 1),
    ] {
        let mut world = World::new(skill(PARENT), batches);
        world.max_suggestions = configured;
        world.allow_rank_call = ranked;
        let model = answering(json!([]));
        let (outcome, _) = world.run(&model).await;
        assert_eq!(class_of(&outcome), "no_edit_suggestions");
        for request in model.requests() {
            assert_eq!(request.max_suggestions, expected);
            assert!(
                request.input[3]
                    .content
                    .starts_with(&format!("max_suggestions={expected};")),
                "{}",
                request.input[3].content
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_answer_that_fails_by_itself_is_one_call_and_shape_invalid() {
    let op = |value: Value| patched(good(), "/edit/operation", value);
    let unknown_reference = json!({"id": "run-other", "digest": hash(b"run-other")});
    let cases = [
        ("missing field", json!([without(good(), "dependencies")])),
        ("extra field", json!([with(good(), "note", json!("x"))])),
        (
            "hypothesis over 4096 bytes",
            json!([patched(good(), "/hypothesis", json!("h".repeat(4097)))]),
        ),
        (
            "id over 128 bytes",
            json!([patched(good(), "/id", json!("i".repeat(129)))]),
        ),
        (
            "id over what the prefix leaves",
            json!([patched(good(), "/id", json!("i".repeat(110)))]),
        ),
        (
            "id outside the alphabet",
            json!([patched(good(), "/id", json!("edit 1"))]),
        ),
        (
            "reference outside the closure",
            json!([patched(good(), "/support", json!([unknown_reference]))]),
        ),
        ("duplicate ids", json!([good(), good()])),
        (
            "find that does not occur",
            json!([op(json!({"op": "delete", "find": "absent"}))]),
        ),
        (
            "find that occurs twice",
            json!([op(json!({"op": "delete", "find": "。\n"}))]),
        ),
        (
            "delete carrying a text",
            json!([op(json!({"op": "delete", "find": "记金额", "text": "x"}))]),
        ),
        (
            "empty find",
            json!([op(json!({"op": "insert_before", "find": "", "text": "x"}))]),
        ),
        (
            "empty text",
            json!([op(json!({"op": "insert", "at": "end", "text": ""}))]),
        ),
        (
            "text with NUL",
            json!([op(json!({"op": "insert", "at": "end", "text": "a\u{0}"}))]),
        ),
        (
            "edit written as an array",
            json!([patched(
                good(),
                "/edit",
                json!(["content", {"op": "delete", "find": "记金额"}])
            )]),
        ),
        (
            "operation written as an array",
            json!([patched(
                good(),
                "/edit/operation",
                json!(["insert", "end", "x"])
            )]),
        ),
        (
            "support written as an array",
            json!([patched(good(), "/support", json!([["r", "0".repeat(64)]]))]),
        ),
        (
            "in-closure support written as an array",
            json!([patched(
                good(),
                "/support",
                json!([["run-failure", hash(b"run-failure")]])
            )]),
        ),
        ("five over a limit of four", {
            let five: Vec<_> = (0..5)
                .map(|i| patched(good(), "/id", json!(format!("edit-{i}"))))
                .collect();
            json!(five)
        }),
    ];
    let mut cases: Vec<(&str, String)> = cases
        .into_iter()
        .map(|(name, value)| (name, value.to_string()))
        .collect();
    cases.push(("not json", format!("words of the model {MARK}")));
    cases.push((
        "duplicate key",
        good().to_string().replacen('{', "[{\"id\":\"x\",", 1) + "]",
    ));
    for (name, answer) in cases {
        let answer = answer.replace("bounded fixture hypothesis", MARK);
        let world = World::new(skill(PARENT), 1);
        let model = Scripted::new(move |_, _| answer.clone());
        let (outcome, facts) = world.run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::Rejected { .. }),
            "{name}"
        );
        assert_eq!(class_of(&outcome), "suggestion_shape_invalid", "{name}");
        assert_eq!(model.requests().len(), 1, "{name}");
        for fact in &facts {
            assert_ne!(fact.kind, StageFactKind::EditCompiled, "{name}");
            let text = serde_json::to_string(fact).unwrap();
            if fact.kind != StageFactKind::DispatchObserved {
                assert!(!text.contains(MARK), "{name}: {text}");
            }
        }
    }
}

/// Each refused spelling next to the closest one the contract allows.
#[tokio::test]
async fn a_boundary_answer_is_refused_where_its_neighbour_is_taken() {
    let appended = |at: Value| failure_edit(json!({"op": "insert", "at": at, "text": "x"}));
    let cases = [
        (
            "field name carrying a null",
            patched(good(), "/edit/field", json!("content")),
            patched(good(), "/edit/field", json!({"content": null})),
        ),
        (
            "end position carrying a null",
            appended(json!("end")),
            appended(json!({"end": null})),
        ),
        (
            "start position carrying a null",
            appended(json!("start")),
            appended(json!({"start": null})),
        ),
        (
            "operation name carrying a null",
            appended(json!("end")),
            patched(
                appended(json!("end")),
                "/edit/operation/op",
                json!({"insert": null}),
            ),
        ),
        // The batch prefix and its colon take 19 of the 128 bytes of an identifier.
        (
            "id one byte too long",
            patched(good(), "/id", json!("i".repeat(109))),
            patched(good(), "/id", json!("i".repeat(110))),
        ),
    ];
    for (name, taken, refused) in cases {
        let world = World::new(skill(PARENT), 1);
        let model = answering(json!([taken]));
        let (outcome, _) = world.run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::CurrentCandidate { .. }),
            "{name}: {}",
            class_of(&outcome)
        );

        let model = answering(json!([refused]));
        let (outcome, facts) = world.run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::Rejected { .. }),
            "{name}: {}",
            class_of(&outcome)
        );
        assert_eq!(class_of(&outcome), "suggestion_shape_invalid", "{name}");
        assert_eq!(model.requests().len(), 1, "{name}");
        assert!(compiled_output(&facts).is_none(), "{name}");
    }
}

#[tokio::test]
async fn what_only_the_compiler_can_see_is_edit_compile_failed() {
    let pair = |first: Value, second: Value| {
        json!([
            patched(failure_edit(first), "/id", json!("a")),
            patched(failure_edit(second), "/id", json!("b")),
        ])
    };
    let big = "x".repeat(4097);
    let half = "y".repeat(2100);
    let cases = [
        (
            "one edit over 4096 bytes",
            json!([failure_edit(
                json!({"op": "insert", "at": "end", "text": big})
            )]),
        ),
        (
            "two edits over 4096 bytes together",
            pair(
                json!({"op": "insert", "at": "start", "text": half}),
                json!({"op": "insert", "at": "end", "text": half}),
            ),
        ),
        (
            "overlapping edits",
            pair(
                json!({"op": "delete", "find": "打开账本"}),
                json!({"op": "delete", "find": "账本。"}),
            ),
        ),
        (
            "two insertions at one position",
            pair(
                json!({"op": "insert", "at": "start", "text": "x"}),
                json!({"op": "insert_before", "find": "打开", "text": "y"}),
            ),
        ),
        (
            "an empty body",
            json!([failure_edit(json!({"op": "delete", "find": PARENT}))]),
        ),
    ];
    for (name, answer) in cases {
        let world = World::new(skill(PARENT), 1);
        let (outcome, facts) = world.run(&answering(answer)).await;
        assert_eq!(class_of(&outcome), "edit_compile_failed", "{name}");
        assert!(compiled_output(&facts).is_none(), "{name}");
    }
    // A parent with no body stays without one when only another field is written.
    let world = World::new(skill(""), 1);
    let answer = json!([suggestion(
        "edit-1",
        "run-failure",
        "counterexample",
        json!({"op": "insert", "at": "start", "text": "x"})
    )]);
    let (outcome, facts) = world.run(&answering(answer)).await;
    assert_eq!(class_of(&outcome), "edit_compile_failed");
    assert!(compiled_output(&facts).is_none());
}

#[tokio::test]
async fn the_two_edits_of_the_example_apply_byte_for_byte() {
    let world = World::new(skill(PARENT), 1);
    let answer = json!([
        patched(good(), "/id", json!("a")),
        patched(
            failure_edit(json!({"op": "insert_before", "find": "记金额", "text": "核对日期。\n"})),
            "/id",
            json!("b")
        ),
    ]);
    let (outcome, facts) = world.run(&answering(answer)).await;
    assert!(matches!(
        outcome,
        OptimizationStepOutcome::CurrentCandidate { .. }
    ));
    assert_eq!(
        compiled_output(&facts).unwrap().content,
        "打开总账本。\n核对日期。\n记金额。\n"
    );
}

#[tokio::test]
async fn equal_ids_of_two_batches_do_not_collide() {
    let world = World::new(skill(PARENT), 2);
    let model = Scripted::new(|_, batch| {
        let run = batch.replace("reflection-", "run-");
        let operation = if run == "run-failure" {
            json!({"op": "insert", "at": "start", "text": "a"})
        } else {
            json!({"op": "insert_after", "find": "记金额", "text": "b"})
        };
        json!([suggestion(&"i".repeat(109), &run, "content", operation)]).to_string()
    });
    let (outcome, facts) = world.run(&model).await;
    assert!(matches!(
        outcome,
        OptimizationStepOutcome::CurrentCandidate { .. }
    ));
    let merged = facts
        .iter()
        .find(|fact| fact.kind == StageFactKind::EditCompiled)
        .unwrap();
    let ids: Vec<String> =
        serde_json::from_value(merged.payload["merge"]["input_suggestion_ids"].clone()).unwrap();
    assert_eq!(
        ids,
        [
            format!("reflection-failure:{}", "i".repeat(109)),
            format!("reflection-success:{}", "i".repeat(109))
        ]
    );
}

#[tokio::test]
async fn a_colon_in_a_model_id_stays_behind_the_batch_prefix() {
    for id in ["a:b".to_owned(), format!("a:{}", "i".repeat(107))] {
        let world = World::new(skill(PARENT), 2);
        let answered = id.clone();
        let model = Scripted::new(move |_, batch| {
            let run = batch.replace("reflection-", "run-");
            let operation = if run == "run-failure" {
                json!({"op": "insert", "at": "start", "text": "a"})
            } else {
                json!({"op": "insert_after", "find": "记金额", "text": "b"})
            };
            json!([suggestion(&answered, &run, "content", operation)]).to_string()
        });
        let (outcome, facts) = world.run(&model).await;
        assert!(matches!(
            outcome,
            OptimizationStepOutcome::CurrentCandidate { .. }
        ));
        let batches: Vec<String> = model
            .requests()
            .iter()
            .map(|request| request.input[1].label.clone())
            .collect();
        assert_eq!(batches, ["reflection-failure", "reflection-success"]);
        assert!(batches.iter().all(|batch| !batch.contains(':')));
        let compiled = facts
            .iter()
            .find(|fact| fact.kind == StageFactKind::EditCompiled)
            .unwrap();
        let ids: Vec<String> =
            serde_json::from_value(compiled.payload["merge"]["input_suggestion_ids"].clone())
                .unwrap();
        assert_eq!(
            ids,
            batches
                .iter()
                .map(|batch| format!("{batch}:{id}"))
                .collect::<Vec<_>>()
        );
    }
    let world = World::new(skill(PARENT), 1);
    let answer = json!([patched(
        good(),
        "/id",
        json!(format!("a:{}", "i".repeat(108)))
    )]);
    let (outcome, _) = world.run(&answering(answer)).await;
    assert_eq!(class_of(&outcome), "suggestion_shape_invalid");
}

#[tokio::test]
async fn empty_answers_end_in_a_class_that_is_not_a_step_error() {
    for batches in [1, 2] {
        let world = World::new(skill(PARENT), batches);
        let model = answering(json!([]));
        let (outcome, facts) = world.run(&model).await;
        assert!(matches!(outcome, OptimizationStepOutcome::NoChange { .. }));
        assert_eq!(class_of(&outcome), "no_edit_suggestions");
        assert!(!class_of(&outcome).starts_with("step_error_"));
        assert_eq!(model.requests().len(), batches);
        assert!(
            facts
                .iter()
                .any(|fact| fact.kind == StageFactKind::TerminalNoChange)
        );
    }
    // Only one of two batches answers []: the other one's edit goes on.
    for empty in ["reflection-failure", "reflection-success"] {
        let world = World::new(skill(PARENT), 2);
        let model = Scripted::new(move |_, batch| {
            if batch == empty {
                return "[]".into();
            }
            let run = batch.replace("reflection-", "run-");
            let operation = json!({"op": "insert", "at": "start", "text": "a"});
            json!([suggestion("edit-1", &run, "content", operation)]).to_string()
        });
        let (outcome, facts) = world.run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::CurrentCandidate { .. }),
            "{empty}: {}",
            class_of(&outcome)
        );
        assert_eq!(model.requests().len(), 2);
        assert!(
            facts
                .iter()
                .any(|fact| fact.kind == StageFactKind::TerminalCandidate)
        );
    }
}

// ---------------------------------------------------------------------------
// The conversion itself
// ---------------------------------------------------------------------------

fn convert(
    parent: &SkillSnapshot,
    operation: Value,
) -> Result<evo_core::skill_edit::SkillTextEdit> {
    let answer = json!([failure_edit(operation)]).to_string();
    let item = parse_model_suggestions(&answer)?.remove(0);
    item.into_edit_suggestion("reflection-failure", parent)
        .map(|suggestion| suggestion.edit)
}

#[test]
fn every_operation_locates_its_bytes_and_passes_the_compiler() {
    let parent = skill("甲乙丙丁");
    for (operation, expected) in [
        (
            json!({"op": "replace", "find": "乙", "text": "X"}),
            "甲X丙丁",
        ),
        (json!({"op": "delete", "find": "乙丙"}), "甲丁"),
        (
            json!({"op": "insert", "at": "start", "text": "X"}),
            "X甲乙丙丁",
        ),
        (
            json!({"op": "insert", "at": "end", "text": "X"}),
            "甲乙丙丁X",
        ),
        (
            json!({"op": "insert_before", "find": "丙", "text": "X"}),
            "甲乙X丙丁",
        ),
        (
            json!({"op": "insert_after", "find": "丙", "text": "X"}),
            "甲乙丙X丁",
        ),
    ] {
        let edit = convert(&parent, operation.clone()).unwrap();
        let context = TrustedEditContext::new(
            NAMESPACE,
            "profile",
            "skill",
            "v1",
            hash(b"approved-parent"),
            hash(b"baseline"),
            &parent,
            [source("run-failure")],
        )
        .unwrap();
        let mut batch = World::new(parent.clone(), 1).edit_template();
        batch.evidence.support = vec![source("run-failure")];
        batch.evidence.dependencies = vec![source("run-failure")];
        batch.edits = vec![edit];
        let compiled = compile_skill_edit_batch(&parent, &context, &batch, &[])
            .unwrap_or_else(|error| panic!("{operation}: {error}"));
        assert_eq!(compiled.output.content, expected, "{operation}");
    }
    // Overlapping occurrences count, and nothing is normalized.
    for parent in [skill("aaa"), skill("A a  a")] {
        assert!(matches!(
            convert(&parent, json!({"op": "delete", "find": "aa"})),
            Err(Error::Invalid(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// One service model per stage
// ---------------------------------------------------------------------------

fn stage_table(stages: &[ModelStage]) -> BTreeMap<ModelStage, (String, String)> {
    stages
        .iter()
        .map(|stage| {
            (
                *stage,
                (
                    hash(format!("model-{stage:?}").as_bytes()),
                    hash(format!("sampling-{stage:?}").as_bytes()),
                ),
            )
        })
        .collect()
}

const REFLECTIONS: [ModelStage; 2] = [ModelStage::ReflectFailure, ModelStage::ReflectSuccess];

/// Five suggestions for one batch, and the first of the pool when asked to rank.
fn five_then_rank() -> Scripted {
    Scripted::new(|request, _| {
        if request.stage == ModelStage::Rank {
            let pool: Vec<Value> = serde_json::from_str(&request.input[2].content).unwrap();
            return json!([pool[0]["id"]]).to_string();
        }
        let items: Vec<Value> = (0..5)
            .map(|index| {
                suggestion(
                    &format!("edit-{index}"),
                    "run-failure",
                    "content",
                    json!({"op": "insert", "at": "end", "text": format!("{index}")}),
                )
            })
            .collect();
        Value::Array(items).to_string()
    })
}

fn ranking_world() -> World {
    let mut world = World::new(skill(PARENT), 1);
    world.max_suggestions = 8;
    world.allow_rank_call = true;
    world
}

fn prepared_step(facts: &[StageFact]) -> &StageFact {
    facts
        .iter()
        .find(|fact| fact.kind == StageFactKind::StepPrepared)
        .unwrap()
}

#[tokio::test]
async fn each_call_is_frozen_with_the_models_of_its_own_stage() {
    let stages = stage_table(&[
        ModelStage::ReflectFailure,
        ModelStage::ReflectSuccess,
        ModelStage::Rank,
    ]);
    let model = five_then_rank();
    let (outcome, facts) = ranking_world().run_with(&model, Some(&stages)).await;
    assert!(
        matches!(outcome, OptimizationStepOutcome::CurrentCandidate { .. }),
        "{outcome:?}"
    );
    let requests = model.requests();
    assert_eq!(
        requests.iter().map(|r| r.stage).collect::<Vec<_>>(),
        [ModelStage::ReflectFailure, ModelStage::Rank]
    );
    for request in &requests {
        assert_eq!(
            (&request.model_digest, &request.sampling_digest),
            (&stages[&request.stage].0, &stages[&request.stage].1)
        );
    }
    // The step's own input covers the table.
    let prepared = prepared_step(&facts);
    assert_eq!(
        prepared.payload["stage_models"],
        serde_json::to_value(&stages).unwrap()
    );
}

#[tokio::test]
async fn an_empty_stage_table_changes_no_byte() {
    let plain_model = five_then_rank();
    let (_, plain) = ranking_world().run(&plain_model).await;
    let empty_model = five_then_rank();
    let (_, empty) = ranking_world()
        .run_with(&empty_model, Some(&BTreeMap::new()))
        .await;
    assert_eq!(
        serde_json::to_value(plain_model.requests()).unwrap(),
        serde_json::to_value(empty_model.requests()).unwrap()
    );
    for request in plain_model.requests() {
        assert_eq!(request.model_digest, hash(b"model"));
        assert_eq!(request.sampling_digest, hash(b"sampling"));
    }
    let digests = |facts: &[StageFact]| {
        facts
            .iter()
            .map(|fact| (fact.artifact_id.clone(), fact.input_digest.clone()))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(digests(&plain), digests(&empty));
    assert!(prepared_step(&empty).payload.get("stage_models").is_none());
    // Another table is another step input.
    let tabled_model = five_then_rank();
    let mut stages = stage_table(&REFLECTIONS);
    stages.extend(stage_table(&[ModelStage::Rank]));
    let (_, tabled) = ranking_world().run_with(&tabled_model, Some(&stages)).await;
    assert_ne!(
        prepared_step(&tabled).input_digest,
        prepared_step(&plain).input_digest
    );
}

#[tokio::test]
async fn a_stage_missing_from_the_table_is_refused_before_its_dispatch() {
    // Ranking is needed and has no entry: the reflection call was made, no rank call.
    let model = five_then_rank();
    let (outcome, facts) = ranking_world()
        .run_with(&model, Some(&stage_table(&REFLECTIONS)))
        .await;
    assert_eq!(class_of(&outcome), "step_error_conflict", "{outcome:?}");
    assert_eq!(
        model.requests().iter().map(|r| r.stage).collect::<Vec<_>>(),
        [ModelStage::ReflectFailure]
    );
    assert!(
        facts
            .iter()
            .all(|fact| fact.request_id.starts_with("optrank-").eq(&false))
    );

    // A reflection stage without an entry stops the step before any call, also
    // when an earlier batch has one.
    let mut world = World::new(skill(PARENT), 2);
    world.max_suggestions = 1;
    let model = answering(json!([]));
    let (outcome, _) = world
        .run_with(&model, Some(&stage_table(&[ModelStage::ReflectFailure])))
        .await;
    assert_eq!(class_of(&outcome), "step_error_conflict", "{outcome:?}");
    assert!(model.requests().is_empty());
}

// ---------------------------------------------------------------------------
// The ranking call
// ---------------------------------------------------------------------------

type RankResponse = dyn Fn(ModelRequest) -> ModelResponse + Send + Sync;

/// Reflection answers with a pool of seven suggestions; the ranking call gets
/// what `rank` says.
struct Ranker {
    pool: Scripted,
    rank: Box<RankResponse>,
    ranked: Mutex<Vec<ModelRequest>>,
}

impl Ranker {
    fn new(rank: impl Fn(ModelRequest) -> ModelResponse + Send + Sync + 'static) -> Self {
        Self {
            pool: Scripted::new(|_, _| {
                let big = "x".repeat(2100);
                let operations = [
                    json!({"op": "replace", "find": "打开", "text": "翻开"}),
                    json!({"op": "insert_after", "find": "账本", "text": "首页"}),
                    json!({"op": "replace", "find": "金额", "text": "日期"}),
                    json!({"op": "insert", "at": "end", "text": "结清。"}),
                    json!({"op": "delete", "find": "开"}),
                    json!({"op": "insert", "at": "start", "text": big}),
                    json!({"op": "insert_before", "find": "金额", "text": big}),
                ];
                let items = operations
                    .into_iter()
                    .enumerate()
                    .map(|(index, operation)| {
                        suggestion(
                            &format!("item-{index}"),
                            "run-failure",
                            "content",
                            operation,
                        )
                    });
                Value::Array(items.collect()).to_string()
            }),
            rank: Box::new(rank),
            ranked: Mutex::new(Vec::new()),
        }
    }

    fn answering(output: String) -> Self {
        Self::new(move |request| ModelResponse::Completed {
            request_id: request.request_id,
            response_id: "response-rank".into(),
            actual_model_digest: request.model_digest,
            input_digest: request.input_digest,
            output_digest: hash(output.as_bytes()),
            output: output.clone(),
            execution_receipt: rank_receipt(),
        })
    }

    fn ranked(&self) -> Vec<ModelRequest> {
        self.ranked.lock().unwrap().clone()
    }
}

fn rank_receipt() -> ModelExecutionReceipt {
    ModelExecutionReceipt {
        call_id: "call-rank".into(),
        dispatch_id: "dispatch-rank".into(),
        root_budget_id: "budget".into(),
        provider_request_id: "provider-rank".into(),
        usage_record_id: "usage-rank".into(),
        provenance: ModelExecutionProvenance::Fixture,
    }
}

#[async_trait]
impl ModelPort for Ranker {
    async fn dispatch_bound(
        &self,
        request: evo_engine::model::BoundModelRequest,
    ) -> Result<ModelResponse> {
        request.validate()?;
        self.dispatch(request.request).await
    }

    async fn dispatch_compiler_bound(
        &self,
        request: evo_engine::model::ReadBoundModelRequest,
    ) -> Result<ModelResponse> {
        request.validate()?;
        self.dispatch(request.request.clone()).await
    }

    async fn dispatch(&self, request: ModelRequest) -> Result<ModelResponse> {
        if request.stage != ModelStage::Rank {
            return self.pool.dispatch(request).await;
        }
        self.ranked.lock().unwrap().push(request.clone());
        Ok((self.rank)(request))
    }
}

fn pool_id(index: usize) -> String {
    format!("reflection-failure:item-{index}")
}

fn ids(indexes: &[usize]) -> String {
    json!(
        indexes
            .iter()
            .map(|index| pool_id(*index))
            .collect::<Vec<_>>()
    )
    .to_string()
}

/// No fact holds `text`, but for those of the kinds that keep the answer itself.
#[track_caller]
fn assert_kept_out(facts: &[StageFact], text: &str, answer_kinds: &[StageFactKind], name: &str) {
    for fact in facts {
        let stored = serde_json::to_string(fact).unwrap();
        if !answer_kinds.contains(&fact.kind) {
            assert!(!stored.contains(text), "{name}: {stored}");
        }
    }
}

#[tokio::test]
async fn the_ranking_request_ends_with_its_output_contract() {
    assert_eq!(
        hash(RANKING_CONTRACT_V1.as_bytes()),
        "22745dd8078a3b5ec2e3bc291033814c2fb157b9f425109f757dfd069034ec5e"
    );
    let model = Ranker::answering(ids(&[3]));
    let (_, facts) = ranking_world().run(&model).await;
    let request = &model.ranked()[0];
    assert_eq!(
        request
            .input
            .iter()
            .map(|part| part.label.as_str())
            .collect::<Vec<_>>(),
        [
            "generation-strategy",
            "parent-skill",
            "suggestion-pool",
            "rank-controls",
            "output-contract"
        ]
    );
    let last = &request.input[4];
    assert_eq!(last.role, evo_core::optimization::ModelInputRole::System);
    assert_eq!(last.content.as_bytes(), RANKING_CONTRACT_V1.as_bytes());
    let prepared = facts
        .iter()
        .find(|fact| {
            fact.kind == StageFactKind::RequestPrepared && fact.request_id == request.request_id
        })
        .unwrap();
    assert_eq!(
        fingerprint(&(&request.input, request.source_closure.as_slice())).unwrap(),
        prepared.input_digest
    );
}

#[tokio::test]
async fn one_to_four_ids_of_the_pool_are_applied_in_the_chosen_order() {
    for (chosen, content) in [
        (vec![4], "打账本。\n记金额。\n"),
        (vec![3, 1, 0, 2], "翻开账本首页。\n记日期。\n结清。"),
    ] {
        // Space around the array is still the array and nothing else.
        let model = Ranker::answering(format!("\n {}\n", ids(&chosen)));
        let (outcome, facts) = ranking_world().run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::CurrentCandidate { .. }),
            "{chosen:?}: {outcome:?}"
        );
        assert_eq!(model.ranked().len(), 1);
        assert_eq!(compiled_output(&facts).unwrap().content, content);
        let compiled = facts
            .iter()
            .find(|fact| fact.kind == StageFactKind::EditCompiled)
            .unwrap();
        assert_eq!(
            compiled.payload["merge"]["selected_suggestion_ids"],
            json!(
                chosen
                    .iter()
                    .map(|index| pool_id(*index))
                    .collect::<Vec<_>>()
            )
        );
    }
}

#[tokio::test]
async fn a_ranking_answer_that_is_no_list_of_pool_ids_is_shape_invalid() {
    let one = pool_id(0);
    let cases = [
        ("not json", format!("words of the model {MARK}")),
        ("broken json", format!("[\"{MARK}\"")),
        ("an object", json!({"ids": [one]}).to_string()),
        ("a string", json!(one).to_string()),
        ("a number as element", "[1]".into()),
        ("an object as element", json!([{"id": one}]).to_string()),
        ("empty array", "[]".into()),
        ("five ids", ids(&[0, 1, 2, 3, 4])),
        ("an id twice", ids(&[0, 0])),
        ("an id outside the pool", json!([one, MARK]).to_string()),
        ("an id without its batch", json!(["item-0"]).to_string()),
        ("text before", format!("{MARK} {}", ids(&[0]))),
        ("text after", format!("{} {MARK}", ids(&[0]))),
        ("a code fence", format!("```json\n{}\n```", ids(&[0]))),
    ];
    for (name, answer) in cases {
        let model = Ranker::answering(answer);
        let (outcome, facts) = ranking_world().run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::Rejected { .. }),
            "{name}: {outcome:?}"
        );
        assert_eq!(class_of(&outcome), "suggestion_shape_invalid", "{name}");
        assert_eq!(model.ranked().len(), 1, "{name}");
        assert!(compiled_output(&facts).is_none(), "{name}");
        assert_kept_out(
            &facts,
            MARK,
            &[
                StageFactKind::DispatchObserved,
                StageFactKind::ResponseObserved,
            ],
            name,
        );
    }
}

#[tokio::test]
async fn chosen_edits_that_do_not_fit_together_are_the_compilers_to_refuse() {
    for (name, chosen) in [("overlap", [0, 4]), ("over 4096 bytes", [5, 6])] {
        let model = Ranker::answering(ids(&chosen));
        let (outcome, _) = ranking_world().run(&model).await;
        assert_eq!(class_of(&outcome), "edit_compile_failed", "{name}");
    }
}

#[tokio::test]
async fn a_refused_ranking_call_is_classed_by_the_kind_of_the_refusal() {
    use ModelRejectionKind::*;
    for (kind, code) in [
        (Unauthorized, "model_rejected_unauthorized"),
        (BudgetUnavailable, "model_rejected_budget_unavailable"),
        (InvalidRequest, "model_rejected_invalid_request"),
        (ProviderRejected, "model_rejected_provider_rejected"),
        (
            CancelledBeforeDispatch,
            "model_rejected_cancelled_before_dispatch",
        ),
        (
            CancelledAfterDispatch,
            "model_rejected_cancelled_after_dispatch",
        ),
    ] {
        let model = Ranker::new(move |request| ModelResponse::Rejected {
            request_id: request.request_id,
            kind,
            reason: format!("provider words {MARK}"),
            dispatch: match kind {
                ProviderRejected | CancelledAfterDispatch => RejectedDispatch::Dispatched {
                    receipt: rank_receipt(),
                },
                _ => RejectedDispatch::NotDispatched,
            },
        });
        let (outcome, facts) = ranking_world().run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::Rejected { .. }),
            "{code}: {outcome:?}"
        );
        assert_eq!(class_of(&outcome), code);
        assert_eq!(model.ranked().len(), 1, "{code}");
        assert!(
            facts
                .iter()
                .any(|fact| fact.kind == StageFactKind::TerminalRejected),
            "{code}"
        );
        assert_kept_out(&facts, MARK, &[], code);
    }
}

/// The released reservation of a retired service reads as that refusal; a call
/// that was already sent does not, whatever its service is by then.
#[tokio::test]
async fn a_retired_ranking_service_is_told_apart_from_a_refused_call() {
    use ModelRejectionKind::*;
    for (sent, kind, code) in [
        (false, Unauthorized, "routing_service_retired"),
        (true, ProviderRejected, "model_rejected_provider_rejected"),
    ] {
        let model = Ranker::new(move |request| ModelResponse::Rejected {
            request_id: request.request_id,
            kind,
            reason: "broker_pre_dispatch_v1.routing_service_retired".into(),
            dispatch: if sent {
                RejectedDispatch::Dispatched {
                    receipt: rank_receipt(),
                }
            } else {
                RejectedDispatch::NotDispatched
            },
        });
        let (outcome, facts) = ranking_world().run(&model).await;
        assert!(
            matches!(outcome, OptimizationStepOutcome::Rejected { .. }),
            "{code}: {outcome:?}"
        );
        assert_eq!(class_of(&outcome), code);
        assert_eq!(model.ranked().len(), 1, "{code}");
        assert!(compiled_output(&facts).is_none(), "{code}");
    }
}

#[tokio::test]
async fn a_ranking_call_of_unknown_usage_leaves_the_step_uncertain() {
    let model = Ranker::new(|request| ModelResponse::Uncertain {
        request_id: request.request_id,
        dispatch_id: "dispatch-rank".into(),
        root_budget_id: "budget".into(),
        provider_request_id: None,
        usage_record_id: None,
    });
    let (outcome, _) = ranking_world().run(&model).await;
    assert!(
        matches!(outcome, OptimizationStepOutcome::Uncertain { .. }),
        "{outcome:?}"
    );
    assert_eq!(class_of(&outcome), "model_usage_unknown");
}

#[tokio::test]
async fn a_blank_or_oversized_ranking_answer_keeps_the_code_of_the_port() {
    for (name, answer) in [
        ("blank", " \n ".to_string()),
        ("over 256 KiB", format!("[\"{}\"]", "a".repeat(256 * 1024))),
    ] {
        let model = Ranker::answering(answer);
        let (outcome, _) = ranking_world().run(&model).await;
        assert_eq!(class_of(&outcome), "step_error_invalid", "{name}");
    }
}
