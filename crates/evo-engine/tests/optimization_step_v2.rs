//! End-to-end tests for optimization.step v2 admission, server-side compiler
//! derivation, parent selection, development.edit_template.register bind form,
//! automatic per-step control persistence, source/lineage admission bounds,
//! v1 retirement, and pre-claim revocation/watermark precedence
//! (plan2:D-107, plan2:D-122, plan2:D-123, plan2:H2-11, plan2:RV-26).

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{HostCapabilities, ImproverPatch, SkillPatch, SkillSnapshot};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, SkillFailureDiagnosis, TraceOutcome};
use evo_core::skill_edit::{
    EvidenceClosure, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    skill_snapshot_digest,
};
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::compiler_derivation::{OPTIMIZATION_STEP_V2_SCHEMA, parse_optimization_step_v2};
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::dispatch::{
    CommandError, ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementOutcome,
    OptimizationStepManagementRequest, command_refusal,
};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, TypedContentRef,
};
use evo_engine::release_store::{
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState,
};
use evo_engine::step_control::{
    ControlReadMode, StepControlOwner, StepOwnerKind, resolve_development_control_in_session,
    step_control_id,
};
use evo_storage::Store;
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use routed_world::{ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_world};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn norm_schema_cases_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/phase2/norms/n10a-dev-channel/vectors/schema-cases.json")
}

async fn sqlite_admission_counts(path: &std::path::Path) -> (i64, i64, i64, i64) {
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let jobs: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE kind = 'job'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let idempotency: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM idempotency")
        .fetch_one(&pool)
        .await
        .unwrap();
    let audit: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    let budget_calls: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
            .fetch_one(&pool)
            .await
            .unwrap();
    pool.close().await;
    (jobs, idempotency, audit, budget_calls)
}

async fn store_snapshot(store: &Store, ctx: &Context) -> Value {
    let mut s = store.session().await.unwrap();
    let mut objects = Vec::new();
    for kind in [
        "artifact",
        "job",
        "run",
        "pointer",
        "release",
        "formal_parent",
    ] {
        let mut cursor = None;
        loop {
            let rows = s.object_rows_page(ctx, kind, cursor).await.unwrap();
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                objects.push(json!({
                    "kind": kind,
                    "id": row.id,
                    "owner": row.owner,
                    "body": row.body,
                }));
            }
            cursor = rows.last().map(|r| r.rowid);
        }
    }
    let watermark = s.watermark(ctx).await.unwrap().map(|w| w.0);
    s.commit().await.unwrap();
    json!({
        "objects": objects,
        "watermark": watermark,
    })
}

async fn revoke_run(store: &Store, admin: &Context, run_id: &str, reason: &str) {
    LifecycleStore::begin_revoke(
        admin,
        store,
        TypedObjectRef {
            kind: "run".into(),
            id: run_id.into(),
        },
        reason,
        1_700_000_000,
    )
    .await
    .unwrap();
}

async fn unclaimed(store: Store, ctx: Context, operation: &str, payload: Value) -> ManagementJobV2 {
    let operation = operation.to_owned();
    let accepted = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let accepted = runtime.block_on(async {
            ManagementDispatcher::new(store, vec![ctx.clone()])
                .unwrap()
                .submit(&ctx, &operation, payload)
                .await
                .unwrap()
        });
        drop(runtime);
        accepted
    })
    .await
    .unwrap();
    assert_eq!(accepted.identity().state, ManagementJobState::Queued);
    assert_eq!(accepted.generation(), 0);
    match accepted {
        evo_engine::dispatch::VersionedManagementJob::V2(job) => job,
        _ => panic!("expected V2 management job"),
    }
}

async fn register_base_config_control(
    store: &Store,
    admin: &Context,
    id: &str,
    billing_scope: &str,
    root_budget_id: &str,
    environment_digest: &str,
    source_ids: Vec<String>,
) -> ConfigProjectionControlV1 {
    let control = ConfigProjectionControlV1::registered(
        id,
        admin.namespace(),
        billing_scope,
        root_budget_id,
        "dev-executor",
        "dev-grader",
        "optimizer",
        format!("{id}-manifest"),
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment_digest.into(),
        hash(b"rules"),
        hash(b"tools"),
        source_ids,
        1,
    )
    .unwrap();
    register_config_projection_control(admin, store, control.clone())
        .await
        .unwrap();
    control
}

async fn register_edit_template_cmd(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    template: &SkillEditBatch,
) -> String {
    let outcome = dispatcher
        .execute(
            admin,
            "development.edit_template.register",
            json!({
                "request_key": format!("tpl-{}", &fingerprint(template).unwrap()[..16]),
                "template": template,
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Command(val) = outcome else {
        panic!("expected command outcome");
    };
    val["edit_template_ref"].as_str().unwrap().to_owned()
}

async fn register_improver_patch_cmd(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    patch: &ImproverPatch,
) -> String {
    let outcome = dispatcher
        .execute(
            admin,
            "development.improver_patch.register",
            json!({
                "request_key": format!("patch-{}", &fingerprint(patch).unwrap()[..16]),
                "patch": patch,
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Command(val) = outcome else {
        panic!("expected command outcome");
    };
    val["improver_patch_ref"].as_str().unwrap().to_owned()
}

async fn grant_sources_cmd(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    run_ids: &[&str],
) -> String {
    let selection = SourceSelection {
        roots: vec![],
        run_ids: run_ids.iter().map(|id| (*id).to_owned()).collect(),
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let outcome = dispatcher
        .execute(
            admin,
            "optimization.source_selection.grant",
            json!({
                "request_key": format!("grant-{}", &fingerprint(&selection).unwrap()[..16]),
                "selection": selection,
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Command(val) = outcome else {
        panic!("expected command outcome");
    };
    val["source_selection_ref"].as_str().unwrap().to_owned()
}

fn assert_refusal(
    operation: &str,
    result: std::result::Result<ManagementOutcome, CommandError>,
    expected_status: u16,
    expected_code: &str,
) -> Option<serde_json::Map<String, Value>> {
    let err = result.expect_err("expected refusal");
    match command_refusal(operation, err) {
        Ok(refusal) => {
            assert_eq!(refusal.status, expected_status, "{refusal:?}");
            assert_eq!(refusal.code, expected_code, "{refusal:?}");
            refusal.details
        }
        Err(Error::Invalid(msg)) if msg == "invalid management payload" => {
            // `evo-http` maps `Error::Invalid(_)` directly to HTTP 400 `invalid_input`.
            assert_eq!(expected_status, 400, "unexpected status for {msg}");
            assert_eq!(expected_code, "invalid_input", "unexpected code for {msg}");
            None
        }
        Err(other) => panic!("expected registered CommandRefusal, got {other:?}"),
    }
}

async fn seed_trace(
    store: &Store,
    host: &Context,
    run_id: &str,
    outcome: TraceOutcome,
    diagnosis: Option<SkillFailureDiagnosis>,
) {
    let body = format!("trace-{run_id}").into_bytes();
    store_trace_authority(
        store,
        host,
        &StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: run_id.into(),
                body: body.clone(),
                parent_family: "family-a".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: run_id.into(),
                parent_family: "family-a".into(),
                source_digest: hash(&body),
                purpose: Purpose::Development,
                outcome,
                diagnosis,
                excerpt: String::from_utf8(body.clone()).unwrap(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: body.len(),
        },
    )
    .await
    .unwrap();
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    job_id: &str,
) -> ManagementJobV2 {
    for _ in 0..300 {
        let status = dispatcher.status(admin, job_id).await.unwrap();
        if matches!(
            status.identity().state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Blocked
                | ManagementJobState::Cancelled
        ) {
            return match status {
                evo_engine::dispatch::VersionedManagementJob::V2(j) => j,
                _ => panic!("expected V2 job"),
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("job {job_id} did not reach terminal state");
}

#[tokio::test]
async fn v2_request_schema_cases_and_v1_new_submit_refused_with_zero_writes() {
    let raw = std::fs::read_to_string(norm_schema_cases_path()).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let group = doc["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["schema"] == "schemas/optimization-step.v2.request.schema.json")
        .expect("optimization-step.v2.request schema group must exist");

    let mut bases = std::collections::BTreeMap::new();
    for pos in group["positives"].as_array().unwrap() {
        let name = pos["name"].as_str().unwrap();
        let instance = pos["instance"].clone();
        parse_optimization_step_v2(&instance)
            .unwrap_or_else(|e| panic!("positive {name} failed: {e:?}"));
        bases.insert(name.to_owned(), instance);
    }

    let table = RoutingTable::named("n", "v2s", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    let dispatcher =
        ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
    let before = store_snapshot(&world.store, &world.admin).await;

    // Every negative case in the frozen norm vector must fail with 400 invalid_input and 0 writes.
    for (idx, neg) in group["negatives"].as_array().unwrap().iter().enumerate() {
        let base_name = neg["base"].as_str().unwrap();
        let mut instance = bases[base_name].clone();
        let op = neg["op"].as_str().unwrap();
        let at = neg["at"].as_str().unwrap();
        match op {
            "root" => instance = neg["value"].clone(),
            "set" | "add" => {
                let parts: Vec<&str> = at.trim_start_matches('/').split('/').collect();
                let mut cur = &mut instance;
                for p in &parts[..parts.len() - 1] {
                    cur = cur.get_mut(*p).unwrap();
                }
                cur.as_object_mut()
                    .unwrap()
                    .insert(parts.last().unwrap().to_string(), neg["value"].clone());
            }
            "delete" => {
                let parts: Vec<&str> = at.trim_start_matches('/').split('/').collect();
                let mut cur = &mut instance;
                for p in &parts[..parts.len() - 1] {
                    cur = cur.get_mut(*p).unwrap();
                }
                cur.as_object_mut().unwrap().remove(*parts.last().unwrap());
            }
            other => panic!("unexpected op {other}"),
        }
        assert!(
            parse_optimization_step_v2(&instance).is_err(),
            "negative #{idx} ({neg:?}) unexpectedly parsed"
        );
        let res = dispatcher
            .execute(&world.admin, "optimization.step", instance)
            .await;
        assert_refusal("optimization.step", res, 400, "invalid_input");
    }

    // Explicit `parent: null` must also be refused with 400 invalid_input.
    let mut null_parent = bases["parent_omitted"].clone();
    null_parent["parent"] = Value::Null;
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(&world.admin, "optimization.step", null_parent)
            .await,
        400,
        "invalid_input",
    );

    // Extra `compiler` key on v2 must be refused with 400 invalid_input and 0 writes.
    let mut with_compiler = bases["parent_omitted"].clone();
    with_compiler["compiler"] = serde_json::to_value(&world.compiler).unwrap();
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(&world.admin, "optimization.step", with_compiler)
            .await,
        400,
        "invalid_input",
    );

    // New v1 submit without existing job must be refused with 400 invalid_input and 0 writes.
    let v1_req = world.v1_request.clone();
    assert_eq!(
        v1_req["schema_version"],
        "rsia.management.optimization_step.v1"
    );
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(&world.admin, "optimization.step", v1_req)
            .await,
        400,
        "invalid_input",
    );

    let after = store_snapshot(&world.store, &world.admin).await;
    assert_eq!(
        before, after,
        "all invalid/v1 submissions must perform zero writes"
    );
}

#[tokio::test]
async fn pre_upgrade_v1_job_replay_stop_and_precedence() {
    let table = RoutingTable::named("n", "v1p", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();

    async fn seed_v1_job(
        store: &Store,
        admin: &Context,
        v1_req_value: &Value,
        cancel_requested: bool,
    ) -> (String, Value) {
        #[derive(serde::Serialize)]
        struct TaggedV1<'a> {
            operation: &'static str,
            #[serde(flatten)]
            inner: &'a OptimizationStepManagementRequest,
        }
        let req: OptimizationStepManagementRequest =
            serde_json::from_value(v1_req_value.clone()).unwrap();
        let tagged = TaggedV1 {
            operation: "optimization_step",
            inner: &req,
        };
        let payload = serde_json::to_value(&tagged).unwrap();
        let payload_digest = fingerprint(&tagged).unwrap();
        let id_digest = hash(
            format!(
                "{}\0{}\0{}\0{}",
                admin.namespace(),
                admin.actor(),
                "optimization.step",
                req.request_key
            )
            .as_bytes(),
        );
        let job_id = format!("management-job-{}", &id_digest[..24]);
        let private_id = format!("management-input-{}", &id_digest[..24]);
        let private = json!({
            "id": private_id,
            "schema_version": "rsia.management_private_input.v1",
            "operation": "optimization.step",
            "payload_digest": payload_digest,
            "payload": payload,
        });
        let job = ManagementJobV2 {
            id: job_id.clone(),
            schema_version: "rsia.management_job.v2".into(),
            operation: "optimization.step".into(),
            request_key: req.request_key.clone(),
            payload_digest,
            owner_actor: admin.actor().into(),
            owner_role: admin.role(),
            state: ManagementJobState::Queued,
            step: "accepted".into(),
            private_input_ref: private_id.clone(),
            result: None,
            error_code: None,
            cancel_requested,
            lease_token: None,
            lease_until: 0,
            generation: 0,
            diagnostics: vec![],
            created_at: 1,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: Some(req.development_control_id.clone()),
        };
        let mut s = store.session().await.unwrap();
        s.put(admin, "artifact", &private_id, admin.actor(), &private)
            .await
            .unwrap();
        s.put_edge(
            admin,
            "artifact",
            &private_id,
            "artifact",
            &req.source_selection_ref,
        )
        .await
        .unwrap();
        s.put(admin, "job", &job_id, admin.actor(), &job)
            .await
            .unwrap();
        s.put_edge(admin, "job", &job_id, "artifact", &private_id)
            .await
            .unwrap();
        s.cache(
            admin,
            "optimization.step",
            &req.request_key,
            &tagged,
            &job_id,
            &job,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        (job_id, v1_req_value.clone())
    }

    // 1. Pre-upgrade unstarted v1 job: same-key replay succeeds; execution blocks with
    //    optimization_backend_unconfigured (NOT conflict for missing step control).
    let mut r1 = world.v1_request.clone();
    r1["request_key"] = json!("pre-upgrade-v1-normal");
    let (job_id_1, _) = seed_v1_job(&world.store, &world.admin, &r1, false).await;
    let replayed = dispatcher
        .execute(&world.admin, "optimization.step", r1.clone())
        .await
        .unwrap();
    let ManagementOutcome::Job(view) = replayed else {
        panic!("expected Job replay");
    };
    assert_eq!(view.id, job_id_1);

    // Same key with different v1 payload -> 409 conflict.
    let mut r1_diff = r1.clone();
    r1_diff["development_control_id"] = json!("other-control");
    let err = dispatcher
        .execute(&world.admin, "optimization.step", r1_diff)
        .await
        .expect_err("different payload under existing v1 key must fail");
    assert!(matches!(err, CommandError::Engine(Error::Conflict(_))));

    dispatcher.recover_pending().await.unwrap();
    let done1 = wait_terminal(&dispatcher, &world.admin, &job_id_1).await;
    assert_eq!(done1.state, ManagementJobState::Blocked, "{done1:?}");
    assert_eq!(done1.step, "optimization_backend_unconfigured");
    assert_eq!(
        done1.error_code.as_deref(),
        Some("optimization_backend_unconfigured")
    );
    // Must be blocked BEFORE claim (`PreUpgradeV1Blocked` pre-claim gate), never claimed
    // by a worker (generation remains 0, no lease token, zero `management.job.claim` audit
    // rows, zero reservations, zero HTTP requests).
    assert_eq!(
        done1.generation, 0,
        "pre-upgrade queued v1 job must be blocked before claim, got {done1:?}"
    );
    assert!(done1.lease_token.is_none(), "{done1:?}");
    assert_eq!(table.services.values().map(|s| s.count()).sum::<usize>(), 0);
    {
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
                .await
                .unwrap();
        let claim_audits: i64 = evo_storage::sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit \
             WHERE json_extract(payload, '$.operation') = 'management.job.claim' \
               AND json_extract(payload, '$.subject_id') = ?",
        )
        .bind(&job_id_1)
        .fetch_one(&pool)
        .await
        .unwrap();
        let budget_rows: i64 =
            evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;
        assert_eq!(
            claim_audits, 0,
            "pre-upgrade queued v1 job must never emit a management.job.claim audit row"
        );
        assert_eq!(budget_rows, 0);
    }

    // 2. Cancelled pre-upgrade v1 job -> Cancelled / cancelled wins over optimization_backend_unconfigured.
    let mut r2 = world.v1_request.clone();
    r2["request_key"] = json!("pre-upgrade-v1-cancelled");
    let (job_id_2, _) = seed_v1_job(&world.store, &world.admin, &r2, true).await;
    let disp2 = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();
    disp2.recover_pending().await.unwrap();
    let done2 = wait_terminal(&disp2, &world.admin, &job_id_2).await;
    assert_eq!(done2.state, ManagementJobState::Cancelled, "{done2:?}");
    assert_eq!(done2.error_code.as_deref(), Some("cancelled"));

    // 3. Revoked source on pre-upgrade v1 job -> Failed / source_revoked wins over optimization_backend_unconfigured.
    let mut r3 = world.v1_request.clone();
    r3["request_key"] = json!("pre-upgrade-v1-revoked");
    let (job_id_3, _) = seed_v1_job(&world.store, &world.admin, &r3, false).await;
    revoke_run(&world.store, &world.admin, "run-success", "revoked-v1-test").await;
    let disp3 = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();
    disp3.recover_pending().await.unwrap();
    let done3 = wait_terminal(&disp3, &world.admin, &job_id_3).await;
    assert_eq!(done3.state, ManagementJobState::Failed, "{done3:?}");
    assert_eq!(done3.error_code.as_deref(), Some("source_revoked"));
}

#[tokio::test]
async fn parent_selection_formal_dev_refusals_and_edit_template_bind() {
    let table = RoutingTable::named("n", "par", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    let env_digest = world.compiler.environment_digest.clone();
    let profile_id = world.compiler.profile.id.clone();
    let empty_root_digest = world.compiler.profile.parent_digest.clone();
    let baseline_digest = world.compiler.profile.baseline_digest.clone();

    let mut s = world.store.session().await.unwrap();
    let parent_sel: Value = s
        .need(&world.admin, "formal_parent", &empty_root_digest)
        .await
        .unwrap();
    let empty_root_id = parent_sel["authority"]["EmptyRoot"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let zero_bundle_digest = {
        let current = evo_engine::formal_authority::resolve_current_compiler_inputs(
            &mut s,
            &world.admin,
            &world.compiler,
        )
        .await
        .unwrap();
        current
            .compile(&SkillPatch::default(), &ImproverPatch::default())
            .unwrap()
            .digest
    };
    s.commit().await.unwrap();

    register_base_config_control(
        &world.store,
        &world.admin,
        "base-ctl",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    )
    .await;
    let dispatcher =
        ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
    let source_ref = grant_sources_cmd(&dispatcher, &world.admin, &["run-success"]).await;
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &world.admin, &ImproverPatch::default()).await;

    // 1. development.edit_template.register `bind` form succeeds on formal empty root (omitted parent).
    let bind_out = dispatcher
        .execute(
            &world.admin,
            "development.edit_template.register",
            json!({
                "request_key": "bind-formal-1",
                "bind": {
                    "profile_id": profile_id,
                    "skill_id": "skill-bind-new",
                    "skill_version": "v1",
                }
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Command(bind_val) = bind_out else {
        panic!("expected command outcome");
    };
    assert_eq!(bind_val["replayed"], false);
    assert_eq!(
        bind_val["scope"]["approved_parent_digest"],
        empty_root_digest
    );
    assert_eq!(bind_val["scope"]["safe_baseline_digest"], baseline_digest);
    assert_eq!(
        bind_val["scope"]["input_digest"],
        skill_snapshot_digest(&SkillSnapshot::empty()).unwrap()
    );
    assert_eq!(
        bind_val["scope"]["parent"],
        json!({"kind": "empty_root", "id": empty_root_id})
    );
    let template_ref = bind_val["edit_template_ref"].as_str().unwrap().to_owned();
    assert!(template_ref.starts_with("edtpl-"));

    // Verify no dependency edge was written from edit_template to parent.
    {
        let mut s = world.store.session().await.unwrap();
        let edges = s
            .dependency_edges(&world.admin, "artifact", &template_ref)
            .await
            .unwrap();
        s.commit().await.unwrap();
        assert!(
            edges.is_empty(),
            "edit_template bind must not write edges: {edges:?}"
        );
    }

    // Repeating bind with identical scope returns replayed = true and 0 writes.
    let snap_before_replay = store_snapshot(&world.store, &world.admin).await;
    let bind_replay = dispatcher
        .execute(
            &world.admin,
            "development.edit_template.register",
            json!({
                "request_key": "bind-formal-2",
                "bind": {
                    "profile_id": profile_id,
                    "skill_id": "skill-bind-new",
                    "skill_version": "v1",
                    "parent": {"kind": "empty_root", "id": empty_root_id},
                }
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Command(replay_val) = bind_replay else {
        panic!("expected command outcome");
    };
    assert_eq!(replay_val["replayed"], true);
    assert_eq!(replay_val["edit_template_ref"], template_ref);
    assert_eq!(
        snap_before_replay,
        store_snapshot(&world.store, &world.admin).await
    );

    // 2. Formal instance explicit `dev_candidate` -> 409 dev_channel_forbidden_formal_instance.
    let snap = store_snapshot(&world.store, &world.admin).await;
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-dev-cand-formal",
                    "profile_id": profile_id,
                    "parent": {"kind": "dev_candidate", "candidate_id": "cand_00000000000000000000000000000000"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "dev_channel_forbidden_formal_instance",
    );
    assert_refusal(
        "development.edit_template.register",
        dispatcher
            .execute(
                &world.admin,
                "development.edit_template.register",
                json!({
                    "request_key": "bind-dev-cand-formal",
                    "bind": {
                        "profile_id": profile_id,
                        "skill_id": "skill-a",
                        "skill_version": "v1",
                        "parent": {"kind": "dev_candidate", "candidate_id": "cand_00000000000000000000000000000000"},
                    }
                }),
            )
            .await,
        409,
        "dev_channel_forbidden_formal_instance",
    );

    // 3. Explicit nonexistent empty_root -> 409 step_inputs_mismatch {field:"parent", reason:"not_found"}.
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-missing-root",
                    "profile_id": profile_id,
                    "parent": {"kind": "empty_root", "id": "no-such-root"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "parent");
    assert_eq!(details["reason"], "not_found");

    // 4. Explicit empty_root bound to a DIFFERENT profile -> 409 step_inputs_mismatch {field:"parent", reason:"profile_mismatch"}.
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-profile-mismatch",
                    "profile_id": "other-profile-id",
                    "parent": {"kind": "empty_root", "id": empty_root_id},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "parent");
    assert_eq!(details["reason"], "profile_mismatch");

    // 5. Explicit nonexistent approved_release -> 409 step_inputs_mismatch {field:"parent", reason:"not_found"}.
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-missing-rel",
                    "profile_id": profile_id,
                    "parent": {"kind": "approved_release", "release_id": "rel-missing"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "parent");
    assert_eq!(details["reason"], "not_found");
    assert_eq!(snap, store_snapshot(&world.store, &world.admin).await);

    // 6. Formal instance with active release (H2-11(15)):
    //    omitted parent AND explicit approved_release both return 409 parent_release_unusable / release_parent_unsupported,
    //    while explicit empty_root is accepted!
    {
        let mut s = world.store.session().await.unwrap();
        let release = PersistentRelease {
            id: "rel-active-1".into(),
            schema_version: evo_engine::release_store::PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: "cand-rel-1".into(),
            bundle_digest: zero_bundle_digest.clone(),
            environment_digest: env_digest.clone(),
            profile_id: profile_id.clone(),
            parent_digest: empty_root_digest.clone(),
            baseline_bundle_digest: baseline_digest.clone(),
            report_id: "rep-1".into(),
            report_digest: hash(b"rep-1"),
            proposer_actor: "optimizer".into(),
            evaluator_actor: "dev-grader".into(),
            approved_by: world.admin.actor().into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: None,
        };
        let rel_val = serde_json::to_value(&release).unwrap();
        s.put(
            &world.admin,
            "release",
            &release.id,
            world.admin.actor(),
            &release,
        )
        .await
        .unwrap();
        let rel_op = format!(
            "formal.admin.content.v1.{}",
            fingerprint(&(world.admin.namespace(), "release", release.id.as_str())).unwrap()
        );
        let rel_ent = fingerprint(&(
            world.admin.namespace(),
            "release",
            release.id.as_str(),
            evo_core::canonical_fingerprint(&rel_val).unwrap(),
        ))
        .unwrap();
        s.audit(&world.admin, &rel_op, &rel_ent).await.unwrap();
        let pointer = PersistentProfilePointer {
            id: format!("profile-pointer-{profile_id}"),
            schema_version: "rsia.profile_pointer.v1".into(),
            profile_id: profile_id.clone(),
            active_release_id: Some(release.id.clone()),
            active_bundle_digest: Some(zero_bundle_digest.clone()),
            epoch: 1,
        };
        let ptr_val = serde_json::to_value(&pointer).unwrap();
        s.put(
            &world.admin,
            "pointer",
            &pointer.id,
            world.admin.actor(),
            &pointer,
        )
        .await
        .unwrap();
        let op = format!(
            "formal.admin.content.v1.{}",
            fingerprint(&(world.admin.namespace(), "pointer", pointer.id.as_str())).unwrap()
        );
        let ent = fingerprint(&(
            world.admin.namespace(),
            "pointer",
            pointer.id.as_str(),
            evo_core::canonical_fingerprint(&ptr_val).unwrap(),
        ))
        .unwrap();
        s.audit(&world.admin, &op, &ent).await.unwrap();
        s.commit().await.unwrap();
    }

    let before_rel_refusal = store_snapshot(&world.store, &world.admin).await;
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-active-rel-omitted",
                    "profile_id": profile_id,
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "parent_release_unusable",
    )
    .unwrap();
    assert_eq!(details["release_id"], "rel-active-1");
    assert_eq!(details["reason"], "release_parent_unsupported");

    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-active-rel-explicit",
                    "profile_id": profile_id,
                    "parent": {"kind": "approved_release", "release_id": "rel-active-1"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "parent_release_unusable",
    )
    .unwrap();
    assert_eq!(details["release_id"], "rel-active-1");
    assert_eq!(details["reason"], "release_parent_unsupported");

    // Cross-profile approved_release also returns parent_release_unusable /
    // release_parent_unsupported (never step_inputs_mismatch).
    let cross_profile_details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-active-rel-cross-profile",
                    "profile_id": "other-profile-id",
                    "parent": {"kind": "approved_release", "release_id": "rel-active-1"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
        409,
        "parent_release_unusable",
    )
    .unwrap();
    assert_eq!(cross_profile_details["release_id"], "rel-active-1");
    assert_eq!(
        cross_profile_details["reason"],
        "release_parent_unsupported"
    );
    assert_eq!(
        before_rel_refusal,
        store_snapshot(&world.store, &world.admin).await
    );

    // Explicit empty_root succeeds even when an active release exists!
    let accepted = dispatcher
        .execute(
            &world.admin,
            "optimization.step",
            json!({
                "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                "request_key": "ok-explicit-empty-root-despite-active",
                "profile_id": profile_id,
                "parent": {"kind": "empty_root", "id": empty_root_id},
                "source_selection_ref": source_ref,
                "edit_template_ref": template_ref,
                "improver_patch_ref": patch_ref,
                "development_control_id": "base-ctl",
            }),
        )
        .await
        .unwrap();
    assert!(matches!(accepted, ManagementOutcome::Job(_)));

    // 7. Two valid empty roots on a formal profile without active release -> 409 parent_ambiguous.
    {
        let world2 = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
        let p2 = world2.compiler.profile.id.clone();
        let parent_d2 = world2.compiler.profile.parent_digest.clone();
        let mut s = world2.store.session().await.unwrap();
        let sel: Value = s
            .need(&world2.admin, "formal_parent", &parent_d2)
            .await
            .unwrap();
        let root1_id = sel["authority"]["EmptyRoot"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut root2: EmptyRootAuthorization =
            s.need(&world2.admin, "artifact", &root1_id).await.unwrap();
        root2.id = format!("{root1_id}-second");
        s.commit().await.unwrap();
        let root2_author = Context::new("n", &root2.authorized_by, Role::Admin).unwrap();
        let root2_digest =
            FormalRegistry::authorize_empty_root(&root2_author, &world2.store, root2.clone())
                .await
                .unwrap();
        let mut compiler2 = world2.compiler.clone();
        compiler2.profile.parent_digest = root2_digest;
        let mut s = world2.store.session().await.unwrap();
        compile_current_in_session(
            &mut s,
            &world2.admin,
            &compiler2,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let disp2 =
            ManagementDispatcher::new(world2.store.clone(), vec![world2.admin.clone()]).unwrap();
        assert_refusal(
            "development.edit_template.register",
            disp2
                .execute(
                    &world2.admin,
                    "development.edit_template.register",
                    json!({
                        "request_key": "bind-ambiguous",
                        "bind": {
                            "profile_id": p2,
                            "skill_id": "skill-a",
                            "skill_version": "v1",
                        }
                    }),
                )
                .await,
            409,
            "parent_ambiguous",
        );
    }

    // 8. Missing zero-skill bundle -> 409 zero_skill_bundle_missing (explicit and omitted).
    {
        let world3 = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
        let p3 = world3.compiler.profile.id.clone();
        let parent_d3 = world3.compiler.profile.parent_digest.clone();
        let mut s = world3.store.session().await.unwrap();
        let sel: Value = s
            .need(&world3.admin, "formal_parent", &parent_d3)
            .await
            .unwrap();
        let root3_id = sel["authority"]["EmptyRoot"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let cur3 = evo_engine::formal_authority::resolve_current_compiler_inputs(
            &mut s,
            &world3.admin,
            &world3.compiler,
        )
        .await
        .unwrap();
        let zero3 = cur3
            .compile(&SkillPatch::default(), &ImproverPatch::default())
            .unwrap();
        let bundle_id = format!("formal-bundle-{}", zero3.digest);
        s.put(
            &world3.admin,
            "artifact",
            &bundle_id,
            world3.admin.actor(),
            &json!({"corrupted": true}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        let disp3 =
            ManagementDispatcher::new(world3.store.clone(), vec![world3.admin.clone()]).unwrap();
        assert_refusal(
            "development.edit_template.register",
            disp3
                .execute(
                    &world3.admin,
                    "development.edit_template.register",
                    json!({
                        "request_key": "bind-missing-zero-explicit",
                        "bind": {
                            "profile_id": p3,
                            "skill_id": "skill-a",
                            "skill_version": "v1",
                            "parent": {"kind": "empty_root", "id": root3_id},
                        }
                    }),
                )
                .await,
            409,
            "zero_skill_bundle_missing",
        );
        assert_refusal(
            "development.edit_template.register",
            disp3
                .execute(
                    &world3.admin,
                    "development.edit_template.register",
                    json!({
                        "request_key": "bind-missing-zero-omitted",
                        "bind": {
                            "profile_id": p3,
                            "skill_id": "skill-a",
                            "skill_version": "v1",
                        }
                    }),
                )
                .await,
            409,
            "zero_skill_bundle_missing",
        );
    }

    // 9. Dev instance (formal_host_count == 0): ALL v2 optimization.step forms
    //    (omitted, approved_release, empty_root, dev_candidate) MUST fail closed
    //    with zero writes and zero budget rows until dev-mode vectors land.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("dev.sqlite3")).await.unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut s = store.session().await.unwrap();
        assert_eq!(
            s.count_formal_host_registrations_instance().await.unwrap(),
            0
        );
        s.bump_watermark(&admin, "dev-init").await.unwrap();
        s.commit().await.unwrap();
        let disp = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let before_dev = store_snapshot(&store, &admin).await;

        let details = assert_refusal(
            "optimization.step",
            disp.execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "dev-v2-approved-rel",
                    "profile_id": "default",
                    "parent": {"kind": "approved_release", "release_id": "rel-1"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
            409,
            "step_inputs_mismatch",
        )
        .unwrap();
        assert_eq!(details["field"], "parent");
        assert_eq!(details["reason"], "kind_not_allowed");

        let details = assert_refusal(
            "optimization.step",
            disp.execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "dev-v2-empty-root",
                    "profile_id": "default",
                    "parent": {"kind": "empty_root", "id": "dev-root-1"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
            409,
            "step_inputs_mismatch",
        )
        .unwrap();
        assert_eq!(details["field"], "parent");
        assert_eq!(details["reason"], "not_found");

        let details = assert_refusal(
            "optimization.step",
            disp.execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "dev-v2-dev-cand",
                    "profile_id": "default",
                    "parent": {"kind": "dev_candidate", "candidate_id": "cand-1"},
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
            409,
            "step_inputs_mismatch",
        )
        .unwrap();
        assert_eq!(details["field"], "parent");
        assert_eq!(details["reason"], "not_found");

        assert_refusal(
            "optimization.step",
            disp.execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "dev-v2-omitted",
                    "profile_id": "default",
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "base-ctl",
                }),
            )
            .await,
            409,
            "zero_skill_bundle_missing",
        );

        assert_eq!(
            before_dev,
            store_snapshot(&store, &admin).await,
            "dev instance must reject all v2 optimization.step with zero writes"
        );
    }
}

#[tokio::test]
async fn admission_controls_source_limits_template_scope_and_lineage_256_gate() {
    let table = RoutingTable::named("n", "adm", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    let host = Context::new("n", "host", Role::Host).unwrap();
    let env_digest = world.compiler.environment_digest.clone();
    let profile_id = world.compiler.profile.id.clone();
    let parent_digest = world.compiler.profile.parent_digest.clone();
    let baseline_digest = world.compiler.profile.baseline_digest.clone();

    let dispatcher =
        ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
    register_base_config_control(
        &world.store,
        &world.admin,
        "good-base",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    )
    .await;
    register_base_config_control(
        &world.store,
        &world.admin,
        "nonempty-sources-base",
        "management-scope",
        "management-root",
        &env_digest,
        vec!["run-success".into()],
    )
    .await;
    let source_ref = grant_sources_cmd(&dispatcher, &world.admin, &["run-success"]).await;
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &world.admin, &ImproverPatch::default()).await;
    let valid_template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: "n".into(),
        profile_id: profile_id.clone(),
        skill_id: "skill-a".into(),
        skill_version: "v1".into(),
        input_digest: skill_snapshot_digest(&SkillSnapshot::empty()).unwrap(),
        approved_parent_digest: parent_digest.clone(),
        safe_baseline_digest: baseline_digest.clone(),
        evidence: EvidenceClosure {
            support: vec![],
            counterexamples: vec![],
            dependencies: vec![],
        },
        edits: vec![],
    };
    let template_ref = register_edit_template_cmd(&dispatcher, &world.admin, &valid_template).await;

    // 0. Absent base development control -> 409 step_inputs_mismatch
    //    {"field":"control_sources","reason":"not_found"} with zero writes
    //    (0 jobs, 0 idempotency, 0 audit, 0 budget calls, 0 fixture calls);
    //    registering the control afterward lets the exact same request_key succeed as new.
    let absent_req = json!({
        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
        "request_key": "ref-absent-ctl",
        "profile_id": profile_id,
        "source_selection_ref": source_ref,
        "edit_template_ref": template_ref,
        "improver_patch_ref": patch_ref,
        "development_control_id": "no-such-base-ctl",
    });
    let snap = store_snapshot(&world.store, &world.admin).await;
    let counts_before = sqlite_admission_counts(&world.path).await;
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(&world.admin, "optimization.step", absent_req.clone())
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "control_sources");
    assert_eq!(details["reason"], "not_found");
    assert_eq!(snap, store_snapshot(&world.store, &world.admin).await);
    assert_eq!(
        sqlite_admission_counts(&world.path).await,
        counts_before,
        "absent base control refusal must not write jobs, idempotency, audit, or budget rows"
    );
    assert_eq!(counts_before.3, 0);
    assert_eq!(table.services["reflection"].count(), 0);

    register_base_config_control(
        &world.store,
        &world.admin,
        "no-such-base-ctl",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    )
    .await;
    let resubmitted = dispatcher
        .execute(&world.admin, "optimization.step", absent_req)
        .await
        .unwrap();
    let ManagementOutcome::Job(resubmitted_view) = resubmitted else {
        panic!("expected same request_key to be accepted as a new job after registering control");
    };
    let _ = wait_terminal(&dispatcher, &world.admin, &resubmitted_view.id).await;
    let snap = store_snapshot(&world.store, &world.admin).await;

    // 1. Base control with non-empty source_ids -> 409 step_inputs_mismatch {field:"control_sources"}.
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-ctl-sources",
                    "profile_id": profile_id,
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "nonempty-sources-base",
                }),
            )
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "control_sources");
    assert_eq!(snap, store_snapshot(&world.store, &world.admin).await);

    // 2. Base control whose code digest differs from current build (self-consistent) -> 409 development_control_code_changed.
    {
        let mut stale = ConfigProjectionControlV1::registered(
            "stale-build-ctl",
            "n",
            "management-scope",
            "management-root",
            "dev-executor",
            "dev-grader",
            "optimizer",
            "stale-manifest",
            vec![
                ConfigProjectionTaskV1::registered(
                    "family-a",
                    json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
                )
                .unwrap(),
            ],
            env_digest.clone(),
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .unwrap();
        stale.target_digest = hash(b"previous-build-target");
        let sid =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &stale.id)
                .unwrap();
        let envelope = json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "id": sid,
            "record_kind": evo_engine::development::CONTROL_KIND,
            "payload": stale,
        });
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &sid,
            world.admin.actor(),
            &envelope,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-stale-build",
                    "profile_id": profile_id,
                    "source_selection_ref": source_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "stale-build-ctl",
                }),
            )
            .await,
        409,
        "development_control_code_changed",
    );

    // 3. Edit template scope mismatches -> 409 step_inputs_mismatch {field:"edit_template.<name>"}.
    type TemplateMutator = Box<dyn Fn(&mut SkillEditBatch)>;
    let cases: Vec<(&str, TemplateMutator)> = vec![
        (
            "profile_id",
            Box::new(|t| t.profile_id = "other-profile".into()),
        ),
        (
            "input_digest",
            Box::new(|t| t.input_digest = hash(b"wrong-input")),
        ),
        (
            "approved_parent_digest",
            Box::new(|t| t.approved_parent_digest = hash(b"wrong-parent")),
        ),
        (
            "safe_baseline_digest",
            Box::new(|t| t.safe_baseline_digest = hash(b"wrong-baseline")),
        ),
    ];
    for (field, mutate) in cases {
        let mut bad = valid_template.clone();
        mutate(&mut bad);
        let bad_ref = register_edit_template_cmd(&dispatcher, &world.admin, &bad).await;
        let details = assert_refusal(
            "optimization.step",
            dispatcher
                .execute(
                    &world.admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": format!("ref-tpl-{field}"),
                        "profile_id": profile_id,
                        "source_selection_ref": source_ref,
                        "edit_template_ref": bad_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "good-base",
                    }),
                )
                .await,
            409,
            "step_inputs_mismatch",
        )
        .unwrap();
        assert_eq!(details["field"], format!("edit_template.{field}"));
    }

    // 4. judge_step_sources: 9 success runs -> 400 invalid_input {limit_name:"reflection_batch_traces", limit:8, actual:9};
    //    17 runs -> 400 invalid_input {limit_name:"step_sources", limit:16, actual:17};
    //    0 runs (hand-seeded grant) -> 400 invalid_input {limit_name:"step_sources", limit:16, actual:0}.
    let mut ids_17 = Vec::new();
    for i in 0..17 {
        let id = format!("s-run-{i:02}");
        seed_trace(&world.store, &host, &id, TraceOutcome::Success, None).await;
        ids_17.push(id);
    }
    let refs_9: Vec<&str> = ids_17.iter().take(9).map(String::as_str).collect();
    let grant_9 = grant_sources_cmd(&dispatcher, &world.admin, &refs_9).await;
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-batch-9",
                    "profile_id": profile_id,
                    "source_selection_ref": grant_9,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "good-base",
                }),
            )
            .await,
        400,
        "invalid_input",
    )
    .unwrap();
    assert_eq!(details["limit_name"], "reflection_batch_traces");
    assert_eq!(details["limit"], 8);
    assert_eq!(details["actual"], 9);

    let refs_17: Vec<&str> = ids_17.iter().map(String::as_str).collect();
    let grant_17 = grant_sources_cmd(&dispatcher, &world.admin, &refs_17).await;
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-step-17",
                    "profile_id": profile_id,
                    "source_selection_ref": grant_17,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "good-base",
                }),
            )
            .await,
        400,
        "invalid_input",
    )
    .unwrap();
    assert_eq!(details["limit_name"], "step_sources");
    assert_eq!(details["limit"], 16);
    assert_eq!(details["actual"], 17);

    let empty_sel = SourceSelection {
        roots: vec![],
        run_ids: vec![],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let empty_grant_ref = format!("optgrant-{}", fingerprint(&empty_sel).unwrap());
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &empty_grant_ref,
            world.admin.actor(),
            &empty_sel,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let details = assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-step-0",
                    "profile_id": profile_id,
                    "source_selection_ref": empty_grant_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "good-base",
                }),
            )
            .await,
        400,
        "invalid_input",
    )
    .unwrap();
    assert_eq!(details["limit_name"], "step_sources");
    assert_eq!(details["limit"], 16);
    assert_eq!(details["actual"], 0);

    // 5. Submit-time source revocation -> 409 source_revoked (NOT generic conflict), 0 writes.
    seed_trace(
        &world.store,
        &host,
        "run-to-revoke",
        TraceOutcome::Success,
        None,
    )
    .await;
    let rev_grant = grant_sources_cmd(&dispatcher, &world.admin, &["run-to-revoke"]).await;
    revoke_run(
        &world.store,
        &world.admin,
        "run-to-revoke",
        "test-submit-revoke",
    )
    .await;
    let before_rev = store_snapshot(&world.store, &world.admin).await;
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &world.admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "ref-revoked-submit",
                    "profile_id": profile_id,
                    "source_selection_ref": rev_grant,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "good-base",
                }),
            )
            .await,
        409,
        "source_revoked",
    );
    assert_eq!(before_rev, store_snapshot(&world.store, &world.admin).await);

    // 6. Lineage >256 sources admission gate (W7 Gap #13):
    //    Seed a formal profile whose dependencies pull 256 runs into the compiler binding closure,
    //    then select 1 distinct new run -> total union = 257 -> 409 lineage_limit_exceeded!
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("lineage256.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let host = Context::new("n", "host", Role::Host).unwrap();
        let mut s = store.session().await.unwrap();
        s.bump_watermark(&admin, "init-256").await.unwrap();
        s.commit().await.unwrap();
        let mut dep_refs = Vec::new();
        for i in 0..256 {
            let id = format!("closure-run-{i:03}");
            seed_trace(&store, &host, &id, TraceOutcome::Success, None).await;
            let mut s = store.session().await.unwrap();
            let row = s.object_row(&admin, "run", &id).await.unwrap().unwrap();
            let body: Value = serde_json::from_str(&row.body).unwrap();
            s.commit().await.unwrap();
            dep_refs.push(TypedContentRef {
                kind: "run".into(),
                id,
                schema_version: body["schema_version"].as_str().unwrap().into(),
                content_digest: fingerprint(&body).unwrap(),
            });
        }
        seed_trace(&store, &host, "extra-step-run", TraceOutcome::Success, None).await;

        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let env = hash(b"env-256");
        let mut fx = trusted_compiler_inputs::inputs(
            "n",
            "prof-256",
            SkillSnapshot {
                content: "base".into(),
                applicability: "a".into(),
                counterexample: "c".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            },
            Strategy::default(),
            caps,
            &env,
        );
        fx.frozen.dependencies = dep_refs;
        fx.root.profile_digest = fingerprint(&fx.frozen).unwrap();
        fx.profile.parent_digest = fx.root.digest().unwrap();
        fx.profile.baseline_digest = fx.frozen.baseline_digest().unwrap();
        trusted_compiler_inputs::install(&store, &fx).await.unwrap();

        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-256".into(),
                    billing_scope: "scope-256".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "p".into(),
                    payment_subject: "sub".into(),
                    authorization_receipt_digest: hash(b"rec"),
                    per_call_cap_micros: 1000,
                    total_limit_micros: 100_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        register_base_config_control(
            &store,
            &admin,
            "ctl-256",
            "scope-256",
            "root-256",
            &env,
            vec![],
        )
        .await;
        let compiler256 = CompilerInputRequest {
            profile: fx.profile.clone(),
            search_parent: fx.root.skill.clone(),
            baseline: fx.frozen.baseline_skill.clone(),
            search_parent_strategy: fx.root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: fx.frozen.baseline_strategy.clone(),
            capabilities: fx.frozen.capabilities.clone(),
            environment_digest: env.clone(),
            purpose: Purpose::Development,
            revoke_watermark: 1,
        };
        let mut s = store.session().await.unwrap();
        compile_current_in_session(
            &mut s,
            &admin,
            &compiler256,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let disp256 = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let bind_out = disp256
            .execute(
                &admin,
                "development.edit_template.register",
                json!({
                    "request_key": "bind-256",
                    "bind": {"profile_id": "prof-256", "skill_id": "sk", "skill_version": "v1"},
                }),
            )
            .await
            .unwrap();
        let ManagementOutcome::Command(bv) = bind_out else {
            panic!()
        };
        let tpl_ref = bv["edit_template_ref"].as_str().unwrap().to_owned();
        let patch_ref =
            register_improver_patch_cmd(&disp256, &admin, &ImproverPatch::default()).await;

        // Selecting a run already in the 256-run closure keeps total == 256 -> ACCEPTED!
        let grant_256 = grant_sources_cmd(&disp256, &admin, &["closure-run-000"]).await;
        let ok_256 = disp256
            .execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "accept-256",
                    "profile_id": "prof-256",
                    "source_selection_ref": grant_256,
                    "edit_template_ref": tpl_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "ctl-256",
                }),
            )
            .await
            .unwrap();
        let ManagementOutcome::Job(ok_256_view) = ok_256 else {
            panic!("expected accepted 256-source job");
        };
        let _ = wait_terminal(&disp256, &admin, &ok_256_view.id).await;

        // Selecting a 257th distinct run -> 409 lineage_limit_exceeded {limit_name:"lineage_sources", limit:256, actual:257}, 0 writes!
        let grant_257 = grant_sources_cmd(&disp256, &admin, &["extra-step-run"]).await;
        let before_257 = store_snapshot(&store, &admin).await;
        let details = assert_refusal(
            "optimization.step",
            disp256
                .execute(
                    &admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": "refuse-257",
                        "profile_id": "prof-256",
                        "source_selection_ref": grant_257,
                        "edit_template_ref": tpl_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "ctl-256",
                    }),
                )
                .await,
            409,
            "lineage_limit_exceeded",
        )
        .unwrap();
        assert_eq!(details["limit_name"], "lineage_sources");
        assert_eq!(details["limit"], 256);
        assert_eq!(details["actual"], 257);
        assert_eq!(before_257, store_snapshot(&store, &admin).await);
    }
}

#[tokio::test]
async fn v2_admission_step_control_separation_and_deterministic_pre_claim_gates() {
    let table = RoutingTable::named("n", "v2ok", "scoring", &ROUTED_SLOTS, 200, 1_500_000);

    // Helper: construct a fresh formal world with a queued (unclaimed) v2 optimization.step job.
    async fn setup_queued_v2(
        table: &RoutingTable,
        key: &str,
    ) -> (routed_world::PaidWorld, ManagementJobV2, String, Value) {
        let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
        let host = Context::new("n", "host", Role::Host).unwrap();
        seed_trace(
            &world.store,
            &host,
            "unrelated-run",
            TraceOutcome::Success,
            None,
        )
        .await;
        let env_digest = world.compiler.environment_digest.clone();
        let profile_id = world.compiler.profile.id.clone();
        register_base_config_control(
            &world.store,
            &world.admin,
            "v2-base-ctl",
            "management-scope",
            "management-root",
            &env_digest,
            vec![],
        )
        .await;
        let cmd_disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        let source_ref = grant_sources_cmd(&cmd_disp, &world.admin, &["run-success"]).await;
        let patch_ref =
            register_improver_patch_cmd(&cmd_disp, &world.admin, &ImproverPatch::default()).await;
        let ManagementOutcome::Command(bind_val) = cmd_disp
            .execute(
                &world.admin,
                "development.edit_template.register",
                json!({
                    "request_key": format!("bind-{key}"),
                    "bind": {"profile_id": profile_id, "skill_id": "skill-a", "skill_version": "v1"},
                }),
            )
            .await
            .unwrap()
        else {
            panic!()
        };
        let template_ref = bind_val["edit_template_ref"].as_str().unwrap().to_owned();
        let v2_req = json!({
            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
            "request_key": key,
            "profile_id": profile_id,
            "source_selection_ref": source_ref,
            "edit_template_ref": template_ref,
            "improver_patch_ref": patch_ref,
            "development_control_id": "v2-base-ctl",
        });
        let job = unclaimed(
            world.store.clone(),
            world.admin.clone(),
            "optimization.step",
            v2_req.clone(),
        )
        .await;
        let step_id = step_control_id(
            "n",
            "v2-base-ctl",
            &StepControlOwner {
                kind: StepOwnerKind::Job,
                id: job.id.clone(),
            },
        )
        .unwrap();
        (world, job, step_id, v2_req)
    }

    // 1. Inspect persisted private input v2, exact 7 artifact edges, base vs step control separation,
    //    and same-key replay across watermark bump -> then pre-claim revoke_watermark_changed!
    {
        let (world, job, expected_step_id, v2_req) = setup_queued_v2(&table, "v2-wm-change").await;
        assert_eq!(
            job.development_control_id.as_deref(),
            Some("v2-base-ctl"),
            "ManagementJobV2.development_control_id must remain the base control id"
        );
        assert_ne!(
            job.development_control_id.as_deref(),
            Some(expected_step_id.as_str()),
            "base control id and step control id must never be conflated"
        );
        {
            let mut s = world.store.session().await.unwrap();
            let priv_val: Value = s
                .need(&world.admin, "artifact", &job.private_input_ref)
                .await
                .unwrap();
            assert_eq!(priv_val.as_object().unwrap().len(), 7);
            assert_eq!(
                priv_val["schema_version"],
                "rsia.management_private_input.v2"
            );
            assert_eq!(priv_val["operation"], "optimization.step");
            assert_eq!(priv_val["payload"]["operation"], "optimization_step");
            assert_eq!(priv_val["step_control_id"], expected_step_id);
            assert_eq!(
                priv_val["derived"]["compiler"]["expected_parent_strategy_digest"],
                Value::Null
            );
            assert_eq!(priv_val["derived"]["parent"]["kind"], "empty_root");
            let edges = s
                .dependency_edges(&world.admin, "artifact", &job.private_input_ref)
                .await
                .unwrap();
            assert_eq!(
                edges.len(),
                7,
                "v2 private input must have 7 artifact edges: {edges:?}"
            );
            assert!(edges.iter().all(|(kind, _)| kind == "artifact"));
            let resolved_ctl = resolve_development_control_in_session(
                &mut s,
                &world.admin,
                &expected_step_id,
                ControlReadMode::RequireLiveSources,
            )
            .await
            .unwrap();
            assert_eq!(resolved_ctl.source_ids, vec!["run-success".to_owned()]);
            assert_eq!(resolved_ctl.base_control_id, "v2-base-ctl");
            assert!(resolved_ctl.step_control.is_some());
            s.commit().await.unwrap();
        }

        // Revoke UNRELATED run -> advances watermark while all step dependencies stay live.
        revoke_run(
            &world.store,
            &world.admin,
            "unrelated-run",
            "bump-watermark-only",
        )
        .await;

        // Same-key replay succeeds across watermark change with 0 writes.
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        let snap = store_snapshot(&world.store, &world.admin).await;
        let ManagementOutcome::Job(replayed) = disp
            .execute(&world.admin, "optimization.step", v2_req)
            .await
            .unwrap()
        else {
            panic!("expected replay Job");
        };
        assert_eq!(replayed.id, job.id);
        assert_eq!(snap, store_snapshot(&world.store, &world.admin).await);

        // Claiming via recover_pending fails with revoke_watermark_changed (0 budget rows).
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("revoke_watermark_changed"));
    }

    // 2. Step source revoked (also bumps watermark!) -> source_revoked takes precedence over revoke_watermark_changed.
    for (key, also_revoke_unrelated) in [
        ("v2-rev-source-only", false),
        ("v2-rev-both-source-and-unrelated", true),
    ] {
        let (world, job, _step_id, _) = setup_queued_v2(&table, key).await;
        if also_revoke_unrelated {
            revoke_run(&world.store, &world.admin, "unrelated-run", "unrelated").await;
        }
        revoke_run(&world.store, &world.admin, "run-success", "step-source").await;
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{key}: {done:?}");
        assert_eq!(
            done.error_code.as_deref(),
            Some("source_revoked"),
            "{key}: source_revoked must win over revoke_watermark_changed"
        );
    }

    // 3. Cancelled never-started v2 job -> Cancelled / cancelled even when source is revoked!
    {
        let (world, job, _step_id, _) = setup_queued_v2(&table, "v2-cancel-first").await;
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        disp.cancel(&world.admin, &job.id).await.unwrap();
        revoke_run(&world.store, &world.admin, "run-success", "after-cancel").await;
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Cancelled, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("cancelled"));
    }

    // 4. Corrupt step control after admission -> Failed / conflict (NEVER source_revoked, NEVER base fallback).
    {
        let (world, job, step_id, _) = setup_queued_v2(&table, "v2-corrupt-step-ctl").await;
        let step_sid =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &step_id)
                .unwrap();
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &step_sid,
            world.admin.actor(),
            &json!({"corrupt": true}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("conflict"));
    }

    // 5. Base control build changed after admission (self-consistent previous-build
    //    base control + matching step control base_control_digest) ->
    //    Failed / development_control_code_changed (while mutating materials
    //    without updating profile_digest -> Failed / conflict!).
    {
        let (world, job, step_id, _) = setup_queued_v2(&table, "v2-code-changed").await;
        let base_sid = evo_engine::development::storage_id(
            evo_engine::development::CONTROL_KIND,
            "v2-base-ctl",
        )
        .unwrap();
        let step_sid =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &step_id)
                .unwrap();
        let mut s = world.store.session().await.unwrap();
        let mut base_env: Value = s.need(&world.admin, "artifact", &base_sid).await.unwrap();
        let mut base_ctl: ConfigProjectionControlV1 =
            serde_json::from_value(base_env["payload"].clone()).unwrap();
        base_ctl.target_digest = hash(b"newer-build-target");
        let new_base_digest = fingerprint(&base_ctl).unwrap();
        base_env["payload"] = serde_json::to_value(&base_ctl).unwrap();
        s.put(
            &world.admin,
            "artifact",
            &base_sid,
            world.admin.actor(),
            &base_env,
        )
        .await
        .unwrap();
        let mut step_env: Value = s.need(&world.admin, "artifact", &step_sid).await.unwrap();
        step_env["payload"]["base_control_digest"] = json!(new_base_digest);
        s.put(
            &world.admin,
            "artifact",
            &step_sid,
            world.admin.actor(),
            &step_env,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(
            done.error_code.as_deref(),
            Some("development_control_code_changed")
        );
    }

    // 6. Base control materials tampered by 1 byte without updating profile_digest ->
    //    Failed / conflict (NOT development_control_code_changed).
    {
        let (world, job, step_id, _) = setup_queued_v2(&table, "v2-materials-tampered").await;
        let base_sid = evo_engine::development::storage_id(
            evo_engine::development::CONTROL_KIND,
            "v2-base-ctl",
        )
        .unwrap();
        let step_sid =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &step_id)
                .unwrap();
        let mut s = world.store.session().await.unwrap();
        let mut base_env: Value = s.need(&world.admin, "artifact", &base_sid).await.unwrap();
        let mut base_ctl: ConfigProjectionControlV1 =
            serde_json::from_value(base_env["payload"].clone()).unwrap();
        base_ctl.materials.generator_source.push(' ');
        let new_base_digest = fingerprint(&base_ctl).unwrap();
        base_env["payload"] = serde_json::to_value(&base_ctl).unwrap();
        s.put(
            &world.admin,
            "artifact",
            &base_sid,
            world.admin.actor(),
            &base_env,
        )
        .await
        .unwrap();
        let mut step_env: Value = s.need(&world.admin, "artifact", &step_sid).await.unwrap();
        step_env["payload"]["base_control_digest"] = json!(new_base_digest);
        s.put(
            &world.admin,
            "artifact",
            &step_sid,
            world.admin.actor(),
            &step_env,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        let disp =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        disp.recover_pending().await.unwrap();
        let done = wait_terminal(&disp, &world.admin, &job.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("conflict"));
    }
}

#[tokio::test]
async fn v2_end_to_end_runtime_uses_step_control_id_not_job_base_control_id() {
    let table = RoutingTable::named("n", "v2e2e", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
                &world.admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
    }
    let runtime = evo_engine::optimization::ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        routed_world::paid_runner(&world.store),
        world.journal.clone(),
        evo_engine::optimization::RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    // 1. Active stage plan mismatch -> 409 step_inputs_mismatch {field:"control_stage_plan"}, 0 writes.
    {
        let pv = table.price_version();
        let money = |amount: &str| evo_core::evaluation::Money {
            currency: "USD".into(),
            pricing_version: pv.clone(),
            amount: amount.into(),
        };
        let mut budget = evo_core::evaluation::OptimizationBudgetPlan::unfunded(
            "management-scope",
            "fixture-only",
            "USD",
        )
        .unwrap();
        budget.root_total = money("5");
        budget.admin_authorization_receipt_digest =
            Some(hash(b"real-admin-software-authorization"));
        for stage in &mut budget.stages {
            let (per_call, total) = match stage.stage {
                evo_core::evaluation::OptimizationStage::Reflection => ("0.1", "2"),
                evo_core::evaluation::OptimizationStage::Ranking
                | evo_core::evaluation::OptimizationStage::DevelopmentExecution => ("0.1", "1"),
                _ => ("0", "0"),
            };
            stage.per_call_limit = money(per_call);
            stage.experiment_total = money(total);
        }
        budget.validate().unwrap();
        let bind_req = evo_storage::budget::RootStagePlanBindRequest {
            billing_scope: "management-scope".into(),
            expected_seq: 0,
            plan: evo_core::evaluation::RootStageBudgetPlanV1::from_optimization_budget(budget),
        };
        world
            .store
            .bind_root_stage_plan(&world.admin, &bind_req)
            .await
            .unwrap();
        let before_plan_ref = store_snapshot(&world.store, &world.admin).await;
        let details = assert_refusal(
            "optimization.step",
            dispatcher
                .execute(&world.admin, "optimization.step", world.request.clone())
                .await,
            409,
            "step_inputs_mismatch",
        )
        .unwrap();
        assert_eq!(details["field"], "control_stage_plan");
        assert_eq!(
            before_plan_ref,
            store_snapshot(&world.store, &world.admin).await
        );
        // Bind the base control to the active stage plan so admission succeeds.
        let mut s = world.store.session().await.unwrap();
        let base_resolved = resolve_development_control_in_session(
            &mut s,
            &world.admin,
            "management-development",
            ControlReadMode::AccountingReadOnly,
        )
        .await
        .unwrap();
        s.record_root_stage_plan_control(
            &world.admin,
            "management-scope",
            evo_engine::development::CONTROL_KIND,
            "management-development",
            &base_resolved.base_control_digest,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // 2. Submit v2 request: job.development_control_id == base control id, while
    //    private_input.step_control_id == devstepctl-... and runtime reads step_control_id!
    let ManagementOutcome::Job(view) = dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap()
    else {
        panic!("expected Job outcome");
    };
    let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(
        done.development_control_id.as_deref(),
        Some("management-development"),
        "ManagementJobV2.development_control_id must hold the base control id"
    );
    let expected_step_id = step_control_id(
        "n",
        "management-development",
        &StepControlOwner {
            kind: StepOwnerKind::Job,
            id: done.id.clone(),
        },
    )
    .unwrap();
    assert_ne!(
        done.development_control_id.as_deref(),
        Some(expected_step_id.as_str())
    );
    assert!(table.services["reflection"].count() >= 1);
    assert!(
        !table.services["reflection"]
            .bodies
            .lock()
            .unwrap()
            .is_empty()
    );

    // Confirm step control was bound to the same active root stage plan version,
    // development receipt recorded step_control_id (NOT base_control_id), and
    // every budget call registered exact step.source_ids.
    let mut s = world.store.session().await.unwrap();
    let plan_ref = s
        .root_stage_plan_control_ref(
            &world.admin,
            evo_engine::development::CONTROL_KIND,
            &expected_step_id,
        )
        .await
        .unwrap()
        .expect("step control must be recorded on the active root stage plan");
    assert_eq!(plan_ref.billing_scope, "management-scope");
    s.commit().await.unwrap();

    let pool =
        evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
            .await
            .unwrap();
    let receipt_ctl: String = evo_storage::sqlx::query_scalar(
        "SELECT json_extract(body, '$.payload.execution.control_id') FROM objects \
         WHERE kind='artifact' AND json_extract(body, '$.record_kind')='development_execution_receipt_v1' \
         LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        receipt_ctl, expected_step_id,
        "runtime execution receipt must use step_control_id, never base_control_id"
    );
    let call_ids: Vec<String> = evo_storage::sqlx::query_scalar(
        "SELECT call_id FROM root_budget_calls WHERE billing_scope='management-scope'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!call_ids.is_empty());
    pool.close().await;

    let mut s = world.store.session().await.unwrap();
    for call_id in &call_ids {
        let digest = fingerprint(&(
            "rsia.budget_call_ref.v1",
            "n",
            "management-scope",
            call_id.as_str(),
        ))
        .unwrap();
        let ref_id = format!("budget-ref-{}", &digest[..32]);
        let budget_ref: Value = s.need(&world.admin, "artifact", &ref_id).await.unwrap();
        assert_eq!(
            budget_ref["source_ids"],
            json!(["run-failure", "run-success"]),
            "budget call {call_id} must register step control's source_ids (not empty base control)"
        );
    }
    s.commit().await.unwrap();
}

/// Conformance vector verification for server-side compiler derivation on a
/// formal empty-root parent (plan2:D-122, plan2:D-123, plan2:H2-11).
#[tokio::test]
async fn formal_empty_root_derivation_vector_matches_frozen_file() {
    use evo_engine::compiler_derivation::{
        OptimizationStepDerivedV2, ParentSelectionMode, StepParentRef,
        derive_compiler_for_step_in_session,
    };

    let ns = "vector-ns";
    let admin_actor = "fixture-admin";
    let profile_id = "vector-profile";
    let base_control_id = "vector-base-ctl";
    let request_key = "vector-formal-empty-root-step-1";
    let env_digest = hash(b"vector-formal-empty-root-environment");

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("vector.sqlite3"))
        .await
        .unwrap();
    let admin = Context::new(ns, admin_actor, Role::Admin).unwrap();
    let host_ctx = Context::new(ns, "vector-host-actor", Role::Host).unwrap();

    let fixture = trusted_compiler_inputs::inputs(
        ns,
        profile_id,
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        &env_digest,
    );
    trusted_compiler_inputs::install(&store, &fixture)
        .await
        .unwrap();

    // Bump watermark deterministically to seq = 7 so non-zero watermark derivation is pinned.
    let mut s = store.session().await.unwrap();
    for step in 1..=7u64 {
        s.bump_watermark(&admin, &hash(format!("vector-watermark-{step}").as_bytes()))
            .await
            .unwrap();
    }
    let wm = s.watermark(&admin).await.unwrap().unwrap();
    assert_eq!(wm.0, 7);

    // Compile and store the zero-skill bundle credential at watermark = 7.
    let expected_compiler_init = CompilerInputRequest {
        profile: fixture.profile.clone(),
        search_parent: fixture.root.skill.clone(),
        baseline: fixture.frozen.baseline_skill.clone(),
        search_parent_strategy: fixture.root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: fixture.frozen.baseline_strategy.clone(),
        capabilities: fixture.frozen.capabilities.clone(),
        environment_digest: fixture.frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: 7,
    };
    let zero_bundle = compile_current_in_session(
        &mut s,
        &admin,
        &expected_compiler_init,
        &SkillPatch::default(),
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    let zero_bundle_id = format!("formal-bundle-{}", zero_bundle.digest);
    let profile_selection_id = format!("formal-profile-{profile_id}");
    let profile_selection_val: Value = s
        .need(&admin, "artifact", &profile_selection_id)
        .await
        .unwrap();
    let zero_bundle_val: Value = s.need(&admin, "artifact", &zero_bundle_id).await.unwrap();
    s.commit().await.unwrap();

    // Seed one development run, register source selection, bound edit template,
    // improver patch, root budget, and base development control (empty source_ids).
    let run_id = "run-vector-1";
    let excerpt = "vector trace excerpt";
    let trace = OptimizationTrace {
        run_id: run_id.into(),
        parent_family: "vector-family".into(),
        source_digest: hash(excerpt.as_bytes()),
        purpose: Purpose::Development,
        outcome: TraceOutcome::Success,
        diagnosis: None,
        excerpt: excerpt.into(),
        seed: 1,
    };
    store_trace_authority(
        &store,
        &host_ctx,
        &StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: run_id.into(),
                body: excerpt.as_bytes().to_vec(),
                parent_family: "vector-family".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace,
            excerpt_start: 0,
            excerpt_end: excerpt.len(),
        },
    )
    .await
    .unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "vector-root-budget".into(),
                billing_scope: "vector-scope".into(),
                allowed_namespaces: vec![ns.into()],
                currency: "USD".into(),
                pricing_version: "vector-pricing-v1".into(),
                payment_subject: "vector-fixture".into(),
                authorization_receipt_digest: hash(b"vector-auth-receipt"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 1_000_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let selector = json!({
        "template": "F",
        "layer_count": 2,
        "key_type": "B",
        "placement": "E",
        "seed": 1,
    });
    let (catalog_profile, materials) =
        evo_core::evaluation::config_precedence_generator::build_descriptive_catalog().unwrap();
    let case = evo_core::evaluation::config_precedence_generator::generate_case(
        evo_core::evaluation::config_precedence_generator::parse_case_selector(&selector).unwrap(),
    )
    .unwrap();
    let cluster_id = catalog_profile
        .registered_cluster_id_against(&materials, case.task_id())
        .unwrap();
    let base_control = ConfigProjectionControlV1::registered(
        base_control_id,
        ns,
        "vector-scope",
        "vector-root-budget",
        "vector-dev-executor",
        "vector-dev-grader",
        "vector-proposer",
        "vector-manifest",
        vec![ConfigProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        env_digest.clone(),
        hash(b"vector-rules"),
        hash(b"vector-tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&admin, &store, base_control)
        .await
        .unwrap();

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let source_selection_ref = grant_sources_cmd(&dispatcher, &admin, &[run_id]).await;
    let ManagementOutcome::Command(bind_out) = dispatcher
        .execute(
            &admin,
            "development.edit_template.register",
            json!({
                "request_key": "vector-bind-template-1",
                "bind": {
                    "profile_id": profile_id,
                    "skill_id": "vector-skill",
                    "skill_version": "v1",
                }
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected command outcome");
    };
    let edit_template_ref = bind_out["edit_template_ref"].as_str().unwrap().to_owned();
    let improver_patch_ref =
        register_improver_patch_cmd(&dispatcher, &admin, &ImproverPatch::default()).await;

    let request = json!({
        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
        "request_key": request_key,
        "profile_id": profile_id,
        "source_selection_ref": source_selection_ref,
        "edit_template_ref": edit_template_ref,
        "improver_patch_ref": improver_patch_ref,
        "development_control_id": base_control_id,
    });

    // Derive via both omitted parent and explicit empty_root, confirming exact parity.
    let mut s = store.session().await.unwrap();
    let derived_auto = derive_compiler_for_step_in_session(
        &mut s,
        &admin,
        profile_id,
        None,
        ParentSelectionMode::OptimizationStep,
    )
    .await
    .unwrap();
    let derived_explicit = derive_compiler_for_step_in_session(
        &mut s,
        &admin,
        profile_id,
        Some(&StepParentRef::EmptyRoot {
            id: fixture.root.id.clone(),
        }),
        ParentSelectionMode::OptimizationStep,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    assert_eq!(derived_auto.parent, derived_explicit.parent);
    assert_eq!(
        fingerprint(&derived_auto.compiler).unwrap(),
        fingerprint(&derived_explicit.compiler).unwrap()
    );

    // Admit via ManagementDispatcher and inspect persisted PrivateManagementInputV2.
    let ManagementOutcome::Job(job_view) = dispatcher
        .execute(&admin, "optimization.step", request.clone())
        .await
        .unwrap()
    else {
        panic!("expected job outcome");
    };
    let mut s = store.session().await.unwrap();
    let stored_job: ManagementJobV2 = s.need(&admin, "job", &job_view.id).await.unwrap();
    let private_input_v2: Value = s
        .need(&admin, "artifact", &stored_job.private_input_ref)
        .await
        .unwrap();
    s.commit().await.unwrap();

    let derived_struct = OptimizationStepDerivedV2 {
        parent: derived_auto.parent.clone(),
        compiler: derived_auto.compiler.clone(),
    };
    let computed_step_control_id = step_control_id(
        ns,
        base_control_id,
        &StepControlOwner {
            kind: StepOwnerKind::Job,
            id: stored_job.id.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        private_input_v2["step_control_id"].as_str(),
        Some(computed_step_control_id.as_str())
    );

    let frozen: Value = serde_json::from_str(include_str!(
        "../../../conformance-vectors/compiler-derivation/formal-empty-root.json"
    ))
    .unwrap();
    assert_eq!(frozen["case"], "formal_empty_root");
    assert_eq!(
        frozen["inputs"]["host_registration"],
        serde_json::to_value(&fixture.host).unwrap()
    );
    assert_eq!(
        frozen["inputs"]["provider_registration"],
        serde_json::to_value(&fixture.provider).unwrap()
    );
    assert_eq!(
        frozen["inputs"]["profile_registration"],
        serde_json::to_value(&fixture.frozen).unwrap()
    );
    assert_eq!(frozen["inputs"]["profile_selection"], profile_selection_val);
    assert_eq!(
        frozen["inputs"]["empty_root"],
        serde_json::to_value(&fixture.root).unwrap()
    );
    assert_eq!(frozen["inputs"]["zero_skill_bundle"], zero_bundle_val);
    assert_eq!(
        frozen["inputs"]["watermark"],
        json!({"seq": wm.0, "digest": wm.1})
    );
    assert_eq!(frozen["inputs"]["request"], request);
    assert_eq!(
        frozen["expected"]["compiler"],
        serde_json::to_value(&derived_auto.compiler).unwrap()
    );
    assert_eq!(
        frozen["expected"]["derived"],
        serde_json::to_value(&derived_struct).unwrap()
    );
    assert_eq!(frozen["expected"]["private_input_v2"], private_input_v2);
    assert_eq!(
        frozen["expected"]["digests"]["profile_digest"],
        fingerprint(&fixture.frozen).unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["baseline_digest"],
        fixture.frozen.baseline_digest().unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["parent_digest"],
        fixture.root.digest().unwrap()
    );
    assert_eq!(frozen["expected"]["digests"]["job_id"], stored_job.id);
    assert_eq!(
        frozen["expected"]["digests"]["private_input_id"],
        stored_job.private_input_ref
    );
    assert_eq!(
        frozen["expected"]["digests"]["step_control_id"],
        computed_step_control_id
    );
    assert_eq!(
        frozen["expected"]["digests"]["payload_digest"],
        stored_job.payload_digest
    );
    assert_eq!(
        frozen["expected"]["digests"]["compiler_digest"],
        fingerprint(&derived_auto.compiler).unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["compiler_canonical_digest"],
        evo_core::canonical_fingerprint(&derived_auto.compiler).unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["derived_digest"],
        fingerprint(&derived_struct).unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["derived_canonical_digest"],
        evo_core::canonical_fingerprint(&derived_struct).unwrap()
    );
    assert_eq!(
        frozen["expected"]["digests"]["private_input_v2_canonical_digest"],
        evo_core::canonical_fingerprint(&private_input_v2).unwrap()
    );
}

#[tokio::test]
async fn trace_content_in_use_admission_guards_service_facts_closure_baseline_and_corrupt_snapshot()
{
    use evo_core::Prepare;
    use evo_engine::release_store::LoadedRunApplicationSnapshot;
    use evo_engine::service::{CompleteHostPrepareConfig, HostService};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("activated-inuse.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build/activated.sqlite3"),
        &path,
    )
    .unwrap();
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();
    let gateway_host = Context::new("n", "gateway-host", Role::Host).unwrap();
    let agent = Context::new("n", "agent-a", Role::Agent).unwrap();

    // Load the real formal profile, empty root, and active-release service snapshot from the fixture.
    let (frozen, root, active_snapshot) = {
        let mut s = store.session().await.unwrap();
        let mut profiles: Vec<Value> = s
            .list::<Value>(&admin, "artifact")
            .await
            .unwrap()
            .into_iter()
            .filter(|v| v["schema_version"] == "rsia.frozen_compiler_profile.v2")
            .collect();
        assert_eq!(profiles.len(), 1);
        let frozen: evo_engine::formal_authority::FrozenCompilerProfileV2 =
            serde_json::from_value(profiles.pop().unwrap()).unwrap();
        let mut roots: Vec<Value> = s
            .list::<Value>(&admin, "artifact")
            .await
            .unwrap()
            .into_iter()
            .filter(|v| v["schema_version"] == "rsia.empty_root_authorization.v1")
            .collect();
        assert_eq!(roots.len(), 1);
        let root: EmptyRootAuthorization = serde_json::from_value(roots.pop().unwrap()).unwrap();
        let active_snapshot: LoadedRunApplicationSnapshot = s
            .need(
                &admin,
                "artifact",
                "run-snapshot-v3-run-ea8bc3f0f6794ae26de28986",
            )
            .await
            .unwrap();
        assert!(active_snapshot.release_id.is_some());
        s.commit().await.unwrap();
        (frozen, root, active_snapshot)
    };

    // Ensure the empty root's zero-skill bundle credential exists at the current watermark.
    {
        let mut s = store.session().await.unwrap();
        let wm = s.watermark(&admin).await.unwrap().unwrap().0 as u64;
        let compiler = CompilerInputRequest {
            profile: evo_core::contract::Profile {
                id: frozen.profile_id.clone(),
                evolution_enabled: true,
                parent_digest: root.digest().unwrap(),
                baseline_digest: frozen.baseline_digest().unwrap(),
            },
            search_parent: root.skill.clone(),
            baseline: frozen.baseline_skill.clone(),
            search_parent_strategy: root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: frozen.baseline_strategy.clone(),
            capabilities: frozen.capabilities.clone(),
            environment_digest: frozen.environment_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: wm,
        };
        compile_current_in_session(
            &mut s,
            &admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "inuse-root".into(),
                billing_scope: "inuse-scope".into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "p".into(),
                payment_subject: "fixture".into(),
                authorization_receipt_digest: hash(b"inuse-auth"),
                per_call_cap_micros: 10_000,
                total_limit_micros: 100_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    register_base_config_control(
        &store,
        &admin,
        "inuse-base-ctl",
        "inuse-scope",
        "inuse-root",
        &frozen.environment_digest,
        vec![],
    )
    .await;

    // 1. Produce a REAL `record_service_facts` source from the active-release service run.
    let service = HostService::new(store.clone(), gateway_host.clone()).unwrap();
    let svc_active = service
        .record_service_facts(&gateway_host, "run-ea8bc3f0f6794ae26de28986")
        .await
        .unwrap();

    // 2. Produce a REAL zero-skill baseline `record_service_facts` source via `prepare_complete`
    //    with `evolution_enabled: false`.
    let zero_prepare_cfg = CompleteHostPrepareConfig {
        profile_id: active_snapshot.profile_id.clone(),
        system_snapshot: active_snapshot
            .current_v3()
            .unwrap()
            .system_snapshot
            .clone(),
        host_surface_id: active_snapshot.host_surface_id.clone(),
        host_capabilities: active_snapshot.raw_capabilities().unwrap().clone(),
        evolution_enabled: false,
        capability_level: active_snapshot.capability_level,
    };
    let zero_prepared = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "zero-skill-prepare-inuse-test".into(),
                goal: "zero baseline goal".into(),
                capabilities: zero_prepare_cfg
                    .host_capabilities
                    .granted
                    .iter()
                    .cloned()
                    .collect(),
            },
            &zero_prepare_cfg,
        )
        .await
        .unwrap();
    let svc_zero = service
        .record_service_facts(&gateway_host, &zero_prepared.run.id)
        .await
        .unwrap();

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &admin, &ImproverPatch::default()).await;
    let ManagementOutcome::Command(bind_out) = dispatcher
        .execute(
            &admin,
            "development.edit_template.register",
            json!({
                "request_key": "bind-inuse-ag095",
                "bind": {
                    "profile_id": frozen.profile_id,
                    "skill_id": "skill-inuse",
                    "skill_version": "v1",
                    "parent": {"kind": "empty_root", "id": root.id},
                }
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected command outcome");
    };
    let template_ref = bind_out["edit_template_ref"].as_str().unwrap().to_owned();
    let grant_active = grant_sources_cmd(&dispatcher, &admin, &[&svc_active.record.id]).await;
    let grant_zero = grant_sources_cmd(&dispatcher, &admin, &[&svc_zero.record.id]).await;

    // (a) Active-release service-fact source in selection -> 409 trace_content_in_use, 0 writes, 0 reservations.
    let before_active = store_snapshot(&store, &admin).await;
    let counts_before_active = sqlite_admission_counts(&path).await;
    assert_refusal(
        "optimization.step",
        dispatcher
            .execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "inuse-active-release-selected",
                    "profile_id": frozen.profile_id,
                    "parent": {"kind": "empty_root", "id": root.id},
                    "source_selection_ref": grant_active,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "inuse-base-ctl",
                }),
            )
            .await,
        409,
        "trace_content_in_use",
    );
    assert_eq!(before_active, store_snapshot(&store, &admin).await);
    assert_eq!(sqlite_admission_counts(&path).await, counts_before_active);

    // (b) Zero-skill baseline service-fact source in selection -> ADMITTED.
    let ok_zero = dispatcher
        .execute(
            &admin,
            "optimization.step",
            json!({
                "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                "request_key": "inuse-zero-baseline-selected",
                "profile_id": frozen.profile_id,
                "parent": {"kind": "empty_root", "id": root.id},
                "source_selection_ref": grant_zero,
                "edit_template_ref": template_ref,
                "improver_patch_ref": patch_ref,
                "development_control_id": "inuse-base-ctl",
            }),
        )
        .await
        .unwrap();
    let ManagementOutcome::Job(zero_job) = ok_zero else {
        panic!("expected zero-skill service-fact step to be admitted");
    };
    let _ = wait_terminal(&dispatcher, &admin, &zero_job.id).await;

    // (c) Active-release service-fact source entering ONLY via skill `dependencies`
    //     (NOT in `selection.run_ids`, which selects clean `S1`) -> 409 trace_content_in_use, 0 writes.
    {
        let closure_env = hash(b"closure-inuse-env");
        let mut fx = trusted_compiler_inputs::inputs(
            "n",
            "prof-closure-inuse",
            SkillSnapshot {
                content: "base".into(),
                applicability: "a".into(),
                counterexample: "c".into(),
                required_capabilities: vec![],
                dependencies: vec![svc_active.record.id.clone()],
            },
            Strategy::default(),
            HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            &closure_env,
        );
        fx.root.profile_digest = fingerprint(&fx.frozen).unwrap();
        fx.profile.parent_digest = fx.root.digest().unwrap();
        fx.profile.baseline_digest = fx.frozen.baseline_digest().unwrap();
        trusted_compiler_inputs::install(&store, &fx).await.unwrap();
        register_base_config_control(
            &store,
            &admin,
            "closure-inuse-ctl",
            "inuse-scope",
            "inuse-root",
            &closure_env,
            vec![],
        )
        .await;
        let closure_tpl = SkillEditBatch {
            schema_version: SKILL_EDIT_SCHEMA.into(),
            compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
            namespace: "n".into(),
            profile_id: "prof-closure-inuse".into(),
            skill_id: "skill-closure".into(),
            skill_version: "v1".into(),
            input_digest: skill_snapshot_digest(&fx.root.skill).unwrap(),
            approved_parent_digest: fx.profile.parent_digest.clone(),
            safe_baseline_digest: fx.profile.baseline_digest.clone(),
            evidence: EvidenceClosure {
                support: vec![],
                counterexamples: vec![],
                dependencies: vec![],
            },
            edits: vec![],
        };
        let closure_tpl_ref = register_edit_template_cmd(&dispatcher, &admin, &closure_tpl).await;
        let grant_clean_s1 = grant_sources_cmd(&dispatcher, &admin, &["S1"]).await;
        let before_closure = store_snapshot(&store, &admin).await;
        let counts_before_closure = sqlite_admission_counts(&path).await;
        assert_refusal(
            "optimization.step",
            dispatcher
                .execute(
                    &admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": "inuse-via-skill-dep-only",
                        "profile_id": "prof-closure-inuse",
                        "parent": {"kind": "empty_root", "id": fx.root.id},
                        "source_selection_ref": grant_clean_s1,
                        "edit_template_ref": closure_tpl_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "closure-inuse-ctl",
                    }),
                )
                .await,
            409,
            "trace_content_in_use",
        );
        assert_eq!(before_closure, store_snapshot(&store, &admin).await);
        assert_eq!(sqlite_admission_counts(&path).await, counts_before_closure);
    }

    // (d) Corrupted application snapshot on `svc_zero` -> 409 conflict (NOT trace_content_in_use, NOT admitted), 0 writes.
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &zero_prepared.run.snapshot_id,
            admin.actor(),
            &json!({"corrupted_snapshot": true}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let before_corrupt = store_snapshot(&store, &admin).await;
    let counts_before_corrupt = sqlite_admission_counts(&path).await;
    let err = dispatcher
        .execute(
            &admin,
            "optimization.step",
            json!({
                "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                "request_key": "inuse-corrupt-snapshot",
                "profile_id": frozen.profile_id,
                "parent": {"kind": "empty_root", "id": root.id},
                "source_selection_ref": grant_zero,
                "edit_template_ref": template_ref,
                "improver_patch_ref": patch_ref,
                "development_control_id": "inuse-base-ctl",
            }),
        )
        .await
        .expect_err("corrupted application snapshot must refuse");
    assert!(
        matches!(err, CommandError::Engine(Error::Conflict(ref msg)) if msg != "trace_content_in_use"),
        "corrupted snapshot must return generic 409 conflict, got {err:?}"
    );
    assert_eq!(before_corrupt, store_snapshot(&store, &admin).await);
    assert_eq!(sqlite_admission_counts(&path).await, counts_before_corrupt);
}

#[tokio::test]
async fn v2_e2e_closure_only_source_registered_on_both_reflection_and_ranking_calls() {
    // Use model `"five"` so Reflection produces 5 suggestions (3 failure + 2 success),
    // forcing a real paid Ranking call in addition to Reflection and DevelopmentExecution.
    let table = RoutingTable::named("n", "rk5", "five", &ROUTED_SLOTS, 200, 1_500_000);
    let dir = tempfile::tempdir().unwrap();
    let _turn = routed_world::WorkspaceTurn::take();
    let path = dir.path().join("closure-rank.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let host = Context::new("n", "host", Role::Host).unwrap();
    let journal = Context::new("n", "optimizer", Role::Worker).unwrap();
    let env = hash(b"closure-rank-env");

    // Seed closure-only run + failure & success traces BEFORE compiling zero-skill bundle.
    seed_trace(
        &store,
        &host,
        "run-closure-only",
        TraceOutcome::Success,
        None,
    )
    .await;
    seed_trace(&store, &host, "run-success", TraceOutcome::Success, None).await;
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let mut originals = trusted_compiler_inputs::inputs(
        "n",
        "prof-rk5",
        SkillSnapshot {
            content: "old".into(),
            applicability: "applies".into(),
            counterexample: "counter".into(),
            required_capabilities: vec![],
            dependencies: vec!["run-closure-only".into()],
        },
        Strategy::default(),
        caps.clone(),
        &env,
    );
    originals.root.profile_digest = fingerprint(&originals.frozen).unwrap();
    originals.profile.parent_digest = originals.root.digest().unwrap();
    originals.profile.baseline_digest = originals.frozen.baseline_digest().unwrap();
    trusted_compiler_inputs::install(&store, &originals)
        .await
        .unwrap();

    // Seed failure trace referencing this profile's parent_digest so reflection failure batch runs.
    let fail_diag = SkillFailureDiagnosis {
        kind: evo_core::optimization::SkillFailureKind::SkillDefect,
        skill_id: "skill-a".into(),
        bundle_digest: originals.profile.parent_digest.clone(),
        request_digest: hash(b"task-request-rk5"),
        rule_id: Some("rule-a".into()),
        support: vec![evo_core::skill_edit::EvidenceRef {
            id: "run-failure".into(),
            digest: hash(b"trace-run-failure"),
        }],
        counterexamples: vec![],
        reason: "fixture defect".into(),
    };
    seed_trace(
        &store,
        &host,
        "run-failure",
        TraceOutcome::TaskFailure,
        Some(fail_diag),
    )
    .await;

    {
        let mut s = store.session().await.unwrap();
        s.bump_watermark(&admin, &hash(b"wm-rk5")).await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
                &admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        }
        let compiler = CompilerInputRequest {
            profile: originals.profile.clone(),
            search_parent: originals.root.skill.clone(),
            baseline: originals.frozen.baseline_skill.clone(),
            search_parent_strategy: originals.root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: originals.frozen.baseline_strategy.clone(),
            capabilities: caps,
            environment_digest: env.clone(),
            purpose: Purpose::Development,
            revoke_watermark: 1,
        };
        compile_current_in_session(
            &mut s,
            &admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    routed_world::authorize(
        &store,
        &admin,
        "management",
        &table.price_version(),
        ROUTED_CAP,
        &env,
    )
    .await;

    let runtime = evo_engine::optimization::ManagementOptimizationRuntime::routed(
        table.router(&store),
        routed_world::paid_runner(&store),
        journal,
        evo_engine::optimization::RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        store.clone(),
        vec![admin.clone()],
        Some(runtime),
    )
    .unwrap();

    // Select ONLY ["run-failure", "run-success"] — NOT "run-closure-only".
    // Use `store_source_selection` directly because `run-failure` carries a
    // synthetic diagnosis (which `optimization.source_selection.grant` refuses).
    let selection = SourceSelection {
        roots: vec![],
        run_ids: vec!["run-failure".into(), "run-success".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    evo_engine::evidence::store_source_selection(&store, &host, &selection)
        .await
        .unwrap();
    let source_ref = format!("optgrant-{}", fingerprint(&selection).unwrap());
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &admin, &ImproverPatch::default()).await;
    let ManagementOutcome::Command(bind_val) = dispatcher
        .execute(
            &admin,
            "development.edit_template.register",
            json!({
                "request_key": "bind-rk5",
                "bind": {
                    "profile_id": "prof-rk5",
                    "skill_id": "skill-a",
                    "skill_version": "v1",
                }
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected command outcome");
    };
    let template_ref = bind_val["edit_template_ref"].as_str().unwrap().to_owned();

    let ManagementOutcome::Job(view) = dispatcher
        .execute(
            &admin,
            "optimization.step",
            json!({
                "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                "request_key": "rk5-closure-e2e",
                "profile_id": "prof-rk5",
                "source_selection_ref": source_ref,
                "edit_template_ref": template_ref,
                "improver_patch_ref": patch_ref,
                "development_control_id": "management-development",
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected job outcome");
    };
    let done = wait_terminal(&dispatcher, &admin, &view.id).await;
    // Model `"five"` outputs 5 suggestions (triggering Reflection x2 + Ranking x1 +
    // DevelopmentExecution x2) with `"lowest_layer_first"`, completing normally as
    // `keep_incumbent_not_improved`.
    assert_eq!(done.step, "optimization_completed", "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("keep_incumbent_not_improved"),
        "{done:?}"
    );

    // Both Reflection (2 batches) AND Ranking (5 suggestions > 4) MUST have made paid calls.
    assert_eq!(table.services["reflection"].count(), 2);
    assert_eq!(table.services["ranking"].count(), 1);

    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let calls: Vec<(String, String)> = evo_storage::sqlx::query_as(
        "SELECT call_id, stage FROM root_budget_calls WHERE billing_scope='management-scope'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;

    let reflection_calls: Vec<&str> = calls
        .iter()
        .filter(|(_, stage)| stage == "reflection")
        .map(|(id, _)| id.as_str())
        .collect();
    let ranking_calls: Vec<&str> = calls
        .iter()
        .filter(|(_, stage)| stage == "ranking")
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(reflection_calls.len(), 2, "expected 2 reflection calls");
    assert_eq!(ranking_calls.len(), 1, "expected 1 ranking call");

    let expected_sources = json!(["run-closure-only", "run-failure", "run-success"]);
    let mut s = store.session().await.unwrap();
    for (call_id, stage) in &calls {
        let digest = fingerprint(&(
            "rsia.budget_call_ref.v1",
            "n",
            "management-scope",
            call_id.as_str(),
        ))
        .unwrap();
        let ref_id = format!("budget-ref-{}", &digest[..32]);
        let budget_ref: Value = s.need(&admin, "artifact", &ref_id).await.unwrap();
        assert_eq!(
            budget_ref["source_ids"], expected_sources,
            "stage={stage} call={call_id} must register full step control source_ids including closure-only run"
        );
    }
    s.commit().await.unwrap();
}

#[tokio::test]
async fn admission_refuses_revoked_non_run_dependencies_with_source_revoked_and_zero_writes() {
    let table = RoutingTable::named("n", "nrr", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    for target_label in [
        "edit_template",
        "improver_patch",
        "base_control",
        "parent_record",
    ] {
        let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
        let dispatcher =
            ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
        let parent_sel: Value = {
            let mut s = world.store.session().await.unwrap();
            let v = s
                .need(
                    &world.admin,
                    "formal_parent",
                    &world.compiler.profile.parent_digest,
                )
                .await
                .unwrap();
            s.commit().await.unwrap();
            v
        };
        let empty_root_id = parent_sel["authority"]["EmptyRoot"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let base_control_sid = evo_engine::development::storage_id(
            evo_engine::development::CONTROL_KIND,
            "management-development",
        )
        .unwrap();
        let revoke_id = match target_label {
            "edit_template" => world.request["edit_template_ref"]
                .as_str()
                .unwrap()
                .to_owned(),
            "improver_patch" => world.request["improver_patch_ref"]
                .as_str()
                .unwrap()
                .to_owned(),
            "base_control" => base_control_sid,
            "parent_record" => empty_root_id,
            _ => unreachable!(),
        };

        // Attach an upstream run dependency (NOT in `selection.run_ids`) to this
        // non-run artifact and revoke that upstream run WITHOUT running cleanup
        // redaction. The artifact body stays intact so admission must catch it via
        // the general revocation gate (`judge_upstream` on `initial_deps`).
        let host = Context::new("n", "host", Role::Host).unwrap();
        let upstream_run = format!("run-upstream-{target_label}");
        seed_trace(
            &world.store,
            &host,
            &upstream_run,
            TraceOutcome::Success,
            None,
        )
        .await;
        {
            let mut s = world.store.session().await.unwrap();
            s.put_edge(&world.admin, "artifact", &revoke_id, "run", &upstream_run)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        revoke_run(
            &world.store,
            &world.admin,
            &upstream_run,
            &format!("revoke-non-run-{target_label}"),
        )
        .await;

        let before = store_snapshot(&world.store, &world.admin).await;
        let counts_before = sqlite_admission_counts(&world.path).await;
        let mut req = world.request.clone();
        req["request_key"] = json!(format!("ref-non-run-{target_label}"));
        assert_refusal(
            "optimization.step",
            dispatcher
                .execute(&world.admin, "optimization.step", req)
                .await,
            409,
            "source_revoked",
        );
        assert_eq!(
            before,
            store_snapshot(&world.store, &world.admin).await,
            "{target_label}: revoked non-run dependency must perform zero writes"
        );
        assert_eq!(
            sqlite_admission_counts(&world.path).await,
            counts_before,
            "{target_label}: zero jobs/idempotency/audit/budget rows"
        );
    }
}

#[tokio::test]
async fn config_projection_observation_gate_rejects_missing_empty_extra_and_revoked_in_use_sources()
{
    let table = RoutingTable::named("n", "cfgobs", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
                &world.admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
    }
    let runtime = evo_engine::optimization::ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        routed_world::paid_runner(&world.store),
        world.journal.clone(),
        evo_engine::optimization::RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    let ManagementOutcome::Job(view) = dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap()
    else {
        panic!("expected job outcome");
    };
    let done = wait_terminal(&dispatcher, &world.admin, &view.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");

    let step_id = step_control_id(
        "n",
        "management-development",
        &StepControlOwner {
            kind: StepOwnerKind::Job,
            id: done.id.clone(),
        },
    )
    .unwrap();

    // Locate the real DevelopmentRequestPrepared and DevelopmentObserved stage facts.
    let (req_fact_id, orig_obs_fact): (String, evo_engine::optimization::StageFact) = {
        let mut s = world.store.session().await.unwrap();
        let all: Vec<Value> = s.list(&world.admin, "artifact").await.unwrap();
        s.commit().await.unwrap();
        let mut req_id = None;
        let mut obs = None;
        for val in all {
            if matches!(
                val.get("schema_version").and_then(Value::as_str),
                Some("rsia.optimization.stage_fact.v1" | "rsia.optimization.stage_fact.v2")
            ) {
                let fact: evo_engine::optimization::StageFact =
                    serde_json::from_value(val).unwrap();
                if fact.stage == evo_engine::optimization::OptimizationJournalStage::Development {
                    if fact.kind
                        == evo_engine::optimization::StageFactKind::DevelopmentRequestPrepared
                    {
                        req_id = Some(fact.artifact_id.clone());
                    } else if fact.kind
                        == evo_engine::optimization::StageFactKind::DevelopmentObserved
                    {
                        obs = Some(fact);
                    }
                }
            }
        }
        (req_id.expect("request fact"), obs.expect("observed fact"))
    };

    // Baseline: unmodified observation passes the config-projection observation gate.
    {
        let mut s = world.store.session().await.unwrap();
        evo_engine::optimization::verify_skill_content_development_evidence_in_session(
            &world.admin,
            &mut s,
            &req_fact_id,
            &orig_obs_fact.artifact_id,
        )
        .await
        .expect("original config projection observation must pass");
        s.commit().await.unwrap();
    }

    let store_tampered = |fact: &evo_engine::optimization::StageFact| {
        let store = world.store.clone();
        let admin = world.admin.clone();
        let fact = fact.clone();
        async move {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "artifact", &fact.artifact_id, admin.actor(), &fact)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
    };

    // 1. Missing observed run (drop "run-success") -> Conflict!
    {
        let mut missing = orig_obs_fact.clone();
        missing
            .dependencies
            .retain(|d| !(d.kind == "run" && d.id == "run-success"));
        let missing = missing.seal().unwrap();
        store_tampered(&missing).await;
        let mut s = world.store.session().await.unwrap();
        let err = evo_engine::optimization::verify_skill_content_development_evidence_in_session(
            &world.admin,
            &mut s,
            &req_fact_id,
            &missing.artifact_id,
        )
        .await
        .expect_err("missing observed run must fail config projection observation gate");
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        s.commit().await.unwrap();
    }

    // 2. Empty observed runs (drop all "run" deps) -> Conflict!
    {
        let mut empty = orig_obs_fact.clone();
        empty.dependencies.retain(|d| d.kind != "run");
        let empty = empty.seal().unwrap();
        store_tampered(&empty).await;
        let mut s = world.store.session().await.unwrap();
        let err = evo_engine::optimization::verify_skill_content_development_evidence_in_session(
            &world.admin,
            &mut s,
            &req_fact_id,
            &empty.artifact_id,
        )
        .await
        .expect_err("empty observed runs must fail config projection observation gate");
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        s.commit().await.unwrap();
    }

    // 3. Extra observed run (add "run-extra-obs") -> Conflict!
    {
        let host = Context::new("n", "host", Role::Host).unwrap();
        seed_trace(
            &world.store,
            &host,
            "run-extra-obs",
            TraceOutcome::Success,
            None,
        )
        .await;
        let mut extra = orig_obs_fact.clone();
        extra
            .dependencies
            .push(evo_engine::optimization::StageDependency {
                kind: "run".into(),
                id: "run-extra-obs".into(),
            });
        let extra = extra.seal().unwrap();
        store_tampered(&extra).await;
        let mut s = world.store.session().await.unwrap();
        let err = evo_engine::optimization::verify_skill_content_development_evidence_in_session(
            &world.admin,
            &mut s,
            &req_fact_id,
            &extra.artifact_id,
        )
        .await
        .expect_err("extra observed run must fail config projection observation gate");
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        s.commit().await.unwrap();
    }

    // 4. Stored `in_use_source_ids` run: restore `orig_obs_fact` first (since
    //    StageFact::seal derives artifact_id from stage/request identity, so
    //    subcases 1-3 overwrote the same slot), then verify revoked `in_use`
    //    fails with `source_revoked`!
    {
        store_tampered(&orig_obs_fact).await;
        let host = Context::new("n", "host", Role::Host).unwrap();
        seed_trace(
            &world.store,
            &host,
            "run-in-use-cfg",
            TraceOutcome::Success,
            None,
        )
        .await;
        let step_sid =
            evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &step_id)
                .unwrap();
        let mut s = world.store.session().await.unwrap();
        let mut env_val: Value = s.need(&world.admin, "artifact", &step_sid).await.unwrap();
        env_val["payload"]["in_use_source_ids"] = json!(["run-in-use-cfg"]);
        env_val["payload"]["source_ids"] = json!(["run-failure", "run-in-use-cfg", "run-success"]);
        s.put(
            &world.admin,
            "artifact",
            &step_sid,
            world.admin.actor(),
            &env_val,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        // Revoking run-in-use-cfg must fail at the config-projection observation gate with source_revoked!
        revoke_run(
            &world.store,
            &world.admin,
            "run-in-use-cfg",
            "revoke-in-use-cfg-gate",
        )
        .await;
        let mut s = world.store.session().await.unwrap();
        let err = evo_engine::optimization::verify_skill_content_development_evidence_in_session(
            &world.admin,
            &mut s,
            &req_fact_id,
            &orig_obs_fact.artifact_id,
        )
        .await
        .expect_err("revoked in_use source must fail config projection observation gate");
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "source_revoked"),
            "expected source_revoked, got {err:?}"
        );
        s.commit().await.unwrap();
    }
}

#[tokio::test]
async fn admission_refuses_control_billing_scope_mismatch_with_zero_writes() {
    let table = RoutingTable::named("n", "bsm", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    let env_digest = world.compiler.environment_digest.clone();
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
                &world.admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
    }

    // Authorize a SECOND valid root budget under "other-scope" and register a base control for it.
    world
        .store
        .authorize_root_budget(
            &world.admin,
            &RootBudgetAuthorization {
                root_budget_id: "other-root".into(),
                billing_scope: "other-scope".into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: table.price_version(),
                payment_subject: "fixture-other".into(),
                authorization_receipt_digest: hash(b"other-auth"),
                per_call_cap_micros: ROUTED_CAP,
                total_limit_micros: 50 * ROUTED_CAP,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    register_base_config_control(
        &world.store,
        &world.admin,
        "other-scope-ctl",
        "other-scope",
        "other-root",
        &env_digest,
        vec![],
    )
    .await;

    // 1. Fixed runtime bound to "management-scope" refuses "other-scope-ctl" AT ADMISSION
    //    with 409 step_inputs_mismatch {"field":"control_billing_scope"} and zero writes!
    let runtime = evo_engine::optimization::ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        routed_world::paid_runner(&world.store),
        world.journal.clone(),
        evo_engine::optimization::RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let fixed_disp = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();

    let mut req_other = world.request.clone();
    req_other["request_key"] = json!("ref-fixed-billing-scope");
    req_other["development_control_id"] = json!("other-scope-ctl");
    let before = store_snapshot(&world.store, &world.admin).await;
    let counts_before = sqlite_admission_counts(&world.path).await;
    let details = assert_refusal(
        "optimization.step",
        fixed_disp
            .execute(&world.admin, "optimization.step", req_other)
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "control_billing_scope");
    assert_eq!(before, store_snapshot(&world.store, &world.admin).await);
    assert_eq!(sqlite_admission_counts(&world.path).await, counts_before);
    assert_eq!(table.services["reflection"].count(), 0);

    // 2. PerJob factory bound to "management-scope" refuses "other-scope-ctl" AT ADMISSION
    //    with 409 step_inputs_mismatch {"field":"control_billing_scope"} and zero writes!
    let factory = evo_engine::optimization::RoutedRuntimeFactory::new(
        routed_world::paid_runner(&world.store),
        world.journal.clone(),
        evo_engine::optimization::RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
        evo_engine::stage_router::StageBrokerAccount {
            billing_scope: "management-scope".into(),
            actor: "optimizer".into(),
            lease_seconds: 180,
        },
    )
    .unwrap();
    let perjob_disp = ManagementDispatcher::with_optimization_runtime_factory(
        world.store.clone(),
        vec![world.admin.clone()],
        factory,
    )
    .unwrap();
    let mut req_perjob = world.request.clone();
    req_perjob["request_key"] = json!("ref-perjob-billing-scope");
    req_perjob["development_control_id"] = json!("other-scope-ctl");
    let details = assert_refusal(
        "optimization.step",
        perjob_disp
            .execute(&world.admin, "optimization.step", req_perjob)
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "control_billing_scope");
    assert_eq!(before, store_snapshot(&world.store, &world.admin).await);

    // 3. Base control whose billing_scope has NO matching authorized root budget ->
    //    refused AT ADMISSION on serve/plain dispatcher with 409 step_inputs_mismatch
    //    {"field":"control_billing_scope"} and zero writes!
    let orphan_ctl = ConfigProjectionControlV1::registered(
        "orphan-scope-ctl",
        "n",
        "no-such-billing-scope",
        "no-such-root",
        "dev-executor",
        "dev-grader",
        "optimizer",
        "orphan-manifest",
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        env_digest,
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    let orphan_sid =
        evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, &orphan_ctl.id)
            .unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &orphan_sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": orphan_sid,
                "record_kind": evo_engine::development::CONTROL_KIND,
                "payload": orphan_ctl,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let serve_disp = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();
    let before_orphan = store_snapshot(&world.store, &world.admin).await;
    let counts_before_orphan = sqlite_admission_counts(&world.path).await;
    let mut req_orphan = world.request.clone();
    req_orphan["request_key"] = json!("ref-orphan-billing-scope");
    req_orphan["development_control_id"] = json!("orphan-scope-ctl");
    let details = assert_refusal(
        "optimization.step",
        serve_disp
            .execute(&world.admin, "optimization.step", req_orphan)
            .await,
        409,
        "step_inputs_mismatch",
    )
    .unwrap();
    assert_eq!(details["field"], "control_billing_scope");
    assert_eq!(
        before_orphan,
        store_snapshot(&world.store, &world.admin).await
    );
    assert_eq!(
        sqlite_admission_counts(&world.path).await,
        counts_before_orphan
    );
}

#[tokio::test]
async fn pre_upgrade_v1_job_with_committed_reserved_undispatched_call_reconciles_without_dispatch()
{
    use evo_core::optimization::{
        ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
    };
    use evo_core::skill_edit::EvidenceRef;
    use evo_engine::model::{
        CURRENT_BOUND_MODEL_SCHEMA, CurrentBoundModelRequest, CurrentCompilerInputUse,
    };
    use evo_engine::optimization::{
        OPTIMIZATION_STAGE_FACT_SCHEMA, OptimizationJournalStage, StageFact, StageFactKind,
    };
    use evo_storage::budget::{
        BudgetArtifact, BudgetCallReservation, BudgetCallState, BudgetStage,
    };

    let table = RoutingTable::named("n", "v1res", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(&table.price_version(), ROUTED_CAP, &["run-success"]).await;
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
                &world.admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
    }

    #[derive(serde::Serialize)]
    struct TaggedV1<'a> {
        operation: &'static str,
        #[serde(flatten)]
        inner: &'a OptimizationStepManagementRequest,
    }
    let mut v1_req_val = world.v1_request.clone();
    v1_req_val["request_key"] = json!("pre-upgrade-v1-reserved-undispatched");
    let req: OptimizationStepManagementRequest =
        serde_json::from_value(v1_req_val.clone()).unwrap();
    let tagged = TaggedV1 {
        operation: "optimization_step",
        inner: &req,
    };
    let payload = serde_json::to_value(&tagged).unwrap();
    let payload_digest = fingerprint(&tagged).unwrap();
    let id_digest = hash(
        format!(
            "{}\0{}\0{}\0{}",
            world.admin.namespace(),
            world.admin.actor(),
            "optimization.step",
            req.request_key
        )
        .as_bytes(),
    );
    let job_id = format!("management-job-{}", &id_digest[..24]);
    let private_id = format!("management-input-{}", &id_digest[..24]);
    let private = json!({
        "id": private_id,
        "schema_version": "rsia.management_private_input.v1",
        "operation": "optimization.step",
        "payload_digest": payload_digest,
        "payload": payload,
    });
    let private_body = serde_json::to_string(&private).unwrap();
    let private_input_digest = hash(private_body.as_bytes());

    let producer = fingerprint(&(world.admin.namespace(), world.admin.actor(), &job_id)).unwrap();
    let episode_id = format!("management-episode-{producer}");
    let call_id = "v1-reserved-call-001";
    let call_lease_token = "v1-call-lease-token";
    let now_ts = evo_core::now().unwrap();

    // Build a real StepPrepared + CurrentBoundModelRequest + DispatchPrepared StageFact
    // so restart ledger accounting recognizes this Reserved call as owned by the v1 job.
    let (compiler_binding, bound) = {
        let mut s = world.store.session().await.unwrap();
        let current = evo_engine::formal_authority::resolve_current_compiler_inputs(
            &mut s,
            &world.admin,
            &world.compiler,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        let model_req = ModelRequest::build(
            ModelRequestContext {
                request_id: call_id.into(),
                namespace: "n".into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectSuccess,
                episode_id: episode_id.clone(),
                step: 0,
                attempt: 0,
                parent_skill_digest: skill_snapshot_digest(&world.compiler.search_parent).unwrap(),
                bundle_digest: world.compiler.profile.parent_digest.clone(),
                source_closure: vec![EvidenceRef {
                    id: "run-success".into(),
                    digest: hash(b"run-success"),
                }],
                model_digest: hash(b"model"),
                tools_digest: hash(b"tools"),
                rules_digest: hash(b"rules"),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: world.compiler.revoke_watermark,
                max_suggestions: 4,
            },
            vec![ModelInputPart {
                role: ModelInputRole::User,
                label: "prompt".into(),
                content: "pre-upgrade reflection prompt".into(),
            }],
        )
        .unwrap();
        let binding = current.binding().clone();
        let compiler_use = CurrentCompilerInputUse::new(world.compiler.clone(), binding.clone());
        (
            binding,
            CurrentBoundModelRequest::new(model_req, compiler_use).unwrap(),
        )
    };
    let step_request_id = format!("management-opt-{producer}");
    let step_input_body = json!({"v1_step_input": true});
    let step_payload = json!({
        "v1_step_input": true,
        "compiler_request": world.compiler,
        "compiler_binding": compiler_binding,
    });
    let step_prepared_fact = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: "n".into(),
        episode_id: episode_id.clone(),
        step: 0,
        attempt: 0,
        stage: OptimizationJournalStage::Merge,
        kind: StageFactKind::StepPrepared,
        request_id: step_request_id.clone(),
        input_digest: fingerprint(&(fingerprint(&step_input_body).unwrap(), &compiler_binding))
            .unwrap(),
        output_digest: None,
        payload: step_payload,
        dependencies: vec![],
    }
    .seal()
    .unwrap();
    let step_prepared_record_digest = hash(
        serde_json::to_string(&step_prepared_fact)
            .unwrap()
            .as_bytes(),
    );
    let call_input_digest = bound.request.cache_key_digest.clone();
    let request_artifact =
        BudgetArtifact::from_serializable(CURRENT_BOUND_MODEL_SCHEMA, &bound).unwrap();
    let prepared_fact = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: "n".into(),
        episode_id: episode_id.clone(),
        step: 0,
        attempt: 0,
        stage: OptimizationJournalStage::ReflectSuccess,
        kind: StageFactKind::DispatchPrepared,
        request_id: call_id.into(),
        input_digest: fingerprint(&bound).unwrap(),
        output_digest: None,
        payload: serde_json::to_value(&bound).unwrap(),
        dependencies: vec![],
    }
    .seal()
    .unwrap();
    let prepared_record_digest = hash(serde_json::to_string(&prepared_fact).unwrap().as_bytes());

    // Commit a real undispatched `Reserved` budget call with original v1 `source_ids = ["run-success"]`.
    let reservation = BudgetCallReservation {
        billing_scope: "management-scope".into(),
        call_id: call_id.into(),
        dispatch_group_id: episode_id.clone(),
        stage: BudgetStage::Reflection,
        actual_input_digest: call_input_digest.clone(),
        request_artifact: Some(request_artifact.clone()),
        max_cost_micros: 5_000,
        lease_token: call_lease_token.into(),
        lease_until: now_ts + 300,
        now: now_ts,
    };
    let budget_ref_digest_id =
        fingerprint(&("rsia.budget_call_ref.v1", "n", "management-scope", call_id)).unwrap();
    let budget_ref_id = format!("budget-ref-{}", &budget_ref_digest_id[..32]);
    let (reserved_call, budget_ref_body_digest) = {
        let mut s = world.store.session().await.unwrap();
        let outcome = s
            .reserve_budget_call_with_sources_typed(
                &world.journal,
                &reservation,
                &["run-success".to_owned()],
            )
            .await
            .unwrap()
            .expect("v1 reservation must succeed");
        let ref_row = s
            .object_row(&world.admin, "artifact", &budget_ref_id)
            .await
            .unwrap()
            .expect("budget-ref must be stored");
        let body_digest = hash(ref_row.body.as_bytes());
        s.put(
            &world.journal,
            "artifact",
            &step_prepared_fact.artifact_id,
            world.journal.actor(),
            &step_prepared_fact,
        )
        .await
        .unwrap();
        s.put(
            &world.journal,
            "artifact",
            &prepared_fact.artifact_id,
            world.journal.actor(),
            &prepared_fact,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        (outcome, body_digest)
    };
    assert_eq!(reserved_call.state, BudgetCallState::Reserved);

    // Seed the already-started pre-upgrade v1 job referencing that Reserved call.
    let job_record = ManagementJobV2 {
        id: job_id.clone(),
        schema_version: "rsia.management_job.v2".into(),
        operation: "optimization.step".into(),
        request_key: req.request_key.clone(),
        payload_digest,
        owner_actor: world.admin.actor().into(),
        owner_role: world.admin.role(),
        state: ManagementJobState::Running,
        step: "claimed".into(),
        private_input_ref: private_id.clone(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: Some("old-worker-lease".into()),
        lease_until: now_ts + 60,
        generation: 1,
        diagnostics: vec![],
        created_at: now_ts - 10,
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: Some(evo_storage::ManagementOptimizationProgressV2 {
            private_input_digest,
            journal_actor: world.journal.actor().into(),
            stages: vec![
                evo_storage::ManagementOptimizationStageRef {
                    artifact_id: step_prepared_fact.artifact_id.clone(),
                    kind: "step_prepared".into(),
                    request_id: step_request_id,
                    record_digest: step_prepared_record_digest,
                    dispatch_not_performed: false,
                    input_digest: step_prepared_fact.input_digest.clone(),
                    generation: 1,
                },
                evo_storage::ManagementOptimizationStageRef {
                    artifact_id: prepared_fact.artifact_id.clone(),
                    kind: "dispatch_prepared".into(),
                    request_id: call_id.into(),
                    record_digest: prepared_record_digest,
                    dispatch_not_performed: false,
                    input_digest: prepared_fact.input_digest.clone(),
                    generation: 1,
                },
            ],
            calls: vec![evo_storage::ManagementOptimizationCallRef {
                producer_actor: world.journal.actor().into(),
                budget_ref_digest: budget_ref_body_digest,
                producer: evo_storage::ManagementOptimizationCallProducer::Model,
                prepared_stage_id: prepared_fact.artifact_id.clone(),
                generation: 1,
                billing_scope: "management-scope".into(),
                root_budget_id: "management-root".into(),
                call_id: call_id.into(),
                actual_input_digest: call_input_digest,
                request_schema: request_artifact.schema_version,
                request_digest: request_artifact.digest,
                lease_token: call_lease_token.into(),
                lease_epoch: reserved_call.lease_epoch,
            }],
        }),
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: Some(req.development_control_id.clone()),
    };
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &private_id,
            world.admin.actor(),
            &private,
        )
        .await
        .unwrap();
        s.put_edge(
            &world.admin,
            "artifact",
            &private_id,
            "artifact",
            &req.source_selection_ref,
        )
        .await
        .unwrap();
        s.put(
            &world.admin,
            "job",
            &job_id,
            world.admin.actor(),
            &job_record,
        )
        .await
        .unwrap();
        s.put_edge(&world.admin, "job", &job_id, "artifact", &private_id)
            .await
            .unwrap();
        s.put_edge(
            &world.admin,
            "job",
            &job_id,
            "artifact",
            &step_prepared_fact.artifact_id,
        )
        .await
        .unwrap();
        s.put_edge(
            &world.admin,
            "job",
            &job_id,
            "artifact",
            &prepared_fact.artifact_id,
        )
        .await
        .unwrap();
        s.cache(
            &world.admin,
            "optimization.step",
            &req.request_key,
            &tagged,
            &job_id,
            &job_record,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Startup recovery on upgraded v2 dispatcher reconciles the started v1 job
    // WITHOUT sending any upstream request, WITHOUT creating any new budget row,
    // releases the Reserved undispatched call cleanly, and preserves original v1 source_ids!
    let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let done = wait_terminal(&dispatcher, &world.admin, &job_id).await;
    assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("management_worker_exited"),
        "upgraded started v1 job must close via restart reconciliation, not conflict/re-dispatch: {done:?}"
    );
    assert_eq!(table.services["reflection"].count(), 0);
    assert_eq!(table.services["ranking"].count(), 0);
    assert_eq!(sqlite_admission_counts(&world.path).await.3, 1);

    let call_after = world
        .store
        .budget_call(&world.admin, "management-scope", call_id)
        .await
        .unwrap()
        .expect("pre-existing v1 call row must remain persisted");
    assert_eq!(
        call_after.state,
        BudgetCallState::Cancelled,
        "committed Reserved undispatched call must be cleanly released on upgrade recovery"
    );
    let root_after = world
        .store
        .root_budget(&world.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(root_after.reserved_micros, 0);
    assert_eq!(root_after.spent_micros, 0);

    // Original v1 budget-ref source_ids must remain completely untouched.
    {
        let mut s = world.store.session().await.unwrap();
        let budget_ref: Value = s
            .need(&world.admin, "artifact", &budget_ref_id)
            .await
            .unwrap();
        assert_eq!(budget_ref["source_ids"], json!(["run-success"]));
        s.commit().await.unwrap();
    }

    // Same-key replay of the v1 request still returns the terminal job with zero writes.
    let before_replay = store_snapshot(&world.store, &world.admin).await;
    let ManagementOutcome::Job(replayed) = dispatcher
        .execute(&world.admin, "optimization.step", v1_req_val)
        .await
        .unwrap()
    else {
        panic!("expected Job replay");
    };
    assert_eq!(replayed.id, job_id);
    assert_eq!(replayed.state, ManagementJobState::Failed);
    assert_eq!(
        before_replay,
        store_snapshot(&world.store, &world.admin).await
    );
}

/// Archiving service runs through `memory.cleanup.run` (`run_archive_after_days`)
/// must preserve byte-for-byte `trace_export::prepare_native_members` output,
/// identical `check_step_in_use_content_in_session` results, and typed
/// `409 trace_content_in_use` admission refusal (including when the archived
/// service run id enters only via skill `dependencies`; `plan2:A1-17`,
/// `plan2:AM-50`, `plan2:D-84`).
#[tokio::test]
async fn archived_service_run_preserves_trace_export_and_trace_content_in_use_guards() {
    Box::pin(run_archived_service_run_trace_export_and_in_use_guards()).await;
}

async fn run_archived_service_run_trace_export_and_in_use_guards() {
    use evo_core::Prepare;
    use evo_engine::release_store::LoadedRunApplicationSnapshot;
    use evo_engine::service::{CompleteHostPrepareConfig, HostService};
    use evo_engine::step_control::check_step_in_use_content_in_session;
    use evo_engine::trace_export::prepare_native_members;
    use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind as MemoryKind};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("activated-archived-inuse.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build/activated.sqlite3"),
        &path,
    )
    .unwrap();
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();
    let gateway_host = Context::new("n", "gateway-host", Role::Host).unwrap();
    let agent = Context::new("n", "agent-a", Role::Agent).unwrap();
    let active_run_id = "run-ea8bc3f0f6794ae26de28986";

    let (profile_id, root_id, env_digest, svc_active_id, svc_zero_id, zero_run_id) =
        Box::pin(async {
            let (frozen, root, active_snapshot) = {
                let mut s = store.session().await.unwrap();
                let mut profiles: Vec<Value> = s
                    .list::<Value>(&admin, "artifact")
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|v| v["schema_version"] == "rsia.frozen_compiler_profile.v2")
                    .collect();
                let frozen: evo_engine::formal_authority::FrozenCompilerProfileV2 =
                    serde_json::from_value(profiles.pop().unwrap()).unwrap();
                let mut roots: Vec<Value> = s
                    .list::<Value>(&admin, "artifact")
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|v| v["schema_version"] == "rsia.empty_root_authorization.v1")
                    .collect();
                let root: EmptyRootAuthorization =
                    serde_json::from_value(roots.pop().unwrap()).unwrap();
                let active_snapshot: LoadedRunApplicationSnapshot = s
                    .need(
                        &admin,
                        "artifact",
                        "run-snapshot-v3-run-ea8bc3f0f6794ae26de28986",
                    )
                    .await
                    .unwrap();
                assert!(active_snapshot.release_id.is_some());
                s.commit().await.unwrap();
                (frozen, root, active_snapshot)
            };

            {
                let mut s = store.session().await.unwrap();
                let wm = s.watermark(&admin).await.unwrap().unwrap().0 as u64;
                let compiler = CompilerInputRequest {
                    profile: evo_core::contract::Profile {
                        id: frozen.profile_id.clone(),
                        evolution_enabled: true,
                        parent_digest: root.digest().unwrap(),
                        baseline_digest: frozen.baseline_digest().unwrap(),
                    },
                    search_parent: root.skill.clone(),
                    baseline: frozen.baseline_skill.clone(),
                    search_parent_strategy: root.strategy.clone(),
                    expected_parent_strategy_digest: None,
                    baseline_strategy: frozen.baseline_strategy.clone(),
                    capabilities: frozen.capabilities.clone(),
                    environment_digest: frozen.environment_digest.clone(),
                    purpose: Purpose::Development,
                    revoke_watermark: wm,
                };
                compile_current_in_session(
                    &mut s,
                    &admin,
                    &compiler,
                    &SkillPatch::default(),
                    &ImproverPatch::default(),
                )
                .await
                .unwrap();
                s.commit().await.unwrap();
            }

            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        root_budget_id: "arch-inuse-root".into(),
                        billing_scope: "arch-inuse-scope".into(),
                        allowed_namespaces: vec!["n".into()],
                        currency: "USD".into(),
                        pricing_version: "p".into(),
                        payment_subject: "fixture".into(),
                        authorization_receipt_digest: hash(b"arch-inuse-auth"),
                        per_call_cap_micros: 10_000,
                        total_limit_micros: 100_000,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();
            register_base_config_control(
                &store,
                &admin,
                "arch-inuse-base-ctl",
                "arch-inuse-scope",
                "arch-inuse-root",
                &frozen.environment_digest,
                vec![],
            )
            .await;

            let service = HostService::new(store.clone(), gateway_host.clone()).unwrap();
            let svc_active = service
                .record_service_facts(&gateway_host, active_run_id)
                .await
                .unwrap();
            let zero_prepare_cfg = CompleteHostPrepareConfig {
                profile_id: active_snapshot.profile_id.clone(),
                system_snapshot: active_snapshot
                    .current_v3()
                    .unwrap()
                    .system_snapshot
                    .clone(),
                host_surface_id: active_snapshot.host_surface_id.clone(),
                host_capabilities: active_snapshot.raw_capabilities().unwrap().clone(),
                evolution_enabled: false,
                capability_level: active_snapshot.capability_level,
            };
            let zero_prepared = service
                .prepare_complete(
                    &agent,
                    Prepare {
                        request_key: "zero-skill-prepare-archived-test".into(),
                        goal: "zero baseline goal archived".into(),
                        capabilities: zero_prepare_cfg
                            .host_capabilities
                            .granted
                            .iter()
                            .cloned()
                            .collect(),
                    },
                    &zero_prepare_cfg,
                )
                .await
                .unwrap();
            let svc_zero = service
                .record_service_facts(&gateway_host, &zero_prepared.run.id)
                .await
                .unwrap();
            (
                frozen.profile_id,
                root.id,
                frozen.environment_digest,
                svc_active.record.id,
                svc_zero.record.id,
                zero_prepared.run.id,
            )
        })
        .await;
    let _ = env_digest;

    // Capture exact pre-archive trace_export members and step_control in-use outcomes.
    let (pre_export_active, pre_export_zero) = Box::pin(async {
        let mut s = store.session().await.unwrap();
        let active_m = prepare_native_members(&admin, &mut s, std::slice::from_ref(&svc_active_id))
            .await
            .unwrap();
        let zero_m = prepare_native_members(&admin, &mut s, std::slice::from_ref(&svc_zero_id))
            .await
            .unwrap();
        assert!(matches!(
            check_step_in_use_content_in_session(&mut s, &admin, std::slice::from_ref(&svc_active_id)).await,
            Err(evo_core::Error::Conflict(ref c)) if c == "trace_content_in_use"
        ));
        assert!(
            check_step_in_use_content_in_session(&mut s, &admin, std::slice::from_ref(&svc_zero_id))
                .await
                .is_ok()
        );
        s.commit().await.unwrap();
        (active_m, zero_m)
    })
    .await;

    // Create a memory bank, backdate both service runs, and archive them through
    // the real `memory.cleanup.run` command.
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    Box::pin(async {
        let bank_id = {
            let mut s = store.session().await.unwrap();
            let created = s
                .create_memory_bank(
                    &admin,
                    MemoryKind::PersistentDev,
                    &CreateBankRequest {
                        request_key: "arch-opt-bank".into(),
                        repo_id: "repo-opt".into(),
                        bank_label: "main".into(),
                        data_use: DataUse::Development,
                    },
                )
                .await
                .unwrap();
            s.commit().await.unwrap();
            created.bank_id
        };
        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        for rid in [active_run_id, zero_run_id.as_str()] {
            let raw_body: String = evo_storage::sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap();
            let mut val: Value = serde_json::from_str(&raw_body).unwrap();
            val["created_at"] = json!(1);
            evo_storage::sqlx::query(
                "UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(val.to_string())
            .bind(rid)
            .execute(&pool)
            .await
            .unwrap();
        }
        pool.close().await;

        let ManagementOutcome::Job(arch_job) = dispatcher
            .execute(
                &admin,
                "memory.cleanup.run",
                json!({
                    "request_key": "arch-opt-runs",
                    "bank_id": bank_id,
                    "receipt_retention_days": 30,
                    "run_archive_after_days": 30,
                }),
            )
            .await
            .unwrap()
        else {
            panic!("expected Job");
        };
        let arch_done = wait_terminal(&dispatcher, &admin, &arch_job.id).await;
        assert_eq!(
            arch_done.state,
            ManagementJobState::Succeeded,
            "{arch_done:?}"
        );
        let arch_res = serde_json::to_value(arch_done.result.as_ref().unwrap()).unwrap();
        assert_eq!(arch_res["runs_archived"], 2);

        let mut s = store.session().await.unwrap();
        for rid in [active_run_id, zero_run_id.as_str()] {
            let body: Value = s.need(&admin, "artifact", rid).await.unwrap();
            assert_eq!(body["schema_version"], "rsia.service_run_archive.v1");
            assert!(body.get("goal").is_none());
        }
        s.commit().await.unwrap();
    })
    .await;

    // 1 & 2. `trace_export::prepare_native_members` matches byte-for-byte, and
    //        `check_step_in_use_content_in_session` matches pre-archive outcomes.
    Box::pin(async {
        let mut s = store.session().await.unwrap();
        let post_export_active = prepare_native_members(&admin, &mut s, std::slice::from_ref(&svc_active_id))
            .await
            .unwrap();
        let post_export_zero = prepare_native_members(&admin, &mut s, std::slice::from_ref(&svc_zero_id))
            .await
            .unwrap();
        let assert_members_eq =
            |post: &evo_engine::trace_export::NativeCandidateMembers,
             pre: &evo_engine::trace_export::NativeCandidateMembers| {
                assert_eq!(post.candidate_digest, pre.candidate_digest);
                assert_eq!(post.total_bytes, pre.total_bytes);
                let post_files: Vec<(&str, &[u8])> = post
                    .files
                    .iter()
                    .map(|f| (f.path.as_str(), f.bytes.as_slice()))
                    .collect();
                let pre_files: Vec<(&str, &[u8])> = pre
                    .files
                    .iter()
                    .map(|f| (f.path.as_str(), f.bytes.as_slice()))
                    .collect();
                assert_eq!(post_files, pre_files);
                let post_snaps: Vec<(&str, &str, &str)> = post
                    .source_snapshots
                    .iter()
                    .map(|s| {
                        (
                            s.source_id.as_str(),
                            s.owner_actor.as_str(),
                            s.storage_body_sha256.as_str(),
                        )
                    })
                    .collect();
                let pre_snaps: Vec<(&str, &str, &str)> = pre
                    .source_snapshots
                    .iter()
                    .map(|s| {
                        (
                            s.source_id.as_str(),
                            s.owner_actor.as_str(),
                            s.storage_body_sha256.as_str(),
                        )
                    })
                    .collect();
                assert_eq!(post_snaps, pre_snaps);
            };
        assert_members_eq(&post_export_active, &pre_export_active);
        assert_members_eq(&post_export_zero, &pre_export_zero);

        assert!(matches!(
            check_step_in_use_content_in_session(&mut s, &admin, std::slice::from_ref(&svc_active_id)).await,
            Err(evo_core::Error::Conflict(ref c)) if c == "trace_content_in_use"
        ));
        assert!(
            check_step_in_use_content_in_session(&mut s, &admin, std::slice::from_ref(&svc_zero_id))
                .await
                .is_ok()
        );
        s.commit().await.unwrap();
    })
    .await;

    // 3. `optimization.step` v2 admission with archived runs.
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &admin, &ImproverPatch::default()).await;
    let template_ref = Box::pin(async {
        let ManagementOutcome::Command(bind_out) = dispatcher
            .execute(
                &admin,
                "development.edit_template.register",
                json!({
                    "request_key": "bind-arch-inuse",
                    "bind": {
                        "profile_id": profile_id,
                        "skill_id": "skill-arch-inuse",
                        "skill_version": "v1",
                        "parent": {"kind": "empty_root", "id": root_id},
                    }
                }),
            )
            .await
            .unwrap()
        else {
            panic!("expected command outcome");
        };
        bind_out["edit_template_ref"].as_str().unwrap().to_owned()
    })
    .await;

    // (a) Active-release `svc_active` in `source_selection_ref` -> 409 trace_content_in_use, 0 writes.
    Box::pin(async {
        let grant_active = grant_sources_cmd(&dispatcher, &admin, &[&svc_active_id]).await;
        let before_a = store_snapshot(&store, &admin).await;
        let counts_a = sqlite_admission_counts(&path).await;
        assert_refusal(
            "optimization.step",
            dispatcher
                .execute(
                    &admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": "arch-inuse-selected",
                        "profile_id": profile_id,
                        "parent": {"kind": "empty_root", "id": root_id},
                        "source_selection_ref": grant_active,
                        "edit_template_ref": template_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "arch-inuse-base-ctl",
                    }),
                )
                .await,
            409,
            "trace_content_in_use",
        );
        assert_eq!(before_a, store_snapshot(&store, &admin).await);
        assert_eq!(sqlite_admission_counts(&path).await, counts_a);
    })
    .await;

    // (b) `svc_active` (whose run -> artifact edge reaches archived `rsia.service_run_archive.v1`)
    //     entering ONLY via skill `dependencies` -> `resolve_current_compiler_inputs_typed` returns
    //     `ServiceRunNotInFormalClosure` -> `check_step_in_use_content_typed` refuses with
    //     `409 trace_content_in_use` (NOT generic 409 conflict!), 0 writes.
    {
        let label = "svc-fact-dep";
        let dep_id = svc_active_id.clone();
        Box::pin(async {
            let closure_env = hash(format!("arch-closure-{label}").as_bytes());
            let prof_name = format!("prof-arch-{label}");
            let ctl_name = format!("ctl-arch-{label}");
            let mut fx = trusted_compiler_inputs::inputs(
                "n",
                &prof_name,
                SkillSnapshot {
                    content: "base".into(),
                    applicability: "a".into(),
                    counterexample: "c".into(),
                    required_capabilities: vec![],
                    dependencies: vec![dep_id],
                },
                Strategy::default(),
                HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                &closure_env,
            );
            fx.root.profile_digest = fingerprint(&fx.frozen).unwrap();
            fx.profile.parent_digest = fx.root.digest().unwrap();
            fx.profile.baseline_digest = fx.frozen.baseline_digest().unwrap();
            trusted_compiler_inputs::install(&store, &fx).await.unwrap();
            register_base_config_control(
                &store,
                &admin,
                &ctl_name,
                "arch-inuse-scope",
                "arch-inuse-root",
                &closure_env,
                vec![],
            )
            .await;
            let closure_tpl = SkillEditBatch {
                schema_version: SKILL_EDIT_SCHEMA.into(),
                compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
                namespace: "n".into(),
                profile_id: prof_name.clone(),
                skill_id: format!("skill-{label}"),
                skill_version: "v1".into(),
                input_digest: skill_snapshot_digest(&fx.root.skill).unwrap(),
                approved_parent_digest: fx.profile.parent_digest.clone(),
                safe_baseline_digest: fx.profile.baseline_digest.clone(),
                evidence: EvidenceClosure {
                    support: vec![],
                    counterexamples: vec![],
                    dependencies: vec![],
                },
                edits: vec![],
            };
            let closure_tpl_ref =
                register_edit_template_cmd(&dispatcher, &admin, &closure_tpl).await;
            let grant_clean = grant_sources_cmd(&dispatcher, &admin, &["S1"]).await;
            let before_dep = store_snapshot(&store, &admin).await;
            let counts_dep = sqlite_admission_counts(&path).await;
            assert_refusal(
                "optimization.step",
                dispatcher
                    .execute(
                        &admin,
                        "optimization.step",
                        json!({
                            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                            "request_key": format!("arch-inuse-dep-{label}"),
                            "profile_id": prof_name,
                            "parent": {"kind": "empty_root", "id": fx.root.id},
                            "source_selection_ref": grant_clean,
                            "edit_template_ref": closure_tpl_ref,
                            "improver_patch_ref": patch_ref,
                            "development_control_id": ctl_name,
                        }),
                    )
                    .await,
                409,
                "trace_content_in_use",
            );
            assert_eq!(before_dep, store_snapshot(&store, &admin).await);
            assert_eq!(sqlite_admission_counts(&path).await, counts_dep);
        })
        .await;
    }

    // (d) Zero-skill baseline `svc_zero` -> ADMITTED.
    Box::pin(async {
        let grant_zero = grant_sources_cmd(&dispatcher, &admin, &[&svc_zero_id]).await;
        let ok_zero = dispatcher
            .execute(
                &admin,
                "optimization.step",
                json!({
                    "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "arch-zero-baseline-selected",
                    "profile_id": profile_id,
                    "parent": {"kind": "empty_root", "id": root_id},
                    "source_selection_ref": grant_zero,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "arch-inuse-base-ctl",
                }),
            )
            .await
            .unwrap();
        let ManagementOutcome::Job(zero_job) = ok_zero else {
            panic!("expected zero-skill archived baseline step to be admitted");
        };
        let _ = wait_terminal(&dispatcher, &admin, &zero_job.id).await;
    })
    .await;
}

/// Under formal dependency recognition for service runs (present and archived
/// `rsia.service_run_archive.v1`):
/// 1) a zero-skill witnessed service-fact source in skill `dependencies`
///    compiles, preserves its exact formal closure digest across archiving, and
///    admits `optimization.step` both before and after archiving;
/// 2) an active-release service-fact source entering ONLY via skill
///    `dependencies` still refuses with `409 trace_content_in_use` (never
///    regressing to generic `conflict`) and zero writes both before and after
///    archiving;
/// 3) an invalid (missing host witness / corrupt) snapshot on a skill-dependency
///    service-fact source refuses with generic `409 conflict` (NOT
///    `trace_content_in_use`, NOT admitted) and zero writes both before and
///    after archiving (plan2:A1-17, plan2:AM-50, plan2:D-123).
#[tokio::test]
async fn formal_dependency_memory_skill_dep_in_use_zero_skill_and_invalid_snapshot_present_and_archived()
 {
    use evo_core::Prepare;
    use evo_engine::formal_authority::resolve_current_compiler_inputs;
    use evo_engine::release_store::LoadedRunApplicationSnapshot;
    use evo_engine::service::{CompleteHostPrepareConfig, HostService};
    use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind as MemoryKind};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fdm-inuse.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build/activated.sqlite3"),
        &path,
    )
    .unwrap();
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();
    let gateway_host = Context::new("n", "gateway-host", Role::Host).unwrap();
    let agent = Context::new("n", "agent-a", Role::Agent).unwrap();
    let active_run_id = "run-ea8bc3f0f6794ae26de28986";

    let (svc_active_id, svc_zero_id, zero_run_id, svc_invalid_id, invalid_run_id, invalid_snap_id) =
        Box::pin(async {
            let active_snapshot = {
                let mut s = store.session().await.unwrap();
                let active_run: Value = s.need(&admin, "artifact", active_run_id).await.unwrap();
                let active_snap_id = active_run["snapshot_id"].as_str().unwrap().to_owned();
                let active_snap_val: Value =
                    s.need(&admin, "artifact", &active_snap_id).await.unwrap();
                serde_json::from_value::<LoadedRunApplicationSnapshot>(active_snap_val).unwrap()
            };

            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        root_budget_id: "fdm-inuse-root".into(),
                        billing_scope: "fdm-inuse-scope".into(),
                        allowed_namespaces: vec!["n".into()],
                        currency: "USD".into(),
                        pricing_version: "p".into(),
                        payment_subject: "fixture".into(),
                        authorization_receipt_digest: hash(b"fdm-inuse-auth"),
                        per_call_cap_micros: 10_000,
                        total_limit_micros: 200_000,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();

            let service = HostService::new(store.clone(), gateway_host.clone()).unwrap();
            let svc_active = service
                .record_service_facts(&gateway_host, active_run_id)
                .await
                .unwrap();

            let zero_prepare_cfg = CompleteHostPrepareConfig {
                profile_id: active_snapshot.profile_id.clone(),
                system_snapshot: active_snapshot
                    .current_v3()
                    .unwrap()
                    .system_snapshot
                    .clone(),
                host_surface_id: active_snapshot.host_surface_id.clone(),
                host_capabilities: active_snapshot.raw_capabilities().unwrap().clone(),
                evolution_enabled: false,
                capability_level: active_snapshot.capability_level,
            };
            let zero_prepared = service
                .prepare_complete(
                    &agent,
                    Prepare {
                        request_key: "fdm-zero-prepare".into(),
                        goal: "zero skill dep goal".into(),
                        capabilities: zero_prepare_cfg
                            .host_capabilities
                            .granted
                            .iter()
                            .cloned()
                            .collect(),
                    },
                    &zero_prepare_cfg,
                )
                .await
                .unwrap();
            let svc_zero = service
                .record_service_facts(&gateway_host, &zero_prepared.run.id)
                .await
                .unwrap();

            let invalid_prepared = service
                .prepare_complete(
                    &agent,
                    Prepare {
                        request_key: "fdm-invalid-prepare".into(),
                        goal: "invalid snapshot dep goal".into(),
                        capabilities: zero_prepare_cfg
                            .host_capabilities
                            .granted
                            .iter()
                            .cloned()
                            .collect(),
                    },
                    &zero_prepare_cfg,
                )
                .await
                .unwrap();
            let svc_invalid = service
                .record_service_facts(&gateway_host, &invalid_prepared.run.id)
                .await
                .unwrap();

            (
                svc_active.record.id,
                svc_zero.record.id,
                zero_prepared.run.id,
                svc_invalid.record.id,
                invalid_prepared.run.id,
                invalid_prepared.run.snapshot_id,
            )
        })
        .await;

    // Tamper `invalid_snap_id` without a new Role::Host witness so snapshot validation fails.
    {
        let mut s = store.session().await.unwrap();
        let mut snap: Value = s.need(&admin, "artifact", &invalid_snap_id).await.unwrap();
        snap["evolution_enabled"] = json!(true);
        s.put(&admin, "artifact", &invalid_snap_id, admin.actor(), &snap)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let patch_ref =
        register_improver_patch_cmd(&dispatcher, &admin, &ImproverPatch::default()).await;
    let grant_clean = grant_sources_cmd(&dispatcher, &admin, &["S1"]).await;

    // Install 3 profiles whose skill `dependencies` each point to one of the 3
    // service-fact sources (while `source_selection_ref` selects clean `"S1"`).
    let install_dep_profile = |prof_name: &str, ctl_name: &str, dep_id: &str| {
        let store = store.clone();
        let admin = admin.clone();
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let prof_name = prof_name.to_owned();
        let ctl_name = ctl_name.to_owned();
        let dep_id = dep_id.to_owned();
        Box::pin(async move {
            let env_digest = hash(format!("fdm-env-{prof_name}").as_bytes());
            let mut fx = trusted_compiler_inputs::inputs(
                "n",
                &prof_name,
                SkillSnapshot {
                    content: "base".into(),
                    applicability: "a".into(),
                    counterexample: "c".into(),
                    required_capabilities: vec![],
                    dependencies: vec![dep_id],
                },
                Strategy::default(),
                HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                &env_digest,
            );
            fx.root.profile_digest = fingerprint(&fx.frozen).unwrap();
            fx.profile.parent_digest = fx.root.digest().unwrap();
            fx.profile.baseline_digest = fx.frozen.baseline_digest().unwrap();
            trusted_compiler_inputs::install(&store, &fx).await.unwrap();
            register_base_config_control(
                &store,
                &admin,
                &ctl_name,
                "fdm-inuse-scope",
                "fdm-inuse-root",
                &env_digest,
                vec![],
            )
            .await;
            let tpl = SkillEditBatch {
                schema_version: SKILL_EDIT_SCHEMA.into(),
                compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
                namespace: "n".into(),
                profile_id: prof_name,
                skill_id: format!("skill-{ctl_name}"),
                skill_version: "v1".into(),
                input_digest: skill_snapshot_digest(&fx.root.skill).unwrap(),
                approved_parent_digest: fx.profile.parent_digest.clone(),
                safe_baseline_digest: fx.profile.baseline_digest.clone(),
                evidence: EvidenceClosure {
                    support: vec![],
                    counterexamples: vec![],
                    dependencies: vec![],
                },
                edits: vec![],
            };
            let tpl_ref = register_edit_template_cmd(&dispatcher, &admin, &tpl).await;
            (fx, tpl_ref)
        })
    };

    let (zero_fx, zero_tpl_ref) =
        install_dep_profile("prof-fdm-zero", "ctl-fdm-zero", &svc_zero_id).await;
    let (active_fx, active_tpl_ref) =
        install_dep_profile("prof-fdm-active", "ctl-fdm-active", &svc_active_id).await;
    let (invalid_fx, invalid_tpl_ref) =
        install_dep_profile("prof-fdm-invalid", "ctl-fdm-invalid", &svc_invalid_id).await;
    // Mixed profile whose `empty_root` carries BOTH a physical edge to the
    // invalid-snapshot service run (`"artifact"`, visited first in formal
    // closure -> `ServiceRunSnapshotInvalid`) and a skill dependency on the
    // active-release service-fact `"run"` (`svc_active_id`). The
    // `OptimizationStep` fallback on `ServiceRunSnapshotInvalid` must still
    // run `check_step_in_use_content_typed` and refuse with `409 trace_content_in_use`.
    let (mixed_fx, mixed_tpl_ref) =
        install_dep_profile("prof-fdm-mixed", "ctl-fdm-mixed", &svc_active_id).await;
    {
        let mut s = store.session().await.unwrap();
        s.put_edge(
            &admin,
            "artifact",
            &mixed_fx.root.id,
            "artifact",
            &invalid_run_id,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Backdate all 3 service runs BEFORE capturing the pre-archive formal closure
    // digest and compiling `zero_fx` so archiving changes only storage form
    // (`evo_core::Run` -> `rsia.service_run_archive.v1`) and not `created_at`.
    Box::pin(async {
        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        for rid in [active_run_id, zero_run_id.as_str(), invalid_run_id.as_str()] {
            let raw_body: String = evo_storage::sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap();
            let mut val: Value = serde_json::from_str(&raw_body).unwrap();
            val["created_at"] = json!(1);
            evo_storage::sqlx::query(
                "UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(val.to_string())
            .bind(rid)
            .execute(&pool)
            .await
            .unwrap();
        }
        pool.close().await;
    })
    .await;

    // Compile the zero-skill bundle for `zero_fx` so `zero_skill_bundle_missing` passes.
    let pre_archive_closure_digest = Box::pin(async {
        let mut s = store.session().await.unwrap();
        let wm = u64::try_from(s.watermark(&admin).await.unwrap().unwrap().0).unwrap();
        let compiler = CompilerInputRequest {
            profile: zero_fx.profile.clone(),
            search_parent: zero_fx.root.skill.clone(),
            baseline: zero_fx.frozen.baseline_skill.clone(),
            search_parent_strategy: zero_fx.root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: zero_fx.frozen.baseline_strategy.clone(),
            capabilities: zero_fx.frozen.capabilities.clone(),
            environment_digest: zero_fx.frozen.environment_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: wm,
        };
        let resolved = resolve_current_compiler_inputs(&mut s, &admin, &compiler)
            .await
            .unwrap();
        let closure_digest = resolved.binding().closure.digest.clone();
        compile_current_in_session(
            &mut s,
            &admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        closure_digest
    })
    .await;

    let bank_id = Box::pin(async {
        let mut s = store.session().await.unwrap();
        let created = s
            .create_memory_bank(
                &admin,
                MemoryKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "fdm-arch-bank".into(),
                    repo_id: "repo-fdm".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        created.bank_id
    })
    .await;

    for phase in ["present", "archived"] {
        if phase == "archived" {
            // Archive all 3 already-backdated service runs via `memory.cleanup.run`.
            Box::pin(async {
                let ManagementOutcome::Job(arch_job) = dispatcher
                    .execute(
                        &admin,
                        "memory.cleanup.run",
                        json!({
                            "request_key": "fdm-archive-all-three",
                            "bank_id": bank_id,
                            "receipt_retention_days": 30,
                            "run_archive_after_days": 30,
                        }),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected Job");
                };
                let arch_done = wait_terminal(&dispatcher, &admin, &arch_job.id).await;
                assert_eq!(
                    arch_done.state,
                    ManagementJobState::Succeeded,
                    "{arch_done:?}"
                );
                let arch_res = serde_json::to_value(arch_done.result.as_ref().unwrap()).unwrap();
                assert_eq!(arch_res["runs_archived"], 3);

                let mut s = store.session().await.unwrap();
                let wm = u64::try_from(s.watermark(&admin).await.unwrap().unwrap().0).unwrap();
                let compiler = CompilerInputRequest {
                    profile: zero_fx.profile.clone(),
                    search_parent: zero_fx.root.skill.clone(),
                    baseline: zero_fx.frozen.baseline_skill.clone(),
                    search_parent_strategy: zero_fx.root.strategy.clone(),
                    expected_parent_strategy_digest: None,
                    baseline_strategy: zero_fx.frozen.baseline_strategy.clone(),
                    capabilities: zero_fx.frozen.capabilities.clone(),
                    environment_digest: zero_fx.frozen.environment_digest.clone(),
                    purpose: Purpose::Development,
                    revoke_watermark: wm,
                };
                let resolved_after = resolve_current_compiler_inputs(&mut s, &admin, &compiler)
                    .await
                    .unwrap();
                assert_eq!(
                    resolved_after.binding().closure.digest,
                    pre_archive_closure_digest,
                    "archived zero-skill service run must preserve exact compiler closure digest"
                );
                s.commit().await.unwrap();
            })
            .await;
        }

        // 1) Zero-skill service-fact source in skill `dependencies` -> ADMITTED.
        Box::pin(async {
            let admitted = dispatcher
                .execute(
                    &admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": format!("fdm-zero-admit-{phase}"),
                        "profile_id": "prof-fdm-zero",
                        "parent": {"kind": "empty_root", "id": zero_fx.root.id},
                        "source_selection_ref": grant_clean,
                        "edit_template_ref": zero_tpl_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "ctl-fdm-zero",
                    }),
                )
                .await
                .unwrap();
            let ManagementOutcome::Job(job) = admitted else {
                panic!("{phase}: expected zero-skill skill-dependency step to be admitted");
            };
            let _ = wait_terminal(&dispatcher, &admin, &job.id).await;
        })
        .await;

        // 2) Active-release service-fact source ONLY in skill `dependencies` ->
        //    409 `trace_content_in_use` (never generic `conflict`), 0 writes.
        Box::pin(async {
            let before = store_snapshot(&store, &admin).await;
            let counts = sqlite_admission_counts(&path).await;
            assert_refusal(
                "optimization.step",
                dispatcher
                    .execute(
                        &admin,
                        "optimization.step",
                        json!({
                            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                            "request_key": format!("fdm-active-inuse-{phase}"),
                            "profile_id": "prof-fdm-active",
                            "parent": {"kind": "empty_root", "id": active_fx.root.id},
                            "source_selection_ref": grant_clean,
                            "edit_template_ref": active_tpl_ref,
                            "improver_patch_ref": patch_ref,
                            "development_control_id": "ctl-fdm-active",
                        }),
                    )
                    .await,
                409,
                "trace_content_in_use",
            );
            assert_eq!(before, store_snapshot(&store, &admin).await);
            assert_eq!(sqlite_admission_counts(&path).await, counts);
        })
        .await;

        // 3) Invalid snapshot (missing host witness) on skill-dependency service-fact
        //    source -> generic 409 `conflict` (NOT `trace_content_in_use`), 0 writes.
        Box::pin(async {
            let before = store_snapshot(&store, &admin).await;
            let counts = sqlite_admission_counts(&path).await;
            let err = dispatcher
                .execute(
                    &admin,
                    "optimization.step",
                    json!({
                        "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                        "request_key": format!("fdm-invalid-snap-{phase}"),
                        "profile_id": "prof-fdm-invalid",
                        "parent": {"kind": "empty_root", "id": invalid_fx.root.id},
                        "source_selection_ref": grant_clean,
                        "edit_template_ref": invalid_tpl_ref,
                        "improver_patch_ref": patch_ref,
                        "development_control_id": "ctl-fdm-invalid",
                    }),
                )
                .await
                .expect_err("invalid snapshot on skill dependency must refuse");
            assert!(
                matches!(err, CommandError::Engine(Error::Conflict(ref msg)) if msg != "trace_content_in_use"),
                "{phase}: expected generic 409 conflict, got {err:?}"
            );
            assert_eq!(before, store_snapshot(&store, &admin).await);
            assert_eq!(sqlite_admission_counts(&path).await, counts);
        })
        .await;

        // 4) Mixed closure hitting `ServiceRunSnapshotInvalid` on an earlier
        //    `"artifact"` edge while `skill.dependencies` also references the
        //    active-release `"run"` -> `OptimizationStep` fallback on
        //    `ServiceRunSnapshotInvalid` MUST still surface `409 trace_content_in_use`
        //    with zero writes (plan2:D-123, plan2:A1-17).
        Box::pin(async {
            let before = store_snapshot(&store, &admin).await;
            let counts = sqlite_admission_counts(&path).await;
            assert_refusal(
                "optimization.step",
                dispatcher
                    .execute(
                        &admin,
                        "optimization.step",
                        json!({
                            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
                            "request_key": format!("fdm-mixed-invalid-inuse-{phase}"),
                            "profile_id": "prof-fdm-mixed",
                            "parent": {"kind": "empty_root", "id": mixed_fx.root.id},
                            "source_selection_ref": grant_clean,
                            "edit_template_ref": mixed_tpl_ref,
                            "improver_patch_ref": patch_ref,
                            "development_control_id": "ctl-fdm-mixed",
                        }),
                    )
                    .await,
                409,
                "trace_content_in_use",
            );
            assert_eq!(before, store_snapshot(&store, &admin).await);
            assert_eq!(sqlite_admission_counts(&path).await, counts);
        })
        .await;
    }
}
