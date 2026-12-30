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
