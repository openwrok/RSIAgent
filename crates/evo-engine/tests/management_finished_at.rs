//! Terminal management job `finished_at` write-path tests (`plan2:H1-02`).

use evo_core::{Context, Role, hash};
use evo_engine::dispatch::{
    ManagementCancelArrival, ManagementDispatcher, ManagementJobState, ManagementJobV2,
    ManagementProbeComposeResultV2, ManagementResultV2, VersionedManagementJob, ViewContext,
};
use evo_storage::Store;
use serde_json::{Value, json};

fn stable_id(prefix: &str, ctx: &Context, operation: &str, request_key: &str) -> String {
    let digest = hash(
        format!(
            "{}\0{}\0{}\0{}",
            ctx.namespace(),
            ctx.actor(),
            operation,
            request_key
        )
        .as_bytes(),
    );
    format!("{prefix}-{}", &digest[..24])
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> ManagementJobV2 {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let record = dispatcher.status(ctx, job_id).await.unwrap();
            if matches!(
                record.identity().state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Cancelled
                    | ManagementJobState::Blocked
            ) {
                let VersionedManagementJob::V2(job) = record else {
                    panic!("expected v2 management job");
                };
                return job;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("management job should reach a terminal state")
}

#[tokio::test]
async fn all_terminal_states_record_finished_at_while_non_terminal_and_legacy_preserve_absence() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
    let admin = Context::new("default", "admin", Role::Admin).unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // 1. Succeeded path: development.probe_compose.disable
    let ok_queued = dispatcher
        .submit(
            &admin,
            "development.probe_compose.disable",
            json!({
                "schema_version": "rsia.management.development_probe_compose_disable.v1",
                "request_key": "finished-at-ok-1",
                "reason": "test_terminal_timestamp",
            }),
        )
        .await
        .unwrap();
    let ok_id = ok_queued.identity().id.to_owned();
    let ok_done = wait_terminal(&dispatcher, &admin, &ok_id).await;
    assert_eq!(ok_done.state, ManagementJobState::Succeeded);
    let ok_finished = ok_done
        .finished_at
        .expect("succeeded job must persist finished_at");
    assert!(ok_finished >= ok_done.created_at);

    // Late-cancelling an already-terminal job with finished_at preserves the original timestamp.
    let late_cancelled = dispatcher.cancel(&admin, &ok_id).await.unwrap();
    let VersionedManagementJob::V2(late_job) = late_cancelled else {
        panic!("expected v2 management job");
    };
    assert!(late_job.cancel_requested);
    assert_eq!(
        late_job.cancel_arrival,
        Some(ManagementCancelArrival::AfterSideEffect)
    );
    assert_eq!(
        late_job.finished_at,
        Some(ok_finished),
        "late cancel must not overwrite existing finished_at"
    );

    // 2. Failed path: import.execute with a missing selection id
    let fail_queued = dispatcher
        .submit(
            &admin,
            "import.execute",
            json!({
                "schema_version": "rsia.management.import_execute.v1",
                "request_key": "finished-at-fail-1",
                "selection_id": "missing-selection-id",
            }),
        )
        .await
        .unwrap();
    let fail_id = fail_queued.identity().id.to_owned();
    let fail_done = wait_terminal(&dispatcher, &admin, &fail_id).await;
    assert_eq!(fail_done.state, ManagementJobState::Failed);
    let fail_finished = fail_done
        .finished_at
        .expect("failed job must persist finished_at");
    assert!(fail_finished >= fail_done.created_at);

    // 3. Blocked path: meta.start
    let blocked_queued = dispatcher
        .submit(
            &admin,
            "meta.start",
            json!({
                "schema_version": "rsia.management.meta_start.v1",
                "request_key": "finished-at-blocked-1",
            }),
        )
        .await
        .unwrap();
    let blocked_id = blocked_queued.identity().id.to_owned();
    let blocked_done = wait_terminal(&dispatcher, &admin, &blocked_id).await;
    assert_eq!(blocked_done.state, ManagementJobState::Blocked);
    let blocked_finished = blocked_done
        .finished_at
        .expect("blocked job must persist finished_at");
    assert!(blocked_finished >= blocked_done.created_at);

    // 4. Queued (non-terminal) omits finished_at, then Cancelled sets finished_at.
    let op = "development.probe_compose.disable";
    let queued_job = ManagementJobV2 {
        id: stable_id("management-job", &admin, op, "queued-unfinished-1"),
        schema_version: "rsia.management_job.v2".into(),
        operation: op.into(),
        request_key: "queued-unfinished-1".into(),
        payload_digest: "a".repeat(64),
        owner_actor: "admin".into(),
        owner_role: Role::Admin,
        state: ManagementJobState::Queued,
        step: "queued".into(),
        private_input_ref: stable_id("management-input", &admin, op, "queued-unfinished-1"),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: vec![],
        created_at: ok_done.created_at,
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };
    let draining_job = ManagementJobV2 {
        id: stable_id("management-job", &admin, op, "draining-unfinished-1"),
        state: ManagementJobState::Draining,
        step: "draining".into(),
        request_key: "draining-unfinished-1".into(),
        private_input_ref: stable_id("management-input", &admin, op, "draining-unfinished-1"),
        generation: 1,
        ..queued_job.clone()
    };
    let legacy_terminal_job = ManagementJobV2 {
        id: stable_id("management-job", &admin, op, "legacy-terminal-1"),
        state: ManagementJobState::Succeeded,
        step: "probe_compose_disabled".into(),
        request_key: "legacy-terminal-1".into(),
        private_input_ref: stable_id("management-input", &admin, op, "legacy-terminal-1"),
        result: Some(ManagementResultV2::ProbeCompose(
            ManagementProbeComposeResultV2::ProbeComposeDisabled {
                reason: "legacy".into(),
                ledger_entry: None,
                withdrawn_record_id: None,
            },
        )),
        finished_at: None,
        ..queued_job.clone()
    };
    {
        let mut session = store.session().await.unwrap();
        for job in [&queued_job, &draining_job, &legacy_terminal_job] {
            session
                .put(&admin, "job", &job.id, admin.actor(), job)
                .await
                .unwrap();
            let row = session
                .object_row(&admin, "job", &job.id)
                .await
                .unwrap()
                .unwrap();
            assert!(
                !row.body.contains("finished_at"),
                "job {} must omit finished_at in JSON: {}",
                job.id,
                row.body
            );
        }
        session.commit().await.unwrap();
    }

    // Cancel queued job before claim -> Cancelled must persist finished_at.
    let cancelled = dispatcher.cancel(&admin, &queued_job.id).await.unwrap();
    let VersionedManagementJob::V2(cancelled_job) = cancelled else {
        panic!("expected v2 management job");
    };
    assert_eq!(cancelled_job.state, ManagementJobState::Cancelled);
    let cancel_finished = cancelled_job
        .finished_at
        .expect("cancelled job must persist finished_at");
    assert!(cancel_finished >= cancelled_job.created_at);

    // Late-cancel legacy terminal job without finished_at -> must NOT fabricate a timestamp.
    let legacy_late = dispatcher
        .cancel(&admin, &legacy_terminal_job.id)
        .await
        .unwrap();
    let VersionedManagementJob::V2(legacy_late_job) = legacy_late else {
        panic!("expected v2 management job");
    };
    assert!(legacy_late_job.cancel_requested);
    assert_eq!(
        legacy_late_job.finished_at, None,
        "late cancel of legacy terminal job must not fabricate finished_at"
    );

    // 5. Verify view.jobs.list surfaces exact finished_at values for every row.
    let observer = ViewContext::new("default").expect("view context");
    let req = json!({"page_size": 20});
    let bytes = serde_json::to_vec(&req).unwrap().len();
    let resp: Value = dispatcher
        .execute_view(&observer, "view.jobs.list", &req, bytes)
        .await
        .unwrap();
    let items = resp["items"].as_array().unwrap();
    let find_finished = |id: &str| {
        items
            .iter()
            .find(|item| item["job_id"].as_str() == Some(id))
            .unwrap()["finished_at"]
            .clone()
    };
    assert_eq!(find_finished(&ok_id), json!(ok_finished));
    assert_eq!(find_finished(&fail_id), json!(fail_finished));
    assert_eq!(find_finished(&blocked_id), json!(blocked_finished));
    assert_eq!(find_finished(&queued_job.id), json!(cancel_finished));
    assert_eq!(find_finished(&draining_job.id), Value::Null);
    assert_eq!(find_finished(&legacy_terminal_job.id), Value::Null);

    store.close().await;
}
