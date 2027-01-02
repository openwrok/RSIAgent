//! Storage-level tests for E05 formal evaluation ticket upstream revocation
//! gates during model settlement (`settle_model_budget_call`) and root stage
//! plan witness admission (`stage_plan_admission_in_tx`), covering both
//! `memory_record` and archived `rsia.service_run_archive.v1` upstream sources
//! (plan2:A1-17, plan2:A1-19, plan2:D-63, plan2:D-104, plan2:AM-50).

use evo_core::evaluation::{Money, OptimizationBudgetPlan, RootStageBudgetPlanV1};
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Role, canonical_fingerprint, fingerprint, hash};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetCallState,
    BudgetExecutionProvenance, BudgetPreDispatchRefusal, BudgetStage, E05TicketWitness,
    ModelCallSettlementEvidence, RootBudgetAuthorization, RootStagePlanBindRequest,
    StagePlanAttribution, UsageCharge,
};
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef, read_control_plane_facts};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SCOPE: &str = "e05-revoke-scope";
const MODEL_REQUEST_SCHEMA: &str = "rsia.model_request.artifact.v1";
const TRANSPORT_SCHEMA: &str = "rsia.model_transport.artifact.v1";
const RESPONSE_SCHEMA: &str = "rsia.model_response.artifact.v1";
const REDACTED_SCHEMA: &str = "rsia.redacted.v1";
const LATE_OUTPUT: &str = "LATE-E05-TICKET-UPSTREAM-SECRET-9b4a1e";

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

fn host() -> Context {
    Context::new("n", "broker", Role::Host).unwrap()
}

fn worker() -> Context {
    Context::new("n", "worker", Role::Worker).unwrap()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ticket_storage_id(ticket_id: &str) -> String {
    format!(
        "e05-{}",
        fingerprint(&("evaluation_ticket_v2", ticket_id)).unwrap()
    )
}

async fn authorize_root(store: &Store, total_micros: i64) {
    store
        .authorize_root_budget(
            &admin(),
            &RootBudgetAuthorization {
                root_budget_id: "root-e05".into(),
                billing_scope: SCOPE.into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-e05".into(),
                authorization_receipt_digest: d("receipt-e05"),
                per_call_cap_micros: total_micros,
                total_limit_micros: total_micros,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

async fn seed_service_run_and_memory_record(
    store: &Store,
    run_id: &str,
    archive_run: bool,
) -> String {
    let admin = admin();
    let host = host();
    let mut session = store.session().await.unwrap();
    let snapshot_id = format!("snapshot-{run_id}");
    session
        .put(
            &admin,
            "artifact",
            run_id,
            "agent",
            &json!({
                "id": run_id,
                "owner": "agent",
                "goal": format!("goal-{run_id}"),
                "snapshot_id": snapshot_id,
                "improver_version": "unavailable",
                "capabilities": ["fs_read"],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 100,
                "host_class": "claude",
                "ingress": "http",
                "session_id": "sess-e05",
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", run_id, "artifact", &snapshot_id)
        .await
        .unwrap();
    let bank = session
        .create_memory_bank(
            &admin,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: format!("bank-{run_id}"),
                repo_id: format!("repo-{run_id}"),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin,
            &ConfigureBankRequest {
                request_key: format!("bank-on-{run_id}"),
                bank_id: bank.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    let ingested = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            &IngestInput {
                bank_id: bank.bank_id,
                bank_epoch_id: bank.bank_epoch_id,
                ingest_id: format!("ingest-{run_id}"),
                run_id: run_id.into(),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: d(&format!("payload-{run_id}")),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: BTreeMap::new(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: d(&format!("sig-{run_id}")),
                    narrative_summary: format!("fact-{run_id}"),
                    own_details: Some("detail".into()),
                }],
                code_round: None,
            },
        )
        .await
        .unwrap();
    if archive_run {
        let page = session
            .archive_service_runs(&admin, 31 * 86_400_000, 30, 10)
            .await
            .unwrap();
        assert_eq!(page.archived, 1);
    }
    session.commit().await.unwrap();
    ingested.records[0].record_id.clone()
}

async fn persist_e05_ticket(
    store: &Store,
    ticket_id: &str,
    upstream_kind: &str,
    upstream_id: &str,
) -> E05TicketWitness {
    let admin = admin();
    let storage_id = ticket_storage_id(ticket_id);
    let body: Value = json!({
        "id": storage_id,
        "schema_version": "rsia.typed_artifact_envelope.v1",
        "record_kind": "evaluation_ticket_v2",
        "payload": {"id": ticket_id},
    });
    let ticket_digest = canonical_fingerprint(&body).unwrap();
    let mut session = store.session().await.unwrap();
    session
        .put(&admin, "artifact", &storage_id, admin.actor(), &body)
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", &storage_id, upstream_kind, upstream_id)
        .await
        .unwrap();
    session.commit().await.unwrap();
    E05TicketWitness {
        ticket_kind: "evaluation_ticket_v2".into(),
        ticket_id: ticket_id.into(),
        ticket_storage_id: storage_id,
        ticket_digest,
    }
}

fn model_request(call_id: &str) -> BudgetArtifact {
    BudgetArtifact::from_serializable(
        MODEL_REQUEST_SCHEMA,
        &json!({
            "request_id": call_id,
            "source_closure": [],
            "input": [{"content": format!("PROMPT-{call_id}")}],
        }),
    )
    .unwrap()
}

fn settlement_evidence(call_id: &str, output: &str) -> ModelCallSettlementEvidence {
    ModelCallSettlementEvidence {
        provenance: BudgetExecutionProvenance::Fixture,
        actual_model_digest: Some(d("model")),
        transport_artifact: BudgetArtifact::from_serializable(
            TRANSPORT_SCHEMA,
            &json!({
                "response_id": format!("response-{call_id}"),
                "provider_request_id": format!("provider-{call_id}"),
                "usage_record_id": format!("usage-{call_id}"),
                "actual_model_digest": d("model"),
                "output": output,
                "actual_cost_micros": 10,
                "currency": "USD",
                "pricing_version": "price-v1",
            }),
        )
        .unwrap(),
        usable_response: Some(
            BudgetArtifact::from_serializable(
                RESPONSE_SCHEMA,
                &json!({
                    "status": "completed",
                    "request_id": call_id,
                    "output": output,
                    "output_digest": hash(output.as_bytes()),
                }),
            )
            .unwrap(),
        ),
        blocked_response: BudgetArtifact::from_serializable(
            RESPONSE_SCHEMA,
            &json!({
                "status": "cancelled_after_dispatch",
                "request_id": call_id,
                "reason": "dispatch became ineligible after provider execution",
            }),
        )
        .unwrap(),
        forced_block_reason: None,
    }
}

fn raw_files_contain(path: &Path, needle: &str) -> bool {
    for suffix in ["", "-wal"] {
        let mut os = path.as_os_str().to_owned();
        os.push(suffix);
        if let Ok(bytes) = std::fs::read(PathBuf::from(os))
            && bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        {
            return true;
        }
    }
    false
}

fn table_len(facts: &evo_storage::lifecycle::ControlPlaneFacts, table: &str) -> usize {
    facts
        .root_budget_tables
        .get(table)
        .map_or(0, std::vec::Vec::len)
}

async fn budget_table_counts(path: &Path) -> (usize, usize, usize, usize, i64) {
    let facts = read_control_plane_facts(path).await.unwrap();
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let reserved: i64 = evo_storage::sqlx::query_scalar(
        "SELECT reserved_micros FROM root_budgets WHERE billing_scope=?",
    )
    .bind(SCOPE)
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    (
        table_len(&facts, "root_budget_dispatch_groups"),
        table_len(&facts, "root_budget_calls"),
        table_len(&facts, "root_budget_events"),
        table_len(&facts, "root_budget_stage_plan_calls"),
        reserved,
    )
}

fn active_stage_plan() -> RootStageBudgetPlanV1 {
    let mut budget = OptimizationBudgetPlan::unfunded(SCOPE, "payer-e05", "USD").unwrap();
    budget.root_total = Money {
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        amount: "0.01".into(),
    };
    budget.admin_authorization_receipt_digest = Some(d("receipt-e05"));
    for stage in &mut budget.stages {
        stage.per_call_limit = Money {
            currency: "USD".into(),
            pricing_version: "price-v1".into(),
            amount: "0".into(),
        };
        stage.experiment_total = Money {
            currency: "USD".into(),
            pricing_version: "price-v1".into(),
            amount: "0".into(),
        };
    }
    budget.validate().unwrap();
    RootStageBudgetPlanV1::from_optimization_budget(budget)
}

/// Settlement checks `e05_ticket_closure_status` on `TaskExecution` and
/// `FormalEvaluation` calls even when `call.source_ids` is empty: revoking an
/// upstream `memory_record` or archived `rsia.service_run_archive.v1` linked
/// through the E05 ticket blocks the late output with `source_revoked`, redacts
/// the transport body, leaves zero plaintext output in SQLite/WAL, and still
/// books the charge.
#[tokio::test]
async fn settle_model_budget_call_blocks_late_output_on_e05_ticket_upstream_revocation() {
    for (stage, archive_run, revoke_kind) in [
        (BudgetStage::TaskExecution, false, "memory_record"),
        (BudgetStage::FormalEvaluation, false, "memory_record"),
        (BudgetStage::TaskExecution, true, "artifact"),
        (BudgetStage::FormalEvaluation, true, "artifact"),
    ] {
        // 1) Revoked path: upstream revoked after dispatch, before settlement.
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("settle-revoked.sqlite3");
            let store = Store::open(&path).await.unwrap();
            authorize_root(&store, 1_000).await;
            let run_id = "svc-run-settle";
            let record_id = seed_service_run_and_memory_record(&store, run_id, archive_run).await;
            let upstream_id = if revoke_kind == "memory_record" {
                record_id.as_str()
            } else {
                run_id
            };
            let group_id = "e05-ticket-settle";
            let _witness = persist_e05_ticket(&store, group_id, revoke_kind, upstream_id).await;

            let call_id = "call-e05-settle";
            let reserved = store
                .reserve_budget_call_with_sources(
                    &host(),
                    &BudgetCallReservation {
                        billing_scope: SCOPE.into(),
                        call_id: call_id.into(),
                        dispatch_group_id: group_id.into(),
                        stage,
                        actual_input_digest: d("input-settle"),
                        request_artifact: Some(model_request(call_id)),
                        max_cost_micros: 20,
                        lease_token: "lease-settle".into(),
                        lease_until: 200,
                        now: 10,
                    },
                    &[],
                )
                .await
                .unwrap();
            let fence = BudgetCallFence {
                billing_scope: SCOPE.into(),
                call_id: reserved.call_id.clone(),
                actual_input_digest: reserved.actual_input_digest.clone(),
                lease_token: reserved.lease_token.clone(),
                lease_epoch: reserved.lease_epoch,
                now: 11,
            };
            let dispatched = store.begin_budget_dispatch(&host(), &fence).await.unwrap();
            assert_eq!(dispatched.call.state, BudgetCallState::Dispatched);

            // Revoke the E05 ticket's upstream source after dispatch.
            LifecycleStore::begin_revoke(
                &admin(),
                &store,
                TypedObjectRef {
                    kind: revoke_kind.into(),
                    id: upstream_id.into(),
                },
                "upstream revoked before settlement",
                12,
            )
            .await
            .unwrap();

            let evidence = settlement_evidence(call_id, LATE_OUTPUT);
            let charge = UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                provider_request_id: "provider-e05".into(),
                usage_record_id: "usage-e05".into(),
                output_digest: Some(hash(LATE_OUTPUT.as_bytes())),
            };
            let settle_fence = BudgetCallFence {
                now: 20,
                ..fence.clone()
            };
            let settled = store
                .settle_model_budget_call(&host(), &settle_fence, &charge, &evidence)
                .await
                .unwrap();
            assert!(
                !settled.response_usable,
                "{stage:?}/{revoke_kind}: late output must not be usable"
            );
            assert_eq!(
                settled.response_block_reason.as_deref(),
                Some("source_revoked"),
                "{stage:?}/{revoke_kind}: expected source_revoked block reason"
            );
            assert_eq!(settled.response_artifact, evidence.blocked_response);

            let stored = store
                .budget_call(&host(), SCOPE, call_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.state, BudgetCallState::Finalized);
            assert_eq!(stored.actual_cost_micros, Some(10));
            assert_eq!(stored.response_usable, Some(false));
            assert_eq!(
                stored.response_block_reason.as_deref(),
                Some("source_revoked")
            );
            assert_eq!(
                stored.transport_artifact.as_ref().unwrap().schema_version,
                REDACTED_SCHEMA
            );
            assert!(
                !raw_files_contain(&path, LATE_OUTPUT),
                "{stage:?}/{revoke_kind}: plaintext output leaked into SQLite/WAL"
            );
            let root = store.root_budget(&admin(), SCOPE).await.unwrap().unwrap();
            assert_eq!((root.reserved_micros, root.spent_micros), (0, 10));
            store.close().await;
        }

        // 2) Live control path: unrevoked upstream settles cleanly as usable.
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("settle-live.sqlite3");
            let store = Store::open(&path).await.unwrap();
            authorize_root(&store, 1_000).await;
            let run_id = "svc-run-settle-live";
            let record_id = seed_service_run_and_memory_record(&store, run_id, archive_run).await;
            let upstream_id = if revoke_kind == "memory_record" {
                record_id.as_str()
            } else {
                run_id
            };
            let group_id = "e05-ticket-settle-live";
            let _witness = persist_e05_ticket(&store, group_id, revoke_kind, upstream_id).await;

            let call_id = "call-e05-live";
            let reserved = store
                .reserve_budget_call_with_sources(
                    &host(),
                    &BudgetCallReservation {
                        billing_scope: SCOPE.into(),
                        call_id: call_id.into(),
                        dispatch_group_id: group_id.into(),
                        stage,
                        actual_input_digest: d("input-live"),
                        request_artifact: Some(model_request(call_id)),
                        max_cost_micros: 20,
                        lease_token: "lease-live".into(),
                        lease_until: 200,
                        now: 10,
                    },
                    &[],
                )
                .await
                .unwrap();
            let fence = BudgetCallFence {
                billing_scope: SCOPE.into(),
                call_id: reserved.call_id.clone(),
                actual_input_digest: reserved.actual_input_digest.clone(),
                lease_token: reserved.lease_token.clone(),
                lease_epoch: reserved.lease_epoch,
                now: 11,
            };
            store.begin_budget_dispatch(&host(), &fence).await.unwrap();

            let evidence = settlement_evidence(call_id, LATE_OUTPUT);
            let charge = UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                provider_request_id: "provider-e05-live".into(),
                usage_record_id: "usage-e05-live".into(),
                output_digest: Some(hash(LATE_OUTPUT.as_bytes())),
            };
            let settled = store
                .settle_model_budget_call(
                    &host(),
                    &BudgetCallFence { now: 20, ..fence },
                    &charge,
                    &evidence,
                )
                .await
                .unwrap();
            assert!(
                settled.response_usable,
                "{stage:?}/{revoke_kind}: unrevoked upstream must settle as usable"
            );
            assert_eq!(settled.response_block_reason, None);
            store.close().await;
        }
    }
}

/// Stage-plan admission (`stage_plan_admission_in_tx`) re-checks the live
/// upstream closure of `witness.ticket_storage_id`: even when
/// `request.dispatch_group_id` names a different live group, a witness whose
/// persisted E05 ticket depends on a revoked `memory_record` or archived
/// `rsia.service_run_archive.v1` service run is refused with
/// `BudgetPreDispatchRefusal::SourceRevoked` and zero writes.
#[tokio::test]
async fn stage_plan_admission_refuses_revoked_e05_ticket_witness_with_zero_writes() {
    for (stage, archive_run, revoke_kind) in [
        (BudgetStage::TaskExecution, false, "memory_record"),
        (BudgetStage::FormalEvaluation, false, "memory_record"),
        (BudgetStage::TaskExecution, true, "artifact"),
        (BudgetStage::FormalEvaluation, true, "artifact"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stage-plan-e05.sqlite3");
        let store = Store::open(&path).await.unwrap();
        authorize_root(&store, 10_000).await;
        store
            .bind_root_stage_plan(
                &admin(),
                &RootStagePlanBindRequest {
                    billing_scope: SCOPE.into(),
                    expected_seq: 0,
                    plan: active_stage_plan(),
                },
            )
            .await
            .unwrap();

        let run_id = "svc-run-plan";
        let record_id = seed_service_run_and_memory_record(&store, run_id, archive_run).await;
        let upstream_id = if revoke_kind == "memory_record" {
            record_id.as_str()
        } else {
            run_id
        };
        let witness =
            persist_e05_ticket(&store, "ticket-stage-plan-target", revoke_kind, upstream_id).await;

        // 1) Before revocation, the witness admits the planned reservation even
        //    with a distinct `dispatch_group_id`.
        {
            let mut session = store.session().await.unwrap();
            let admitted = session
                .reserve_budget_call_with_stage_plan_typed(
                    &worker(),
                    &BudgetCallReservation {
                        billing_scope: SCOPE.into(),
                        call_id: "call-before-revoke".into(),
                        dispatch_group_id: "group-distinct-live".into(),
                        stage,
                        actual_input_digest: d("input-before"),
                        request_artifact: None,
                        max_cost_micros: 100,
                        lease_token: "lease-before".into(),
                        lease_until: 200,
                        now: 10,
                    },
                    &[],
                    &StagePlanAttribution::E05Ticket(witness.clone()),
                )
                .await
                .unwrap();
            assert!(
                admitted.is_ok(),
                "{stage:?}/{revoke_kind}: live witness must admit, got {admitted:?}"
            );
            session.commit().await.unwrap();
        }

        // 2) Revoke the E05 ticket's upstream source.
        LifecycleStore::begin_revoke(
            &admin(),
            &store,
            TypedObjectRef {
                kind: revoke_kind.into(),
                id: upstream_id.into(),
            },
            "revoked before stage plan admission",
            15,
        )
        .await
        .unwrap();

        // 3) Re-attempt reservation with a distinct `dispatch_group_id` so only
        //    `stage_plan_admission_in_tx`'s witness check observes the revoked
        //    ticket closure -> must refuse `SourceRevoked` with zero writes.
        let before = budget_table_counts(&path).await;
        {
            let mut session = store.session().await.unwrap();
            let refused = session
                .reserve_budget_call_with_stage_plan_typed(
                    &worker(),
                    &BudgetCallReservation {
                        billing_scope: SCOPE.into(),
                        call_id: "call-after-revoke".into(),
                        dispatch_group_id: "group-distinct-after-revoke".into(),
                        stage,
                        actual_input_digest: d("input-after"),
                        request_artifact: None,
                        max_cost_micros: 100,
                        lease_token: "lease-after".into(),
                        lease_until: 200,
                        now: 20,
                    },
                    &[],
                    &StagePlanAttribution::E05Ticket(witness),
                )
                .await
                .unwrap();
            assert!(
                matches!(refused, Err(BudgetPreDispatchRefusal::SourceRevoked)),
                "{stage:?}/{revoke_kind}: expected SourceRevoked, got {refused:?}"
            );
        }
        assert_eq!(
            budget_table_counts(&path).await,
            before,
            "{stage:?}/{revoke_kind}: stage-plan refusal must perform zero writes"
        );
        store.close().await;
    }
}
