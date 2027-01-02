//! HostService boundary and persistence tests.
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{
    ArtifactKind, Context, EntityKind, Error, Feedback, Inspect, Outcome, Prepare, Proposal, Role,
    Run, hash,
};
use evo_engine::capacity::{MAX_PREPARE, MAX_RUNS};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::release_store::{
    AppliedRequestMaterial, ReleaseStore, TrustedHostExecutionEvidence,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use serde_json::json;

fn context(actor: &str, role: Role) -> Context {
    Context::new("tenant-a", actor, role).unwrap()
}

fn digest(label: &str) -> String {
    hash(label.as_bytes())
}

fn prepare_config() -> CompleteHostPrepareConfig {
    let source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    CompleteHostPrepareConfig {
        profile_id: "profile-a".into(),
        system_snapshot: evo_core::contract::SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: "profile-a".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools: source.names().unwrap(),
            tool_source: source,
            mandatory_context_digest: digest("mandatory"),
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: ["fs_read".into()].into(),
            granted: ["fs_read".into()].into(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    }
}

async fn setup() -> (
    tempfile::TempDir,
    HostService,
    Context,
    CompleteHostPrepareConfig,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("service.sqlite3"))
        .await
        .unwrap();
    let host = context("gateway-host", Role::Host);
    let admin = context("admin", Role::Admin);
    // Local reviewed software data confers no supported/native-host authority.
    // ToolOnly model identity remains runtime-owned; config capabilities are unchanged.
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: concat!(
            "{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
            "\"host\":\"reference-host\",\"host_version\":\"1.0.0\",\"declarations\":[",
            "{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
            "\"default\":{\"kind\":\"none\"}}]}"
        )
        .into(),
    };
    let registration = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "model identity remains host-owned in this ToolOnly fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    let record = ReleaseStore::register_host_surface_from_source(
        &admin,
        &store,
        "reference-surface",
        source.clone(),
        registration,
        None,
    )
    .await
    .unwrap();
    assert_eq!(record.source.original_utf8, source.original_utf8);
    assert_eq!(
        record.manifest.source_digest,
        hash(source.original_utf8.as_bytes())
    );
    assert_eq!(
        record.manifest_digest,
        evo_core::fingerprint(&record.manifest).unwrap()
    );
    let service = HostService::new(store, host.clone()).unwrap();
    (dir, service, host, prepare_config())
}

#[tokio::test]
async fn prepare_freezes_zero_skill_baseline_and_is_idempotent() {
    let (_dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let request = Prepare {
        request_key: "prepare-1".into(),
        goal: "locate config precedence".into(),
        capabilities: vec!["fs_read".into()],
    };
    let first = service
        .prepare_complete(&agent, request.clone(), &config)
        .await
        .unwrap();
    let second = service
        .prepare_complete(&agent, request, &config)
        .await
        .unwrap();
    assert_eq!(first.run.id, second.run.id);
    assert!(first.skills.is_empty());
    assert!(
        first
            .limitations
            .contains(&"no_active_release_zero_skill_baseline".to_string())
    );
    let snapshot = ReleaseStore::read_run_snapshot(
        &context("gateway-host", Role::Host),
        service.store(),
        &first.run.id,
    )
    .await
    .unwrap();
    assert!(snapshot.projection.instructions.is_empty());
    assert_eq!(snapshot.projection.tools, config.system_snapshot.tools);
    assert_eq!(
        snapshot.request_material.task_input_digest,
        digest("locate config precedence")
    );
}

#[tokio::test]
async fn same_key_different_body_and_cross_actor_reads_are_rejected() {
    let (_dir, service, _host, config) = setup().await;
    let first = context("agent-a", Role::Agent);
    let second = context("agent-b", Role::Agent);
    let prepared = service
        .prepare_complete(
            &first,
            Prepare {
                request_key: "same-key".into(),
                goal: "first".into(),
                capabilities: vec![],
            },
            &config,
        )
        .await
        .unwrap();
    let changed = service
        .prepare_complete(
            &first,
            Prepare {
                request_key: "same-key".into(),
                goal: "changed".into(),
                capabilities: vec![],
            },
            &config,
        )
        .await;
    assert!(matches!(changed, Err(Error::Conflict(_))));
    assert!(matches!(
        service
            .inspect(
                &second,
                Inspect {
                    kind: EntityKind::Run,
                    id: prepared.run.id
                }
            )
            .await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn feedback_stays_unverified_and_proposal_stays_proposed() {
    let (_dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let prepared = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "prepare-1".into(),
                goal: "task".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    let feedback = service
        .feedback(
            &agent,
            Feedback {
                request_key: "feedback-1".into(),
                run_id: prepared.run.id.clone(),
                outcome: Outcome::Failure,
                details: "self reported failure".into(),
                failure_class: evo_core::FailureClass::Reasoning,
            },
        )
        .await
        .unwrap();
    assert_eq!(feedback.verification, "self_reported_unverified");
    let candidate = service
        .propose(
            &agent,
            Proposal {
                request_key: "proposal-1".into(),
                run_id: prepared.run.id,
                kind: ArtifactKind::Skill,
                parent_snapshot: prepared.run.snapshot_id,
                hypothesis: "a narrow hypothesis".into(),
                applicability: "reference host".into(),
                counterexample: "other hosts".into(),
                content: "read the higher-priority config first".into(),
                evidence_refs: vec![feedback.id],
                required_capabilities: vec!["fs_read".into()],
                dependencies: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(candidate.state, evo_core::CandidateState::Proposed);
    assert!(candidate.approved_by.is_none());
    assert!(candidate.evaluation_id.is_none());
}

#[tokio::test]
async fn legacy_run_is_preserved_as_unverified_and_hidden_from_agent() {
    let (_dir, service, host, _config) = setup().await;
    let legacy = json!({"id":"legacy-run","owner":"old","goal":"secret old goal"});
    let mut session = service.store().session().await.unwrap();
    session
        .put(&host, "run", "legacy-run", host.actor(), &legacy)
        .await
        .unwrap();
    session.commit().await.unwrap();

    let view = service
        .inspect(
            &host,
            Inspect {
                kind: EntityKind::Run,
                id: "legacy-run".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(view["authority"], "unverified_legacy");
    assert_eq!(view["usable_as_trusted_source"], false);
    assert!(view.get("goal").is_none());
    assert!(
        service
            .inspect(
                &context("agent-a", Role::Agent),
                Inspect {
                    kind: EntityKind::Run,
                    id: "legacy-run".into(),
                },
            )
            .await
            .is_err()
    );

    let mut session = service.store().session().await.unwrap();
    let unchanged: serde_json::Value = session.need(&host, "run", "legacy-run").await.unwrap();
    session.commit().await.unwrap();
    assert_eq!(unchanged, legacy);
}

#[tokio::test]
async fn zero_skill_and_tool_only_cannot_claim_use() {
    let (_dir, service, host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let prepared = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "prepare-1".into(),
                goal: "task".into(),
                capabilities: vec![],
            },
            &config,
        )
        .await
        .unwrap();
    let snapshot = service
        .read_run_snapshot(&host, &prepared.run.id)
        .await
        .unwrap();
    let empty_evidence = TrustedHostExecutionEvidence {
        actual_request_material: AppliedRequestMaterial {
            mandatory_context_digest: snapshot.request_material.mandatory_context_digest.clone(),
            task_input_digest: snapshot.request_material.task_input_digest.clone(),
            instructions: snapshot.request_material.instructions.clone(),
            tools: snapshot.request_material.tools.clone(),
        },
        environment_digest: snapshot.environment_digest.clone(),
        host_surface_digest: snapshot.host_surface_digest.clone(),
        host_capabilities_digest: snapshot.host_capabilities_digest.clone(),
        offered: vec![],
        attached: vec![],
        used: vec![],
        execution_receipt_id: None,
        truncated: false,
    };
    let first = service
        .record_application(&host, &prepared.run.id, empty_evidence.clone())
        .await
        .unwrap();
    let replay = service
        .record_application(&host, &prepared.run.id, empty_evidence)
        .await
        .unwrap();
    assert_eq!(first.id, replay.id);
    let attempt = service
        .record_application(
            &host,
            &prepared.run.id,
            TrustedHostExecutionEvidence {
                actual_request_material: AppliedRequestMaterial {
                    mandatory_context_digest: snapshot
                        .request_material
                        .mandatory_context_digest
                        .clone(),
                    task_input_digest: snapshot.request_material.task_input_digest.clone(),
                    instructions: snapshot.request_material.instructions.clone(),
                    tools: snapshot.request_material.tools.clone(),
                },
                environment_digest: snapshot.environment_digest.clone(),
                host_surface_digest: snapshot.host_surface_digest.clone(),
                host_capabilities_digest: snapshot.host_capabilities_digest.clone(),
                offered: vec!["fake-skill".into()],
                attached: vec!["fake-skill".into()],
                used: vec!["fake-skill".into()],
                execution_receipt_id: None,
                truncated: false,
            },
        )
        .await;
    assert!(matches!(attempt, Err(Error::Invalid(_))));
}

#[tokio::test]
async fn cached_operations_revalidate_live_snapshot_after_deletion() {
    let (_dir, service, host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let prepare = Prepare {
        request_key: "prepare-live".into(),
        goal: "task".into(),
        capabilities: vec![],
    };
    let prepared = service
        .prepare_complete(&agent, prepare.clone(), &config)
        .await
        .unwrap();
    let feedback = Feedback {
        request_key: "feedback-live".into(),
        run_id: prepared.run.id.clone(),
        outcome: Outcome::Failure,
        details: "self report".into(),
        failure_class: evo_core::FailureClass::Reasoning,
    };
    let feedback_record = service.feedback(&agent, feedback.clone()).await.unwrap();
    let proposal = Proposal {
        request_key: "proposal-live".into(),
        run_id: prepared.run.id.clone(),
        kind: ArtifactKind::Skill,
        parent_snapshot: prepared.run.snapshot_id.clone(),
        hypothesis: "hypothesis".into(),
        applicability: "reference host".into(),
        counterexample: "other host".into(),
        content: "bounded content".into(),
        evidence_refs: vec![feedback_record.id],
        required_capabilities: vec![],
        dependencies: vec![],
    };
    service.propose(&agent, proposal.clone()).await.unwrap();
    let snapshot = service
        .read_run_snapshot(&host, &prepared.run.id)
        .await
        .unwrap();
    let evidence = TrustedHostExecutionEvidence {
        actual_request_material: snapshot.request_material.clone(),
        environment_digest: snapshot.environment_digest.clone(),
        host_surface_digest: snapshot.host_surface_digest.clone(),
        host_capabilities_digest: snapshot.host_capabilities_digest.clone(),
        offered: vec![],
        attached: vec![],
        used: vec![],
        execution_receipt_id: None,
        truncated: false,
    };
    service
        .record_application(&host, &prepared.run.id, evidence.clone())
        .await
        .unwrap();

    let admin = context("admin", Role::Admin);
    let mut session = service.store().session().await.unwrap();
    session
        .delete(&admin, "artifact", &prepared.run.snapshot_id)
        .await
        .unwrap();
    session.commit().await.unwrap();

    assert!(matches!(
        service.prepare_complete(&agent, prepare, &config).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        service.feedback(&agent, feedback).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        service.propose(&agent, proposal).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        service
            .record_application(&host, &prepared.run.id, evidence)
            .await,
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn a_different_namespace_cannot_reuse_the_trusted_host() {
    let (_dir, service, _host, config) = setup().await;
    let outsider = Context::new("tenant-b", "agent-a", Role::Agent).unwrap();
    assert!(matches!(
        service
            .prepare_complete(
                &outsider,
                Prepare {
                    request_key: "prepare-1".into(),
                    goal: "task".into(),
                    capabilities: vec![]
                },
                &config
            )
            .await,
        Err(Error::Forbidden)
    ));
}

#[tokio::test]
async fn trace_authority_requires_the_exact_startup_host_and_inspects_redacted() {
    let (_dir, service, host, _config) = setup().await;
    let body = b"trusted failure excerpt".to_vec();
    let authority = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "trace-run".into(),
            body: body.clone(),
            parent_family: "family-a".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "trace-run".into(),
            parent_family: "family-a".into(),
            source_digest: hash(&body),
            purpose: Purpose::Development,
            outcome: TraceOutcome::TaskFailure,
            diagnosis: None,
            excerpt: "trusted failure excerpt".into(),
            seed: 7,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    };
    assert!(matches!(
        service
            .record_trace(&context("other-host", Role::Host), &authority)
            .await,
        Err(Error::Forbidden)
    ));
    service.record_trace(&host, &authority).await.unwrap();
    let view = service
        .inspect(
            &host,
            Inspect {
                kind: EntityKind::Run,
                id: "trace-run".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(view["authority"], "trusted_host");
    assert_eq!(view["source_digest"], hash(&body));
    assert!(view.get("excerpt").is_none());
    assert!(view.get("body").is_none());
}

#[test]
fn config_is_strict() {
    assert!(
        serde_json::from_value::<HostPrepareConfig>(json!({
            "profile_id":"p",
            "system_snapshot": {},
            "host_surface_id":"h",
            "host_capabilities": {"available":[],"granted":[]},
            "evolution_enabled":true,
            "capability_level":"tool_only",
            "role":"admin"
        }))
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// E16.5 AG-014: MVP capacity gates at the prepare entry point
// ---------------------------------------------------------------------------

fn seed_run(id: &str) -> Run {
    Run {
        id: id.into(),
        owner: "agent-a".into(),
        goal: "seeded trusted host run".into(),
        snapshot_id: "seed-snapshot".into(),
        improver_version: "unavailable".into(),
        capabilities: vec![],
        status: "prepared".into(),
        source: "trusted_host_snapshot".into(),
        created_at: 1,
        host_class: None,
        ingress: None,
        host_registration: None,
        session_id: None,
        host_model: None,
        eval_arm_sha256: None,
    }
}

fn prepare_request(key: &str, goal: &str) -> Prepare {
    Prepare {
        request_key: key.into(),
        goal: goal.into(),
        capabilities: vec![],
    }
}

#[tokio::test]
async fn prepare_refuses_the_run_past_mvp_capacity_and_writes_nothing() {
    let (_dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let admin = context("admin", Role::Admin);
    let mut session = service.store().session().await.unwrap();
    for index in 0..(MAX_RUNS - 1) {
        let id = format!("seed-run-{index:04}");
        session
            .put(&agent, "artifact", &id, "agent-a", &seed_run(&id))
            .await
            .unwrap();
    }
    assert_eq!(
        session.capacity_usage_v41(0).await.unwrap().runs,
        MAX_RUNS - 1
    );
    session.commit().await.unwrap();

    // MAX_RUNS - 1 runs exist: the final run is admitted.
    let admitted = service
        .prepare_complete(
            &agent,
            prepare_request("run-1000", "last admitted run"),
            &config,
        )
        .await
        .unwrap();
    let mut session = service.store().session().await.unwrap();
    assert_eq!(session.capacity_usage_v41(0).await.unwrap().runs, MAX_RUNS);
    let artifacts_before = session
        .namespace_object_count(&agent, "artifact")
        .await
        .unwrap();
    session.commit().await.unwrap();
    let audit_before = service.store().verify_audit(&admin).await.unwrap();

    // At the limit a new derivation is refused with the typed conflict.
    for _ in 0..2 {
        match service
            .prepare_complete(
                &agent,
                prepare_request("run-1001", "one run too many"),
                &config,
            )
            .await
        {
            Err(Error::Capacity(detail)) => assert_eq!(
                (detail.item, detail.used, detail.limit, detail.delta),
                (evo_core::capacity::CapacityItem::Run, MAX_RUNS, MAX_RUNS, 1)
            ),
            other => panic!("expected the MVP runs conflict, got {other:?}"),
        }
    }
    // Nothing was written for the refused prepare: no run, no snapshot, no
    // idempotency row (the repeat above was refused again instead of replayed)
    // and no audit entry.
    let mut session = service.store().session().await.unwrap();
    assert_eq!(
        session
            .namespace_object_count(&agent, "artifact")
            .await
            .unwrap(),
        artifacts_before
    );
    assert_eq!(session.capacity_usage_v41(0).await.unwrap().runs, MAX_RUNS);
    session.commit().await.unwrap();
    assert_eq!(
        service.store().verify_audit(&admin).await.unwrap(),
        audit_before
    );
    assert_eq!(service.inflight_prepare(), 0);

    // The idempotent replay of an admitted run is not a new derivation.
    let replay = service
        .prepare_complete(
            &agent,
            prepare_request("run-1000", "last admitted run"),
            &config,
        )
        .await
        .unwrap();
    assert_eq!(replay.run.id, admitted.run.id);
}

fn database_image(directory: &std::path::Path) -> serde_json::Value {
    let script = r#"
import hashlib, json, pathlib, sqlite3, sys
root = pathlib.Path(sys.argv[1])
databases = sorted(root.glob('*.sqlite3'))
assert len(databases) == 1
con = sqlite3.connect('file:' + str(databases[0]) + '?mode=ro', uri=True)
tables = {}
for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
    q = '"' + name.replace('"', '""') + '"'
    h = hashlib.sha256()
    count = 0
    for row in con.execute('SELECT * FROM ' + q):
        count += 1
        h.update(repr(row).encode('utf-8'))
        h.update(b'\n')
    tables[name] = {'count': count, 'sha256': h.hexdigest()}
con.close()
files = []
for path in sorted(root.rglob('*')):
    rel = str(path.relative_to(root))
    if path.is_symlink():
        files.append([rel, 'symlink', str(path.readlink())])
    elif path.is_dir():
        files.append([rel, 'directory'])
    elif not path.name.endswith('-shm'):
        data = path.read_bytes()
        files.append([rel, len(data), hashlib.sha256(data).hexdigest()])
print(json.dumps({'tables': tables, 'files': files}, sort_keys=True))
"#;
    let output = std::process::Command::new("python3")
        .args(["-B", "-c", script])
        .arg(directory)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// plan2:AM-50, plan2:A1-13(5): on a throwaway instance pre-seeded to 9,999
/// runs, the 10,000th new key prepares and a replayed key still succeeds at
/// the 10,000 bound with zero additional writes.
#[tokio::test]
async fn run_ten_thousand_is_admitted_from_one_below() {
    assert_eq!(MAX_RUNS, 10_000);
    assert_eq!(evo_core::capacity::CapacityItem::Run.limit(), 10_000);

    let (dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let admin = context("admin", Role::Admin);
    let mut session = service.store().session().await.unwrap();
    for index in 0..9_999u64 {
        let id = format!("seed-run-10k-{index:05}");
        session
            .put(&agent, "artifact", &id, "agent-a", &seed_run(&id))
            .await
            .unwrap();
    }
    assert_eq!(
        session
            .capacity_used(evo_core::capacity::CapacityItem::Run)
            .await
            .unwrap(),
        9_999
    );
    session.commit().await.unwrap();

    // Run 10,000 is admitted from one below the bound.
    let admitted = service
        .prepare_complete(
            &agent,
            prepare_request("run-10000", "ten thousandth admitted run"),
            &config,
        )
        .await
        .unwrap();
    let mut session = service.store().session().await.unwrap();
    assert_eq!(
        session
            .capacity_used(evo_core::capacity::CapacityItem::Run)
            .await
            .unwrap(),
        10_000
    );
    session.commit().await.unwrap();

    let audit_at_bound = service.store().verify_audit(&admin).await.unwrap();
    let image_at_bound = database_image(dir.path());

    // Replaying an existing key at the full 10,000 bound succeeds with zero writes.
    let replay = service
        .prepare_complete(
            &agent,
            prepare_request("run-10000", "ten thousandth admitted run"),
            &config,
        )
        .await
        .unwrap();
    assert_eq!(replay.run.id, admitted.run.id);
    assert_eq!(replay.run.snapshot_id, admitted.run.snapshot_id);
    assert_eq!(replay.run.created_at, admitted.run.created_at);
    assert_eq!(
        service.store().verify_audit(&admin).await.unwrap(),
        audit_at_bound
    );
    assert_eq!(database_image(dir.path()), image_at_bound);
    assert_eq!(service.inflight_prepare(), 0);
}

/// plan2:AM-50, plan2:A1-13(5): run 10,001 is refused with a typed conflict
/// (`CapacityItem::Run`, mapped to HTTP 409 `conflict`) and writes nothing.
#[tokio::test]
async fn run_past_ten_thousand_is_refused_with_zero_writes() {
    assert_eq!(MAX_RUNS, 10_000);

    let (dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let other_actor = context("agent-b", Role::Agent);
    let admin = context("admin", Role::Admin);
    let mut session = service.store().session().await.unwrap();
    for index in 0..9_999u64 {
        let id = format!("seed-run-full-{index:05}");
        session
            .put(&agent, "artifact", &id, "agent-a", &seed_run(&id))
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    // Admit the 10,000th run so the instance sits cleanly at the ceiling.
    let tenth_thousand = service
        .prepare_complete(
            &agent,
            prepare_request("run-10000", "at the ceiling"),
            &config,
        )
        .await
        .unwrap();
    let mut session = service.store().session().await.unwrap();
    assert_eq!(
        session
            .capacity_used(evo_core::capacity::CapacityItem::Run)
            .await
            .unwrap(),
        10_000
    );
    session.commit().await.unwrap();

    let audit_before = service.store().verify_audit(&admin).await.unwrap();
    let image_before = database_image(dir.path());

    // Run 10,001 is refused twice (proving no idempotency record is persisted),
    // and another actor is also refused with zero writes.
    for (caller, key) in [
        (&agent, "run-10001"),
        (&agent, "run-10001"),
        (&other_actor, "run-10001-other-actor"),
    ] {
        match service
            .prepare_complete(caller, prepare_request(key, "one run past 10000"), &config)
            .await
        {
            Err(Error::Capacity(detail)) => assert_eq!(
                (detail.item, detail.used, detail.limit, detail.delta),
                (evo_core::capacity::CapacityItem::Run, 10_000, 10_000, 1)
            ),
            other => panic!("expected 10,000-run capacity conflict for {key}, got {other:?}"),
        }
    }

    assert_eq!(database_image(dir.path()), image_before);
    assert_eq!(
        service.store().verify_audit(&admin).await.unwrap(),
        audit_before
    );
    assert_eq!(service.inflight_prepare(), 0);

    // The 10,000th run still replays cleanly after the refusals.
    let replay = service
        .prepare_complete(
            &agent,
            prepare_request("run-10000", "at the ceiling"),
            &config,
        )
        .await
        .unwrap();
    assert_eq!(replay.run.id, tenth_thousand.run.id);
    assert_eq!(database_image(dir.path()), image_before);
}

/// F24: the run cap is per instance, not per namespace. Runs held by another
/// tenant refuse a new prepare in this tenant, and nothing is written for it.
#[tokio::test]
async fn prepare_run_capacity_cannot_be_split_across_namespaces() {
    let (_dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let other_tenant = Context::new("tenant-b", "agent-b", Role::Agent).unwrap();
    let mut session = service.store().session().await.unwrap();
    for index in 0..MAX_RUNS {
        let id = format!("other-tenant-run-{index:04}");
        let mut run = seed_run(&id);
        run.owner = "agent-b".into();
        session
            .put(&other_tenant, "artifact", &id, "agent-b", &run)
            .await
            .unwrap();
    }
    assert_eq!(session.capacity_usage_v41(0).await.unwrap().runs, MAX_RUNS);
    let artifacts_before = session
        .namespace_object_count(&agent, "artifact")
        .await
        .unwrap();
    session.commit().await.unwrap();
    match service
        .prepare_complete(
            &agent,
            prepare_request("split-run", "run in another tenant"),
            &config,
        )
        .await
    {
        Err(Error::Capacity(detail)) => assert_eq!(
            (detail.item, detail.used, detail.limit, detail.delta),
            (evo_core::capacity::CapacityItem::Run, MAX_RUNS, MAX_RUNS, 1)
        ),
        other => panic!("expected the MVP runs conflict, got {other:?}"),
    }
    let mut session = service.store().session().await.unwrap();
    assert_eq!(
        session
            .namespace_object_count(&agent, "artifact")
            .await
            .unwrap(),
        artifacts_before
    );
    assert_eq!(session.capacity_usage_v41(0).await.unwrap().runs, MAX_RUNS);
    session.commit().await.unwrap();
    assert_eq!(service.inflight_prepare(), 0);
}

#[tokio::test]
async fn inflight_prepare_slots_refuse_the_sixth_prepare_and_release_on_every_path() {
    let (_dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let mut guards = Vec::new();
    for _ in 0..MAX_PREPARE {
        guards.push(service.begin_inflight_prepare().unwrap());
    }
    assert_eq!(service.inflight_prepare(), MAX_PREPARE);
    match service.begin_inflight_prepare() {
        Err(Error::Capacity(detail)) => assert_eq!(
            (detail.item, detail.used, detail.limit, detail.delta),
            (
                evo_core::capacity::CapacityItem::InflightPrepare,
                MAX_PREPARE,
                MAX_PREPARE,
                1
            )
        ),
        other => panic!("expected the in-flight prepare conflict, got {other:?}"),
    }
    match service
        .prepare_complete(
            &agent,
            prepare_request("inflight-1", "sixth prepare"),
            &config,
        )
        .await
    {
        Err(Error::Capacity(detail)) => assert_eq!(
            (detail.item, detail.used, detail.limit, detail.delta),
            (
                evo_core::capacity::CapacityItem::InflightPrepare,
                MAX_PREPARE,
                MAX_PREPARE,
                1
            )
        ),
        other => panic!("expected the in-flight prepare conflict, got {other:?}"),
    }
    assert_eq!(service.inflight_prepare(), MAX_PREPARE);

    // Releasing one slot admits again, and a completed prepare gives it back.
    drop(guards.pop());
    assert_eq!(service.inflight_prepare(), MAX_PREPARE - 1);
    service
        .prepare_complete(
            &agent,
            prepare_request("inflight-1", "sixth prepare"),
            &config,
        )
        .await
        .unwrap();
    assert_eq!(service.inflight_prepare(), MAX_PREPARE - 1);

    // An error after the slot was taken (idempotency conflict inside the
    // first session) releases it as well.
    assert!(matches!(
        service
            .prepare_complete(
                &agent,
                prepare_request("inflight-1", "different goal"),
                &config
            )
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(service.inflight_prepare(), MAX_PREPARE - 1);
    drop(guards);
    assert_eq!(service.inflight_prepare(), 0);
}

// ---------------------------------------------------------------------------
// One revocable source per id: a service run and a trusted run (plan2:A1-19)
// ---------------------------------------------------------------------------

fn trace_authority(id: &str) -> StoredTraceAuthority {
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: id.into(),
            body: id.as_bytes().to_vec(),
            parent_family: "family-a".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: id.into(),
            parent_family: "family-a".into(),
            source_digest: hash(id.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: id.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: id.len(),
    }
}

fn keyed_prepare(request_key: &str) -> Prepare {
    Prepare {
        request_key: request_key.into(),
        goal: "task".into(),
        capabilities: vec![],
    }
}

/// Every row of every table.
fn tables(dir: &std::path::Path) -> serde_json::Value {
    let output = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(
            r#"
import json,sqlite3,sys
c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)
out={}
for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
    out[name]=sorted(repr(r) for r in c.execute('SELECT * FROM "'+name+'"'))
print(json.dumps(out))
"#,
        )
        .arg(dir.join("service.sqlite3"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The revocation status of the namespace still answers for another source.
async fn assert_source_live(service: &HostService, id: &str) {
    let mut session = service.store().session().await.unwrap();
    assert!(
        session
            .revocation_sources_live(&context("admin", Role::Admin), &[("run".into(), id.into())])
            .await
            .unwrap()
    );
    session.commit().await.unwrap();
}

#[tokio::test]
async fn a_trace_cannot_be_stored_under_the_id_of_a_service_run() {
    let (dir, service, host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let prepared = service
        .prepare_complete(&agent, keyed_prepare("run-first"), &config)
        .await
        .unwrap();
    let id = prepared.run.id.clone();
    // A different id passes.
    service
        .record_trace(&host, &trace_authority("other-source"))
        .await
        .unwrap();

    let before = tables(dir.path());
    let refused = service.record_trace(&host, &trace_authority(&id)).await;
    match refused {
        Err(Error::Conflict(message)) => assert_eq!(
            message,
            format!(
                "run {id} cannot be stored: a service run already has this id \
                 (a revocation tombstone is keyed by id)"
            )
        ),
        other => panic!("expected a Conflict, got {other:?}"),
    }
    assert_eq!(tables(dir.path()), before);
    assert_source_live(&service, "other-source").await;
    let replay = service
        .prepare_complete(&agent, keyed_prepare("run-first"), &config)
        .await
        .unwrap();
    assert_eq!(replay.run.id, id);
}

#[tokio::test]
async fn prepare_cannot_create_a_service_run_under_the_id_of_a_trusted_run() {
    let (dir, service, host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    // The id prepare derives for this caller and key with a complete config.
    let id = format!(
        "run-{}",
        &hash(
            ["tenant-a", "agent-a", "prepare.v3", "trace-first"]
                .join("\0")
                .as_bytes()
        )[..24]
    );
    service
        .record_trace(&host, &trace_authority(&id))
        .await
        .unwrap();

    let before = tables(dir.path());
    let refused = service
        .prepare_complete(&agent, keyed_prepare("trace-first"), &config)
        .await;
    match refused {
        Err(Error::Conflict(message)) => assert_eq!(
            message,
            format!(
                "service run {id} cannot be created: a run already has this id \
                 (a revocation tombstone is keyed by id)"
            )
        ),
        other => panic!("expected a Conflict, got {other:?}"),
    }
    // No run, edge, idempotency row or snapshot binding.
    assert_eq!(tables(dir.path()), before);
    assert_source_live(&service, &id).await;

    // A different id passes, and its replay answers.
    let first = service
        .prepare_complete(&agent, keyed_prepare("another-key"), &config)
        .await
        .unwrap();
    assert_ne!(first.run.id, id);
    let replay = service
        .prepare_complete(&agent, keyed_prepare("another-key"), &config)
        .await
        .unwrap();
    assert_eq!(replay.run.id, first.run.id);
}

/// A memory record with a chosen id, in a bank of this namespace.
async fn put_memory_record(store: &evo_storage::Store, database: &std::path::Path, id: &str) {
    use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
    use evo_storage::sqlx::{self, Connection};
    let mut session = store.session().await.unwrap();
    let request = CreateBankRequest {
        request_key: "memory-bank".into(),
        repo_id: "repo".into(),
        bank_label: "main".into(),
        data_use: DataUse::Development,
    };
    let admin = evo_core::Context::new("tenant-a", "admin", evo_core::Role::Admin).unwrap();
    let bank = session
        .create_memory_bank(&admin, InstanceKind::PersistentDev, &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let mut connection =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}", database.display()))
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,created_at_ms) VALUES(?,?,'lineage',?,'project','working_fact','active','summary',?,'run',1,0)",
    )
    .bind(id)
    .bind(bank.bank_id)
    .bind("a".repeat(64))
    .bind("b".repeat(64))
    .execute(&mut connection)
    .await
    .unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn a_trace_cannot_be_stored_under_the_id_of_a_memory_record() {
    let (dir, service, host, _config) = setup().await;
    let id = format!("rec_{}", "a".repeat(32));
    put_memory_record(service.store(), &dir.path().join("service.sqlite3"), &id).await;
    let before = tables(dir.path());
    let refused = service.record_trace(&host, &trace_authority(&id)).await;
    assert!(
        matches!(&refused, Err(Error::Conflict(m)) if m.contains("a memory record already has this id")),
        "{refused:?}"
    );
    assert_eq!(tables(dir.path()), before);
}

/// A tombstone alone, whatever it names, holds its id.
#[tokio::test]
async fn neither_a_trace_nor_a_service_run_is_stored_under_the_id_of_a_tombstone() {
    let (dir, service, host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let id = format!(
        "run-{}",
        &hash(
            ["tenant-a", "agent-a", "prepare.v3", "record-first"]
                .join("\0")
                .as_bytes()
        )[..24]
    );
    for id in ["trace-gone", &id] {
        let mut session = service.store().session().await.unwrap();
        session
            .put(&host, "tombstone", id, host.actor(), &json!({}))
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let before = tables(dir.path());
    let trace = service
        .record_trace(&host, &trace_authority("trace-gone"))
        .await;
    assert!(matches!(&trace, Err(Error::Forbidden)), "{trace:?}");
    assert_eq!(tables(dir.path()), before);
    let run = service
        .prepare_complete(&agent, keyed_prepare("record-first"), &config)
        .await;
    assert!(matches!(&run, Err(Error::Forbidden)), "{run:?}");
    assert_eq!(tables(dir.path()), before);
}

const DETAILS: &str = "details-marker-91c4";
const CONTENT: &str = "content-marker-55de";

fn marked_feedback(key: &str, run: &Run) -> Feedback {
    Feedback {
        request_key: key.into(),
        run_id: run.id.clone(),
        outcome: Outcome::Failure,
        details: DETAILS.into(),
        failure_class: evo_core::FailureClass::Reasoning,
    }
}

fn marked_proposal(key: &str, run: &Run) -> Proposal {
    Proposal {
        request_key: key.into(),
        run_id: run.id.clone(),
        kind: ArtifactKind::Skill,
        parent_snapshot: run.snapshot_id.clone(),
        hypothesis: "hypothesis".into(),
        applicability: "reference host".into(),
        counterexample: "other host".into(),
        content: CONTENT.into(),
        evidence_refs: vec![],
        required_capabilities: vec![],
        dependencies: vec![],
    }
}

/// A run with one feedback and one proposal built on it, then revoked and
/// cleaned: the run, the feedback id and the candidate id.
async fn revoked_run_with_records(
    service: &HostService,
    config: &CompleteHostPrepareConfig,
) -> (Run, String, String) {
    let agent = context("agent-a", Role::Agent);
    let admin = context("admin", Role::Admin);
    let run = service
        .prepare_complete(&agent, keyed_prepare("revoked-run"), config)
        .await
        .unwrap()
        .run;
    let feedback = service
        .feedback(&agent, marked_feedback("feedback-1", &run))
        .await
        .unwrap();
    let mut proposal = marked_proposal("proposal-1", &run);
    proposal.evidence_refs = vec![feedback.id.clone()];
    let candidate = service.propose(&agent, proposal).await.unwrap();
    let source = TypedObjectRef {
        kind: "artifact".into(),
        id: run.id.clone(),
    };
    let mut status = LifecycleStore::begin_revoke(&admin, service.store(), source, "test", 100)
        .await
        .unwrap();
    for now in 101..140 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        status = LifecycleStore::cleanup_step(&admin, service.store(), &status.job_id, 128, now)
            .await
            .unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete, "{status:?}");
    (run, feedback.id, candidate.id)
}

/// The tables that hold `marker`.
fn holding(dir: &std::path::Path, marker: &str) -> Vec<String> {
    tables(dir)
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, rows)| rows.to_string().contains(marker))
        .map(|(name, _)| name.clone())
        .collect()
}

#[tokio::test]
async fn revoking_a_run_clears_its_feedback_and_proposal_everywhere() {
    let (dir, service, _host, config) = setup().await;
    let (_run, feedback, candidate) = revoked_run_with_records(&service, &config).await;
    for marker in [DETAILS, CONTENT] {
        assert_eq!(
            holding(dir.path(), marker),
            Vec::<String>::new(),
            "{marker}"
        );
    }
    for (actor, role) in [("agent-a", Role::Agent), ("admin", Role::Admin)] {
        for (kind, id) in [
            (EntityKind::Feedback, &feedback),
            (EntityKind::Candidate, &candidate),
        ] {
            let request = Inspect {
                kind,
                id: id.clone(),
            };
            let result = service.inspect(&context(actor, role), request).await;
            assert!(matches!(result, Err(Error::NotFound)), "{id}: {result:?}");
        }
    }
}

async fn refuses_without_writes(
    dir: &std::path::Path,
    service: &HostService,
    proposal: Proposal,
    expected: String,
) {
    let before = tables(dir);
    match service
        .propose(&context("agent-a", Role::Agent), proposal)
        .await
    {
        Err(Error::Conflict(message)) => assert_eq!(message, expected),
        other => panic!("expected a Conflict, got {other:?}"),
    }
    assert_eq!(tables(dir), before);
}

#[tokio::test]
async fn propose_refuses_revoked_feedback_as_evidence() {
    let (dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let (_run, feedback, _candidate) = revoked_run_with_records(&service, &config).await;
    let live = service
        .prepare_complete(&agent, keyed_prepare("live-run"), &config)
        .await
        .unwrap()
        .run;
    let mut proposal = marked_proposal("proposal-2", &live);
    proposal.evidence_refs = vec![feedback.clone()];
    refuses_without_writes(
        dir.path(),
        &service,
        proposal.clone(),
        format!("feedback {feedback} was revoked"),
    )
    .await;

    // Another agent is not told that the id exists.
    let other = context("agent-b", Role::Agent);
    let theirs = service
        .prepare_complete(&other, keyed_prepare("their-run"), &config)
        .await
        .unwrap()
        .run;
    let mut foreign = marked_proposal("proposal-3", &theirs);
    foreign.evidence_refs = vec![feedback];
    let result = service.propose(&other, foreign).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");

    proposal.evidence_refs = vec![];
    service.propose(&agent, proposal).await.unwrap();
}

#[tokio::test]
async fn propose_refuses_a_revoked_candidate_as_dependency() {
    let (dir, service, _host, config) = setup().await;
    let agent = context("agent-a", Role::Agent);
    let (_run, _feedback, candidate) = revoked_run_with_records(&service, &config).await;
    let live = service
        .prepare_complete(&agent, keyed_prepare("live-run"), &config)
        .await
        .unwrap()
        .run;
    let mut proposal = marked_proposal("proposal-2", &live);
    proposal.dependencies = vec![candidate.clone()];
    refuses_without_writes(
        dir.path(),
        &service,
        proposal,
        format!("candidate {candidate} was revoked"),
    )
    .await;
}
