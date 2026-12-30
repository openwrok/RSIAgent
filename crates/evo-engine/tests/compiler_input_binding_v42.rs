#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;
use evo_core::contract::{HostCapabilities, ImproverPatch, PatchOp, SkillPatch, SkillSnapshot};
use evo_core::evidence::Purpose;
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::formal_authority::{
    CompilerInputRequest, read_typed_closure, resolve_compiler_inputs,
};
use evo_storage::Store;
use serde_json::json;

fn request(f: &trusted_compiler_inputs::FixtureInputs) -> CompilerInputRequest {
    CompilerInputRequest {
        profile: f.profile.clone(),
        search_parent: SkillSnapshot::empty(),
        baseline: f.frozen.baseline_skill.clone(),
        search_parent_strategy: Strategy::default(),
        expected_parent_strategy_digest: Some(fingerprint(&f.root.strategy).unwrap()),
        baseline_strategy: f.frozen.baseline_strategy.clone(),
        capabilities: f.frozen.capabilities.clone(),
        environment_digest: f.frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: 0,
    }
}
fn fixture() -> trusted_compiler_inputs::FixtureInputs {
    trusted_compiler_inputs::inputs(
        "n",
        "profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        &hash(b"environment"),
    )
}

#[tokio::test]
async fn verified_optional_parent_strategy_assertion_persists_one_bundle_identity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db")).await.unwrap();
    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let mut without_assertion = request(&f);
    without_assertion.expected_parent_strategy_digest = None;
    let with_assertion = request(&f);
    let skill = SkillPatch {
        content: PatchOp::Set {
            value: "canonical persisted candidate".into(),
        },
        ..SkillPatch::default()
    };
    let mut session = store.session().await.unwrap();
    let first = evo_engine::compiler::compile_in_session(
        &mut session,
        &worker,
        &without_assertion,
        &skill,
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    let record_id = format!("formal-bundle-{}", first.digest);
    let original: evo_engine::compiler::AuthenticatedBundleRecord =
        session.need(&worker, "artifact", &record_id).await.unwrap();
    let second = evo_engine::compiler::compile_in_session(
        &mut session,
        &worker,
        &with_assertion,
        &skill,
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    let repeated: evo_engine::compiler::AuthenticatedBundleRecord =
        session.need(&worker, "artifact", &record_id).await.unwrap();
    assert_eq!(second.digest, first.digest);
    assert_eq!(
        fingerprint(&repeated).unwrap(),
        fingerprint(&original).unwrap()
    );
    assert_eq!(
        repeated.input.expected_parent_strategy_digest,
        Some(fingerprint(&f.root.strategy).unwrap())
    );
    let mut wrong = with_assertion;
    wrong.expected_parent_strategy_digest = Some(hash(b"different actual parent strategy"));
    assert!(
        evo_engine::compiler::persist_authenticated_bundle(&mut session, &worker, &wrong, &first,)
            .await
            .is_err()
    );
    let unchanged: evo_engine::compiler::AuthenticatedBundleRecord =
        session.need(&worker, "artifact", &record_id).await.unwrap();
    assert_eq!(
        fingerprint(&unchanged).unwrap(),
        fingerprint(&original).unwrap()
    );
    session.commit().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn full_original_inputs_are_resolved_before_all_set_and_output_reads() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db")).await.unwrap();
    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let r = request(&f);
    let mut s = store.session().await.unwrap();
    let v = resolve_compiler_inputs(&mut s, &worker, &r).await.unwrap();
    let skill = SkillPatch {
        content: PatchOp::Set {
            value: "all set".into(),
        },
        applicability: PatchOp::Set {
            value: "applies".into(),
        },
        counterexample: PatchOp::Set {
            value: "counter".into(),
        },
        required_capabilities: PatchOp::Set { value: vec![] },
        dependencies: PatchOp::Set { value: vec![] },
    };
    let bundle = v.compile(&skill, &ImproverPatch::default()).unwrap();
    assert_eq!(bundle.origins.len(), 8);
    v.replay(&bundle).unwrap();
    s.commit().await.unwrap();
    for mutation in 0..7 {
        let mut wrong = r.clone();
        match mutation {
            0 => wrong.profile.parent_digest = hash(b"caller-label"),
            1 => wrong.baseline.content = "substituted baseline".into(),
            2 => wrong.baseline_strategy.instruction = "substituted baseline strategy".into(),
            3 => {
                wrong.capabilities.granted.insert("extra".into());
            }
            4 => wrong.environment_digest = hash(b"other environment"),
            5 => wrong.revoke_watermark = 1,
            _ => wrong.expected_parent_strategy_digest = Some(hash(b"substituted P strategy")),
        }
        let mut s = store.session().await.unwrap();
        assert!(
            resolve_compiler_inputs(&mut s, &worker, &wrong)
                .await
                .is_err(),
            "mutation {mutation}"
        );
    }
    store.close().await;
}

#[tokio::test]
async fn unknown_version_wrong_kind_alias_missing_and_cycle_are_refused_but_dag_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db")).await.unwrap();
    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let mut s = store.session().await.unwrap();
    for (id, schema) in [
        ("unknown", "rsia.unknown.v99"),
        ("wrong-kind", "rsia.optimization.source.v1"),
        ("forged-known", "rsia.optimization.stage_fact.v1"),
    ] {
        s.put(
            &worker,
            "artifact",
            id,
            worker.actor(),
            &json!({"id":id,"schema_version":schema}),
        )
        .await
        .unwrap();
    }
    for id in ["unknown", "wrong-kind", "forged-known", "missing"] {
        assert!(
            read_typed_closure(&mut s, &worker, &[("artifact".into(), id.into())])
                .await
                .is_err(),
            "{id}"
        );
    }
    let mut ids = Vec::new();
    for episode in ["a", "b", "c"] {
        let fact = evo_engine::optimization::StageFact {
            schema_version: evo_engine::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
            artifact_id: "pending".into(),
            namespace: "n".into(),
            episode_id: episode.into(),
            step: 0,
            attempt: 0,
            stage: evo_engine::optimization::OptimizationJournalStage::Merge,
            kind: evo_engine::optimization::StageFactKind::StepPrepared,
            request_id: episode.into(),
            input_digest: hash(episode.as_bytes()),
            output_digest: None,
            dependencies: vec![],
            payload: json!({"request":episode}),
        }
        .seal()
        .unwrap();
        s.put(
            &worker,
            "artifact",
            &fact.artifact_id,
            worker.actor(),
            &fact,
        )
        .await
        .unwrap();
        ids.push(fact.artifact_id);
    }
    let alias: serde_json::Value = s.need(&worker, "artifact", &ids[0]).await.unwrap();
    s.put(&worker, "artifact", "alias", worker.actor(), &alias)
        .await
        .unwrap();
    assert!(
        read_typed_closure(&mut s, &worker, &[("artifact".into(), "alias".into())])
            .await
            .is_err()
    );
    for (from, to) in [(0, 1), (0, 2), (1, 2)] {
        s.put_edge(&worker, "artifact", &ids[from], "artifact", &ids[to])
            .await
            .unwrap();
    }
    let dag = read_typed_closure(&mut s, &worker, &[("artifact".into(), ids[0].clone())])
        .await
        .unwrap();
    assert_eq!(dag.nodes.len(), 3);
    assert_eq!(dag.edges.len(), 3);
    s.put_edge(&worker, "artifact", &ids[2], "artifact", &ids[0])
        .await
        .unwrap();
    assert!(
        read_typed_closure(&mut s, &worker, &[("artifact".into(), ids[0].clone())])
            .await
            .is_err()
    );
    drop(s);
    store.close().await;
}

#[tokio::test]
async fn registered_content_requires_latest_actual_admin_witness() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db")).await.unwrap();
    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let r = request(&f);
    let mut s = store.session().await.unwrap();
    let original: serde_json::Value = s.need(&worker, "artifact", &f.host.id).await.unwrap();
    let mut forged = original.clone();
    forged["code_digest"] = json!(hash(b"forged code"));
    s.put(&worker, "artifact", &f.host.id, "fixture-admin", &forged)
        .await
        .unwrap();
    // Copying the operation and entity through Worker audit cannot become Admin.
    let operation = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&("n", "artifact", &f.host.id)).unwrap()
    );
    let entity = fingerprint(&(
        "n",
        "artifact",
        &f.host.id,
        evo_engine::formal_authority::content_digest(&forged).unwrap(),
    ))
    .unwrap();
    s.audit(&worker, &operation, &entity).await.unwrap();
    s.commit().await.unwrap();
    let mut s = store.session().await.unwrap();
    assert!(resolve_compiler_inputs(&mut s, &worker, &r).await.is_err());
    s.put(&worker, "artifact", &f.host.id, worker.actor(), &original)
        .await
        .unwrap();
    // Immutable unchanged authorized content can be restored; no new authority is minted.
    assert!(resolve_compiler_inputs(&mut s, &worker, &r).await.is_ok());
    s.commit().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn typed_envelopes_refuse_positional_payloads_and_unknown_nested_versions() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db")).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let mut session = store.session().await.unwrap();
    for (name, payload) in [
        (
            "positional",
            json!([
                "rsia.execution_output.v1",
                "output",
                "request",
                "text",
                "digest"
            ]),
        ),
        (
            "unknown-version",
            json!({"schema_version":"rsia.execution_output.v99","id":"output","output_utf8":"text","output_digest":hash(b"text")}),
        ),
    ] {
        let id = format!(
            "e05-{}",
            fingerprint(&("evaluation_execution_output_v1", "output")).unwrap()
        );
        let body = json!({"schema_version":"rsia.typed_artifact_envelope.v1","id":id,"record_kind":"evaluation_execution_output_v1","payload":payload});
        session
            .put(&worker, "artifact", &id, "worker", &body)
            .await
            .unwrap();
        assert!(
            read_typed_closure(&mut session, &worker, &[("artifact".into(), id)])
                .await
                .is_err(),
            "{name}"
        );
    }
    let roots = vec![("artifact".into(), "missing".into()); 10_001];
    assert!(
        read_typed_closure(&mut session, &worker, &roots)
            .await
            .is_err()
    );
    drop(session);
    store.close().await;
}

/// plan2:D-119: a fresh instance with no prior revocations compiles cleanly at
/// revocation watermark 0 (backed by the automatic level-0 watermark row),
/// whereas deleting that watermark row makes compiler input resolution fail
/// even when `revoke_watermark == 0`.
#[tokio::test]
async fn fresh_instance_first_compile_succeeds_at_level_zero_and_missing_watermark_is_refused() {
    use evo_storage::sqlx::Connection;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fresh-compile.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();

    // Brand-new store has no watermark before the first write.
    {
        let mut session = store.session().await.unwrap();
        assert_eq!(session.watermark(&worker).await.unwrap(), None);
        session.commit().await.unwrap();
    }

    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();

    // First writes automatically established the level-0 watermark row.
    {
        let mut session = store.session().await.unwrap();
        assert_eq!(
            session.watermark(&worker).await.unwrap(),
            Some((0, evo_storage::ZERO_WATERMARK_DIGEST.to_owned()))
        );
        let req = request(&f);
        assert_eq!(req.revoke_watermark, 0);
        let skill = SkillPatch {
            content: PatchOp::Set {
                value: "first compile on fresh instance".into(),
            },
            ..SkillPatch::default()
        };
        let compiled = evo_engine::compiler::compile_in_session(
            &mut session,
            &worker,
            &req,
            &skill,
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        let record_id = format!("formal-bundle-{}", compiled.digest);
        let stored: evo_engine::compiler::AuthenticatedBundleRecord =
            session.need(&worker, "artifact", &record_id).await.unwrap();
        assert_eq!(stored.input.revoke_watermark, 0);
        assert_eq!(
            stored.binding.watermark,
            Some((0, evo_storage::ZERO_WATERMARK_DIGEST.to_owned()))
        );
        session.commit().await.unwrap();
    }

    // Deleting the watermark row causes `resolve_compiler_inputs` to refuse
    // even when `request.revoke_watermark == 0`.
    let url = format!("sqlite://{}", db_path.display());
    let mut raw = evo_storage::sqlx::SqliteConnection::connect(&url)
        .await
        .unwrap();
    evo_storage::sqlx::query("DELETE FROM revoke_watermark WHERE namespace = 'n'")
        .execute(&mut raw)
        .await
        .unwrap();
    raw.close().await.unwrap();

    {
        let mut session = store.session().await.unwrap();
        let req = request(&f);
        let Err(err) = resolve_compiler_inputs(&mut session, &worker, &req).await else {
            panic!("missing watermark must fail even at revoke_watermark == 0");
        };
        assert!(
            matches!(err, evo_core::Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
            "{err:?}"
        );
    }
    store.close().await;
}

/// plan2:D-119: `resolve_current_compiler_inputs` (the v2/current compiler
/// input path) also succeeds at level 0 and refuses when the `revoke_watermark`
/// row is deleted even with `request.revoke_watermark == 0`.
#[tokio::test]
async fn current_compiler_inputs_succeed_at_level_zero_and_refuse_missing_watermark() {
    use evo_engine::formal_authority::resolve_current_compiler_inputs;
    use evo_storage::sqlx::Connection;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fresh-current-compile.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let f = fixture();
    trusted_compiler_inputs::install(&store, &f).await.unwrap();

    let mut req = request(&f);
    req.expected_parent_strategy_digest = None;
    assert_eq!(req.revoke_watermark, 0);

    // Level-0 watermark row established by installation admits current resolution.
    {
        let mut session = store.session().await.unwrap();
        let inputs = resolve_current_compiler_inputs(&mut session, &worker, &req)
            .await
            .unwrap();
        assert_eq!(
            inputs.binding().watermark,
            Some((0, evo_storage::ZERO_WATERMARK_DIGEST.to_owned()))
        );
        session.commit().await.unwrap();
    }

    // Deleting the watermark row causes `resolve_current_compiler_inputs` to
    // refuse even when `request.revoke_watermark == 0` (never defaulting to 0).
    let url = format!("sqlite://{}", db_path.display());
    let mut raw = evo_storage::sqlx::SqliteConnection::connect(&url)
        .await
        .unwrap();
    evo_storage::sqlx::query("DELETE FROM revoke_watermark WHERE namespace = 'n'")
        .execute(&mut raw)
        .await
        .unwrap();
    raw.close().await.unwrap();

    {
        let mut session = store.session().await.unwrap();
        let Err(err) = resolve_current_compiler_inputs(&mut session, &worker, &req).await else {
            panic!("resolve_current_compiler_inputs must fail when watermark is missing at 0");
        };
        assert!(
            matches!(err, evo_core::Error::Conflict(ref msg) if msg.contains("missing source revoke watermark")),
            "{err:?}"
        );
    }
    store.close().await;
}
