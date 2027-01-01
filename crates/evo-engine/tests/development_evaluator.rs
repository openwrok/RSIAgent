//! The evaluator registration table and the choice of an evaluator from the
//! stored control record (plan2:D-97, plan2:H2-14, plan2:H2-11). Records are
//! written straight to a real SQLite store; nothing is executed.

use evo_core::{Context, Error, Result, Role, hash};
use evo_engine::curriculum_profiles::RegisteredPureFunctionProfileV1;
use evo_engine::development::projection::{
    CONFIG_PROJECTION_CONTROL_SCHEMA, ConfigProjectionControlV1, ConfigProjectionTaskV1,
    config_projection_runner_digest,
};
use evo_engine::development::{
    CONTROL_KIND, CandidateConsumption, DevelopmentControlV1, DevelopmentEvidenceScope,
    DevelopmentTaskSpecV1, RegisteredTargetInputV1, registered_runner_digest, storage_id,
};
use evo_engine::development_evaluator::{
    SelectedEvaluator, evaluator_by_digest, evaluator_by_name, select_evaluator,
};
use evo_engine::streaming_evaluator::{FixedGraderMethod, FixedGraderSpec};
use evo_storage::Store;
use serde_json::{Value, json};

const NS: &str = "evaluator-selection";
/// The frozen v1 runner contract, which declares no candidate consumption.
const LEGACY_V1_BODY: &str = r#"{"isolation":"none","model_execution":false,"provider_dispatch":false,"runtime":"in_process_registered_pure_function","schema_version":"rsia.registered_development_runner.v1","targets":["reference_host.clamp_i64.v1"]}"#;

fn admin() -> Context {
    Context::new(NS, "admin", Role::Admin).unwrap()
}

fn clamp_control() -> DevelopmentControlV1 {
    let profile = RegisteredPureFunctionProfileV1::clamp_i64();
    let grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let task = DevelopmentTaskSpecV1::registered(
        "task-a",
        "family-a",
        RegisteredTargetInputV1::ClampI64 {
            value: 5,
            min: 0,
            max: 3,
        },
    )
    .unwrap();
    let mut control = DevelopmentControlV1 {
        schema_version: DevelopmentControlV1::SCHEMA.into(),
        id: "control".into(),
        namespace: NS.into(),
        billing_scope: "scope".into(),
        root_budget_id: "root".into(),
        executor_actor: "executor".into(),
        grader_actor: "grader".into(),
        proposer_actor: "optimizer".into(),
        manifest_id: "manifest".into(),
        manifest_digest: String::new(),
        tasks: vec![task],
        environment_digest: hash(b"environment"),
        grader_digest: evo_core::fingerprint(&grader).unwrap(),
        fixed_grader: grader,
        oracle_digest: profile.oracle_digest,
        target_digest: profile.target_digest,
        runner_digest: registered_runner_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        source_ids: vec!["run-a".into()],
        evidence_scope: DevelopmentEvidenceScope::RegisteredPureFunctionExecution,
        created_at_unix_seconds: 1,
    };
    control.manifest_digest = control.manifest().unwrap().digest;
    control.validate().unwrap();
    control
}

fn config_control() -> ConfigProjectionControlV1 {
    let selector = json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1});
    ConfigProjectionControlV1::registered(
        "control",
        NS,
        "scope",
        "root",
        "executor",
        "grader",
        "optimizer",
        "manifest",
        vec![ConfigProjectionTaskV1::registered("family", selector).unwrap()],
        hash(b"environment"),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap()
}

fn clamp_body() -> Value {
    serde_json::to_value(clamp_control()).unwrap()
}

fn config_body() -> Value {
    serde_json::to_value(config_control()).unwrap()
}

/// Stores `body` as the control record `control`, whatever type it claims.
async fn select(body: &Value) -> Result<SelectedEvaluator> {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(&directory.path().join("evaluator.sqlite3"))
        .await
        .unwrap();
    let id = storage_id(CONTROL_KIND, "control").unwrap();
    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin(),
            "artifact",
            &id,
            "admin",
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": id,
                "record_kind": CONTROL_KIND,
                "payload": body,
            }),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    select_evaluator(&store, &admin(), "control").await
}

#[tokio::test]
async fn a_config_projection_control_selects_its_evaluator() {
    let selected = select(&config_body()).await.unwrap();
    assert_eq!(selected.terminal_code(), None);
    let SelectedEvaluator::ConfigProjection(control) = selected else {
        panic!("config projection expected")
    };
    assert_eq!(control.id, "control");
}

#[tokio::test]
async fn a_development_control_is_identity_only() {
    let mut legacy = clamp_body();
    legacy["runner_digest"] = json!(hash(LEGACY_V1_BODY.as_bytes()));
    // The frozen v1 contract declares nothing and is not selectable either.
    for body in [clamp_body(), legacy] {
        let selected = select(&body).await.unwrap();
        assert_eq!(
            selected.terminal_code(),
            Some("development_runner_identity_only")
        );
        assert!(matches!(selected, SelectedEvaluator::IdentityOnly(_)));
    }
}

#[tokio::test]
async fn a_control_of_another_type_is_identity_only() {
    let mut relabelled = clamp_body();
    relabelled["schema_version"] = json!("rsia.unknown_control.v1");
    // No parser reads these bodies, so their other fields do not matter.
    for body in [
        relabelled,
        json!({"schema_version": "rsia.unknown_control.v1"}),
    ] {
        let selected = select(&body).await.unwrap();
        assert_eq!(
            selected.terminal_code(),
            Some("development_runner_identity_only")
        );
        assert!(matches!(selected, SelectedEvaluator::OtherType));
    }
}

#[tokio::test]
async fn a_control_without_a_type_string_is_refused() {
    let mut missing = clamp_body();
    missing.as_object_mut().unwrap().remove("schema_version");
    let mut number = clamp_body();
    number["schema_version"] = json!(1);
    for body in [missing, number] {
        assert!(matches!(select(&body).await, Err(Error::Conflict(_))));
    }
}

#[tokio::test]
async fn a_body_passing_as_another_type_is_refused() {
    let mut as_config = clamp_body();
    as_config["schema_version"] = json!(CONFIG_PROJECTION_CONTROL_SCHEMA);
    assert!(matches!(select(&as_config).await, Err(Error::Forbidden)));
    let mut as_clamp = config_body();
    as_clamp["schema_version"] = json!(DevelopmentControlV1::SCHEMA);
    assert!(matches!(select(&as_clamp).await, Err(Error::Conflict(_))));
}

#[tokio::test]
async fn one_key_more_or_less_is_refused() {
    for body in [clamp_body(), config_body()] {
        let mut more = body.clone();
        more["unregistered"] = json!(true);
        assert!(select(&more).await.is_err());
        for key in body.as_object().unwrap().keys() {
            let mut less = body.clone();
            less.as_object_mut().unwrap().remove(key);
            assert!(select(&less).await.is_err(), "without {key}");
        }
    }
}

#[tokio::test]
async fn a_missing_record_keeps_the_loader_error() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(&directory.path().join("evaluator.sqlite3"))
        .await
        .unwrap();
    assert!(matches!(
        select_evaluator(&store, &admin(), "control").await,
        Err(Error::NotFound)
    ));
}

#[test]
fn a_name_finds_only_a_registered_evaluator() {
    let entry = evaluator_by_name("config_precedence.v1").unwrap();
    assert_eq!(entry.consumption, CandidateConsumption::ProjectionConsumed);
    assert_eq!(
        entry.contract_digest().unwrap(),
        config_projection_runner_digest().unwrap()
    );
    let model = evaluator_by_name("model_projection.v1").unwrap();
    assert_eq!(model.consumption, CandidateConsumption::ProjectionConsumed);
    assert_eq!(
        model.contract_digest().unwrap(),
        evo_engine::development::model_projection::model_projection_runner_digest().unwrap()
    );
    assert!(evaluator_by_name("unknown.v1").is_none());
    assert!(evaluator_by_name("identity_only").is_none());
}

#[test]
fn a_contract_digest_finds_its_registration() {
    let identity = registered_runner_digest().unwrap();
    let config = config_projection_runner_digest().unwrap();
    assert_ne!(identity, config);
    let entry = evaluator_by_digest(&identity).unwrap().unwrap();
    assert_eq!(entry.consumption, CandidateConsumption::IdentityOnly);
    assert_eq!(entry.name, None);
    assert_eq!(entry.contract_digest().unwrap(), identity);
    let entry = evaluator_by_digest(&config).unwrap().unwrap();
    assert_eq!(entry.consumption, CandidateConsumption::ProjectionConsumed);
    assert_eq!(entry.name, Some("config_precedence.v1"));
    assert_eq!(entry.contract_digest().unwrap(), config);
    for unregistered in [hash(LEGACY_V1_BODY.as_bytes()), hash(b"any")] {
        assert!(evaluator_by_digest(&unregistered).unwrap().is_none());
    }
}
