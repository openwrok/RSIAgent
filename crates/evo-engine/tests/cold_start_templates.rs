//! Management command tests for `development.edit_template.register` and
//! `development.improver_patch.register` (plan2:D-107, plan2:D-121, plan2:D-123,
//! plan2:H2-09, plan2:RV-26).

use evo_core::contract::ImproverPatch;
use evo_core::skill_edit::SkillEditBatch;
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandError, ManagementDispatcher, ManagementOutcome, command_refusal,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::path::PathBuf;

const NS: &str = "ns_vec";
const EDIT_OP: &str = "development.edit_template.register";
const PATCH_OP: &str = "development.improver_patch.register";
const VECTORS_JSON: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/cold-start-refs.json");

struct World {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    dispatcher: ManagementDispatcher,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cold-start-templates.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let evaluator = Context::new(NS, "evaluator", Role::Evaluator).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator]).unwrap();
    World {
        _dir: dir,
        path,
        store,
        admin,
        dispatcher,
    }
}

async fn watch(path: &std::path::Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let v = data_version(&mut conn).await;
    (conn, v)
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn counts(path: &std::path::Path) -> [i64; 5] {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let mut out = [0; 5];
    for (slot, sql) in out.iter_mut().zip([
        "SELECT COUNT(*) FROM objects WHERE kind = 'artifact'",
        "SELECT COUNT(*) FROM audit",
        "SELECT COUNT(*) FROM dependencies",
        "SELECT COUNT(*) FROM idempotency",
        "SELECT COUNT(*) FROM objects WHERE kind IN ('job', 'management_private_input')",
    ]) {
        *slot = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
    }
    sqlx::Connection::close(conn).await.unwrap();
    out
}

async fn exec_ok(world: &World, operation: &str, payload: Value) -> Value {
    match world
        .dispatcher
        .execute(&world.admin, operation, payload)
        .await
    {
        Ok(ManagementOutcome::Command(value)) => value,
        Ok(ManagementOutcome::Job(_)) => panic!("{operation} unexpectedly created a job"),
        Err(error) => panic!("{operation} unexpectedly failed: {error:?}"),
    }
}

async fn exec_refusal(world: &World, operation: &str, payload: Value) -> (u16, &'static str) {
    let error = world
        .dispatcher
        .execute(&world.admin, operation, payload)
        .await
        .expect_err("expected refusal");
    let refusal = command_refusal(operation, error).expect("expected registered command refusal");
    assert_eq!(refusal.details, None);
    (refusal.status, refusal.code)
}

fn vector_group(id: &str) -> Value {
    let root: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    root["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == id)
        .cloned()
        .unwrap()
}

#[tokio::test]
async fn edit_template_and_improver_patch_match_frozen_vectors_and_replay_with_zero_writes() {
    let world = world().await;
    let (mut watcher, _) = watch(&world.path).await;

    // 1. Edit template positive vectors (`zero_edits`, `two_edits`).
    let edit_group = vector_group("edit_template");
    let edit_cases = edit_group["cases"].as_array().unwrap();
    assert_eq!(edit_cases.len(), 2);

    let mut expected_artifacts = 0;
    let mut expected_audits = 0;
    for (idx, case) in edit_cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let expected_ref = case["ref"].as_str().unwrap();
        let template = case["input"].clone();

        // First registration writes 1 artifact + 1 audit row, 0 edges/idempotency/jobs.
        let first = exec_ok(
            &world,
            EDIT_OP,
            json!({
                "request_key": format!("vec-edit-{idx}"),
                "template": template,
            }),
        )
        .await;
        assert_eq!(
            first,
            json!({"edit_template_ref": expected_ref, "replayed": false}),
            "case {name}"
        );
        expected_artifacts += 1;
        expected_audits += 1;
        assert_eq!(
            counts(&world.path).await,
            [expected_artifacts, expected_audits, 0, 0, 0],
            "case {name}"
        );

        // Consumer (`optimization.rs`) reads back the exact typed `SkillEditBatch`.
        let mut session = world.store.session().await.unwrap();
        let loaded: SkillEditBatch = session
            .need(&world.admin, "artifact", expected_ref)
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(
            serde_json::to_string(&loaded).unwrap(),
            case["bytes_utf8"].as_str().unwrap(),
            "stored bytes for {name}"
        );

        // Replay with a DIFFERENT request_key returns the same ref, replayed=true, ZERO writes.
        let before_v = data_version(&mut watcher).await;
        let replay = exec_ok(
            &world,
            EDIT_OP,
            json!({
                "request_key": format!("vec-edit-replay-different-key-{idx}"),
                "template": case["input"],
            }),
        )
        .await;
        assert_eq!(
            replay,
            json!({"edit_template_ref": expected_ref, "replayed": true}),
            "replay {name}"
        );
        assert_eq!(
            data_version(&mut watcher).await,
            before_v,
            "replay of {name} must perform zero writes"
        );
        assert_eq!(
            counts(&world.path).await,
            [expected_artifacts, expected_audits, 0, 0, 0]
        );
    }

    // 2. Improver patch positive vectors (`all_inherit`, `set_and_reset`, `empty_object_same_ref`).
    let patch_group = vector_group("improver_patch");
    let patch_cases = patch_group["cases"].as_array().unwrap();
    assert_eq!(patch_cases.len(), 3);

    for (idx, case) in patch_cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let expected_ref = case["ref"].as_str().unwrap();
        let patch_value: Value = match case.get("raw_utf8").and_then(Value::as_str) {
            Some(raw) => serde_json::from_str(raw).unwrap(),
            None => case["input"].clone(),
        };
        let is_empty_same_ref = name == "empty_object_same_ref";
        let before_v = data_version(&mut watcher).await;

        let answer = exec_ok(
            &world,
            PATCH_OP,
            json!({
                "request_key": format!("vec-patch-{idx}"),
                "patch": patch_value,
            }),
        )
        .await;
        assert_eq!(
            answer,
            json!({"improver_patch_ref": expected_ref, "replayed": is_empty_same_ref}),
            "case {name}"
        );
        if is_empty_same_ref {
            assert_eq!(
                data_version(&mut watcher).await,
                before_v,
                "empty_object_same_ref must replay with zero writes"
            );
        } else {
            expected_artifacts += 1;
            expected_audits += 1;
            let mut session = world.store.session().await.unwrap();
            let loaded: ImproverPatch = session
                .need(&world.admin, "artifact", expected_ref)
                .await
                .unwrap();
            session.commit().await.unwrap();
            assert_eq!(
                serde_json::to_string(&loaded).unwrap(),
                case["bytes_utf8"].as_str().unwrap(),
                "stored bytes for {name}"
            );
        }
        assert_eq!(
            counts(&world.path).await,
            [expected_artifacts, expected_audits, 0, 0, 0],
            "case {name}"
        );
    }
}

#[tokio::test]
async fn same_request_key_with_different_payload_registers_new_content_without_conflict() {
    let world = world().await;
    let edit_cases = vector_group("edit_template")["cases"]
        .as_array()
        .unwrap()
        .clone();
    let patch_cases = vector_group("improver_patch")["cases"]
        .as_array()
        .unwrap()
        .clone();

    // Edit template: same request_key, two distinct templates -> both succeed, distinct refs.
    let e0 = exec_ok(
        &world,
        EDIT_OP,
        json!({"request_key": "reused-key", "template": edit_cases[0]["input"]}),
    )
    .await;
    let e1 = exec_ok(
        &world,
        EDIT_OP,
        json!({"request_key": "reused-key", "template": edit_cases[1]["input"]}),
    )
    .await;
    assert_eq!(e0["replayed"], false);
    assert_eq!(e1["replayed"], false);
    assert_ne!(e0["edit_template_ref"], e1["edit_template_ref"]);
    assert_eq!(e0["edit_template_ref"], edit_cases[0]["ref"]);
    assert_eq!(e1["edit_template_ref"], edit_cases[1]["ref"]);

    // Improver patch: same request_key, two distinct patches -> both succeed, distinct refs.
    let p0 = exec_ok(
        &world,
        PATCH_OP,
        json!({"request_key": "reused-key", "patch": patch_cases[0]["input"]}),
    )
    .await;
    let p1 = exec_ok(
        &world,
        PATCH_OP,
        json!({"request_key": "reused-key", "patch": patch_cases[1]["input"]}),
    )
    .await;
    assert_eq!(p0["replayed"], false);
    assert_eq!(p1["replayed"], false);
    assert_ne!(p0["improver_patch_ref"], p1["improver_patch_ref"]);
    assert_eq!(p0["improver_patch_ref"], patch_cases[0]["ref"]);
    assert_eq!(p1["improver_patch_ref"], patch_cases[1]["ref"]);

    // Zero idempotency rows written.
    assert_eq!(counts(&world.path).await, [4, 4, 0, 0, 0]);
}

#[tokio::test]
async fn rejected_at_entry_vectors_and_extra_keys_return_400_invalid_input_with_zero_writes() {
    let world = world().await;
    let (mut watcher, before_v) = watch(&world.path).await;

    for case in vector_group("edit_template")["rejected_at_entry"]
        .as_array()
        .unwrap()
    {
        let name = case["name"].as_str().unwrap();
        let raw: Value = serde_json::from_str(case["raw_utf8"].as_str().unwrap()).unwrap();
        let got = exec_refusal(
            &world,
            EDIT_OP,
            json!({"request_key": format!("rej-edit-{name}"), "template": raw}),
        )
        .await;
        assert_eq!(got, (400, "invalid_input"), "edit_template {name}");
    }

    for case in vector_group("improver_patch")["rejected_at_entry"]
        .as_array()
        .unwrap()
    {
        let name = case["name"].as_str().unwrap();
        let raw: Value = serde_json::from_str(case["raw_utf8"].as_str().unwrap()).unwrap();
        let got = exec_refusal(
            &world,
            PATCH_OP,
            json!({"request_key": format!("rej-patch-{name}"), "patch": raw}),
        )
        .await;
        assert_eq!(got, (400, "invalid_input"), "improver_patch {name}");
    }

    // Numeric value on inherit (plan2:H2-09(7)).
    assert_eq!(
        exec_refusal(
            &world,
            PATCH_OP,
            json!({
                "request_key": "rej-patch-num-value",
                "patch": {"instruction": {"op": "inherit", "value": 2}}
            }),
        )
        .await,
        (400, "invalid_input")
    );

    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, [0, 0, 0, 0, 0]);
}

#[tokio::test]
async fn malformed_envelopes_semantic_errors_roles_and_already_exists_refuse_cleanly() {
    let world = world().await;
    let (mut watcher, before_v) = watch(&world.path).await;
    let valid_template = vector_group("edit_template")["cases"][0]["input"].clone();
    let valid_template_ref = vector_group("edit_template")["cases"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let valid_patch = vector_group("improver_patch")["cases"][0]["input"].clone();
    let valid_patch_ref = vector_group("improver_patch")["cases"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // Non-Admin roles and wrong-namespace Admin are refused 403 before parsing.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let ctx = Context::new(NS, actor, role).unwrap();
        for op in [EDIT_OP, PATCH_OP] {
            assert!(
                matches!(
                    world.dispatcher.execute(&ctx, op, json!({})).await,
                    Err(CommandError::Engine(Error::Forbidden))
                ),
                "{op} {role:?}"
            );
        }
    }
    let other_admin = Context::new("other-ns", "admin", Role::Admin).unwrap();
    for op in [EDIT_OP, PATCH_OP] {
        assert!(matches!(
            world.dispatcher.execute(&other_admin, op, json!({})).await,
            Err(CommandError::Engine(Error::Forbidden))
        ));
    }

    // Edit template envelope and semantic refusals.
    let mut wrong_schema = valid_template.clone();
    wrong_schema["schema_version"] = json!("rsia.skill_edit.v999");
    let mut wrong_compiler = valid_template.clone();
    wrong_compiler["compiler_version"] = json!("rsia.skill_edit.compiler.v999");
    let mut wrong_ns = valid_template.clone();
    wrong_ns["namespace"] = json!("other_ns");
    let mut bad_digest = valid_template.clone();
    bad_digest["input_digest"] = json!("NOT-HEX");
    let mut too_many_edits = valid_template.clone();
    too_many_edits["edits"] = json!([
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"a"}},
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"b"}},
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"c"}},
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"d"}},
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"e"}}
    ]);
    let mut bad_insert_range = valid_template.clone();
    bad_insert_range["edits"] = json!([
        {"field":"content","start":0,"end":1,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"a"}}
    ]);
    let mut bad_delete_range = valid_template.clone();
    bad_delete_range["edits"] = json!([
        {"field":"content","start":1,"end":1,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"delete"}}
    ]);
    let mut nul_insert = valid_template.clone();
    nul_insert["edits"] = json!([
        {"field":"content","start":0,"end":0,"expected_text_digest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","exact_anchor":null,"operation":{"op":"insert","text":"a\u{0000}b"}}
    ]);

    for (idx, body) in [
        Value::Null,
        json!({}),
        json!({"request_key": "k1"}),
        json!({"request_key": "bad key", "template": valid_template}),
        json!({"request_key": "k1", "template": Value::Null}),
        json!({"request_key": "k1", "bind": Value::Null}),
        json!({"request_key": "k1", "template": valid_template, "bind": Value::Null}),
        json!({"request_key": "k1", "template": valid_template, "bind": {"profile_id": "p", "skill_id": "s", "skill_version": "1"}}),
        json!({"request_key": "k1", "template": valid_template, "extra": 1}),
        json!({"request_key": "k1", "template": wrong_schema}),
        json!({"request_key": "k1", "template": wrong_compiler}),
        json!({"request_key": "k1", "template": wrong_ns}),
        json!({"request_key": "k1", "template": bad_digest}),
        json!({"request_key": "k1", "template": too_many_edits}),
        json!({"request_key": "k1", "template": bad_insert_range}),
        json!({"request_key": "k1", "template": bad_delete_range}),
        json!({"request_key": "k1", "template": nul_insert}),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            exec_refusal(&world, EDIT_OP, body).await,
            (400, "invalid_input"),
            "edit refusal case {idx}"
        );
    }

    // `bind` variant is now wired and fails closed on an unconfigured dev instance.
    let bind_err = world
        .dispatcher
        .execute(
            &world.admin,
            EDIT_OP,
            json!({
                "request_key": "k-bind",
                "bind": {"profile_id": "prof", "skill_id": "skill", "skill_version": "1"}
            }),
        )
        .await
        .unwrap_err();
    let bind_refusal = command_refusal(EDIT_OP, bind_err).unwrap();
    assert_eq!(bind_refusal.status, 409);
    assert_eq!(bind_refusal.code, "zero_skill_bundle_missing");

    // Improver patch envelope and semantic refusals.
    for (idx, body) in [
        Value::Null,
        json!({}),
        json!({"request_key": "k1"}),
        json!({"request_key": "bad key", "patch": valid_patch}),
        json!({"request_key": "k1", "patch": Value::Null}),
        json!({"request_key": "k1", "patch": valid_patch, "extra": 1}),
        json!({"request_key": "k1", "patch": {"instruction": {"op": "set", "value": "   "}}}),
        json!({"request_key": "k1", "patch": {"instruction": {"op": "set", "value": "a\u{0000}b"}}}),
        json!({"request_key": "k1", "patch": {"max_candidates": {"op": "set", "value": 0}}}),
        json!({"request_key": "k1", "patch": {"max_candidates": {"op": "set", "value": 5}}}),
        json!({"request_key": "k1", "patch": {"max_rounds": {"op": "set", "value": 0}}}),
        json!({"request_key": "k1", "patch": {"max_rounds": {"op": "set", "value": 4}}}),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            exec_refusal(&world, PATCH_OP, body).await,
            (400, "invalid_input"),
            "patch refusal case {idx}"
        );
    }

    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, [0, 0, 0, 0, 0]);

    // Defensive 409 already_exists when a conflicting object occupies the content-derived ref.
    {
        let mut session = world.store.session().await.unwrap();
        session
            .put(
                &world.admin,
                "artifact",
                &valid_template_ref,
                world.admin.actor(),
                &json!({"corrupted": true}),
            )
            .await
            .unwrap();
        session
            .put(
                &world.admin,
                "artifact",
                &valid_patch_ref,
                world.admin.actor(),
                &json!({"corrupted": true}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let after_corrupt_v = data_version(&mut watcher).await;
    assert_eq!(
        exec_refusal(
            &world,
            EDIT_OP,
            json!({"request_key": "k-conflict-1", "template": valid_template}),
        )
        .await,
        (409, "already_exists")
    );
    assert_eq!(
        exec_refusal(
            &world,
            PATCH_OP,
            json!({"request_key": "k-conflict-2", "patch": valid_patch}),
        )
        .await,
        (409, "already_exists")
    );
    assert_eq!(data_version(&mut watcher).await, after_corrupt_v);
}

#[tokio::test]
async fn digest_format_rejects_uppercase_63_65_and_non_hex_with_zero_writes() {
    let world = world().await;
    let (mut watcher, before_v) = watch(&world.path).await;
    let two_edits = vector_group("edit_template")["cases"][1]["input"].clone();

    let bad_digests = [
        (
            "uppercase",
            "C96C6D5BE8D08A12E7B5CDC1B207FA6B2430974C86803D8891675E76FD992C20".to_owned(),
        ),
        ("len_63", "a".repeat(63)),
        ("len_65", "a".repeat(65)),
        ("non_hex_64", format!("{}g", "a".repeat(63))),
    ];

    for (tag, bad) in &bad_digests {
        let mut cases: Vec<(&str, Value)> = Vec::new();
        for field in [
            "input_digest",
            "approved_parent_digest",
            "safe_baseline_digest",
        ] {
            let mut template = two_edits.clone();
            template[field] = json!(bad);
            cases.push((field, template));
        }
        let mut bad_evidence = two_edits.clone();
        bad_evidence["evidence"]["support"][0]["digest"] = json!(bad);
        cases.push(("evidence.support[0].digest", bad_evidence));

        let mut bad_edit = two_edits.clone();
        bad_edit["edits"][0]["expected_text_digest"] = json!(bad);
        cases.push(("edits[0].expected_text_digest", bad_edit));

        for (field, template) in cases {
            assert_eq!(
                exec_refusal(
                    &world,
                    EDIT_OP,
                    json!({"request_key": format!("k-digest-{tag}"), "template": template}),
                )
                .await,
                (400, "invalid_input"),
                "digest format {tag} on {field} must be refused"
            );
        }
    }

    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, [0, 0, 0, 0, 0]);
}
