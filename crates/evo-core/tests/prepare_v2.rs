//! v2 prepare wire contract (plan2:A2-13, plan2:A2-14).

use evo_core::prepare_v2::*;
use evo_core::{Run, canonical_fingerprint, fingerprint};
use serde_json::{Value, json};

const BANK: &str = "bank_11111111111111111111111111111111";
const EPOCH: &str = "bep_22222222222222222222222222222222";

fn base() -> Value {
    json!({"protocol_version": 2, "request_key": "rk-1", "goal": "fix the test"})
}

fn with_memory() -> Value {
    let mut v = base();
    v["memory"] = json!({"bank_id": BANK, "bank_epoch_id": EPOCH, "scope_chain": ["repo:demo"]});
    v
}

fn dispatch(v: &Value) -> Result<PrepareDispatch, PrepareRefusal> {
    dispatch_prepare(v.to_string().as_bytes())
}

fn v2(v: &Value) -> PrepareV2Request {
    match dispatch(v) {
        Ok(PrepareDispatch::V2(request)) => *request,
        other => panic!("expected v2, got {other:?}"),
    }
}

fn code(v: &Value) -> &'static str {
    dispatch(v).expect_err("must be refused").code()
}

#[test]
fn payload_hash_matches_every_vector() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/phase2/norms/n4-http-routes/vectors/prepare-v2-payload-hash.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["groups"][0]["cases"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let request = v2(&case["raw_input"]);
        let preimage = request.idempotency_preimage().unwrap();
        assert_eq!(preimage, case["input"], "{name}");
        assert_eq!(request.payload_hash().unwrap(), case["sha256"], "{name}");
        // What the idempotency store computes from the preimage.
        assert_eq!(fingerprint(&preimage).unwrap(), case["sha256"], "{name}");
    }
}

#[test]
fn absent_version_and_integer_one_are_the_same_v1_request() {
    let omitted = json!({"request_key": "rk-1", "goal": "g"});
    let explicit = json!({"protocol_version": 1, "request_key": "rk-1", "goal": "g"});
    let PrepareDispatch::V1(a) = dispatch(&omitted).unwrap() else {
        panic!("v1")
    };
    let PrepareDispatch::V1(b) = dispatch(&explicit).unwrap() else {
        panic!("v1")
    };
    assert_eq!(a, b);
    assert_eq!(a, omitted);
    let parsed: evo_core::Prepare = serde_json::from_value(b).unwrap();
    assert_eq!(parsed.request_key, "rk-1");
}

#[test]
fn other_versions_are_refused() {
    for raw in [
        "\"1\"", "1.0", "null", "3", "2.0", "0", "-1", "\"2\"", "true",
    ] {
        let body = format!(r#"{{"protocol_version":{raw},"request_key":"k","goal":"g"}}"#);
        let refusal = dispatch_prepare(body.as_bytes()).expect_err(raw);
        assert_eq!(refusal.code(), "unsupported_protocol_version", "{raw}");
    }
}

#[test]
fn integer_two_parses_with_defaults() {
    let request = v2(&with_memory());
    assert!(request.capabilities.is_empty());
    assert_eq!(request.memory.unwrap().mode, RecallMode::Relevance);
    let mut v = with_memory();
    v["memory"]["mode"] = json!("recent");
    assert_eq!(v2(&v).memory.unwrap().mode, RecallMode::Recent);
    let mut v = base();
    v["host_model"] = Value::Null;
    assert_eq!(v2(&v).host_model, None);
}

#[test]
fn unknown_keys_nulls_and_missing_keys_are_refused() {
    let mut cases = Vec::new();
    let mut v = base();
    v["actor"] = json!("admin");
    cases.push(v);
    let mut v = with_memory();
    v["memory"]["limit"] = json!(1);
    cases.push(v);
    for key in ["capabilities", "session_id", "memory"] {
        let mut v = base();
        v[key] = Value::Null;
        cases.push(v);
    }
    for key in ["snapshot_id", "mode"] {
        let mut v = with_memory();
        v["memory"][key] = Value::Null;
        cases.push(v);
    }
    for key in ["request_key", "goal"] {
        let mut v = base();
        v.as_object_mut().unwrap().remove(key);
        cases.push(v);
    }
    let mut v = with_memory();
    v["memory"].as_object_mut().unwrap().remove("scope_chain");
    cases.push(v);
    let mut v = base();
    v["goal"] = json!(7);
    cases.push(v);
    for case in cases {
        assert_eq!(code(&case), "invalid_prepare_payload", "{case}");
    }
}

#[test]
fn duplicate_keys_and_non_objects_are_refused() {
    for body in [
        r#"{"protocol_version":2,"protocol_version":1,"request_key":"k","goal":"g"}"#,
        r#"{"protocol_version":2,"request_key":"k","goal":"g","goal":"h"}"#,
        r#"{"request_key":"k","goal":"g","goal":"h"}"#,
        r#"{"protocol_version":2,"request_key":"k","goal":"g","memory":{"bank_id":"a","bank_id":"b","bank_epoch_id":"e","scope_chain":["s"]}}"#,
        r#"[]"#,
        r#"{"request_key":"k","goal":"g"} {}"#,
        "not json",
    ] {
        let refusal = dispatch_prepare(body.as_bytes()).expect_err(body);
        assert_eq!(refusal, PrepareRefusal::InvalidPayload, "{body}");
    }
}

#[test]
fn session_scopes_cannot_be_named() {
    for scope in ["sess:abc", "@session"] {
        let mut v = with_memory();
        v["memory"]["scope_chain"] = json!(["repo:demo", scope]);
        assert_eq!(code(&v), "reserved_scope_prefix", "{scope}");
    }
    let mut v = with_memory();
    v["memory"]["scope_chain"] = json!(["@sessions", "user:sess:x"]);
    v2(&v);
}

#[test]
fn semantic_limits_hold_on_both_sides() {
    let mode_and_ids: &[(&[&str], Value)] = &[
        (&["memory", "mode"], json!("newest")),
        (&["memory", "scope_chain"], json!([])),
        (&["memory", "scope_chain"], json!(vec!["s"; 9])),
        (&["memory", "scope_chain"], json!(["a\nb"])),
        (&["memory", "scope_chain"], json!(["s".repeat(129)])),
        (&["memory", "bank_id"], json!("")),
        (&["memory", "bank_epoch_id"], json!("e".repeat(129))),
        (&["memory", "snapshot_id"], json!("snap_x")),
        (&["request_key"], json!("a b")),
        (&["goal"], json!("   ")),
        (&["goal"], json!("g".repeat(4097))),
        (&["capabilities"], json!(vec!["c"; 33])),
        (&["capabilities"], json!(["a b"])),
        (&["session_id"], json!("s".repeat(129))),
        (&["host_model"], json!("")),
        (&["host_model"], json!("m".repeat(129))),
    ];
    for (path, value) in mode_and_ids {
        let mut v = with_memory();
        let mut slot = &mut v;
        for key in *path {
            slot = &mut slot[*key];
        }
        *slot = value.clone();
        assert_eq!(code(&v), "invalid_input", "{path:?} {value}");
    }
    let mut v = with_memory();
    v["goal"] = json!("g".repeat(4096));
    v["capabilities"] = json!(vec!["c"; 32]);
    v["session_id"] = json!("s".repeat(128));
    v["host_model"] = json!("m".repeat(128));
    v["memory"]["scope_chain"] = json!(vec!["s".repeat(128); 8]);
    v["memory"]["snapshot_id"] = json!(format!("snap_{}", "a".repeat(32)));
    let mut request = v2(&v);
    request.validate().unwrap();
    request.memory.as_mut().unwrap().scope_chain = vec!["sess:x".into()];
    assert_eq!(request.validate(), Err(PrepareRefusal::ReservedScopePrefix));
}

#[test]
fn request_digest_binds_base_and_memory_text() {
    let base = "a".repeat(64);
    let memory = "b".repeat(64);
    let with = request_digest_v2(&base, Some(&memory)).unwrap();
    let without = request_digest_v2(&base, None).unwrap();
    assert_ne!(with, without);
    assert_ne!(
        with,
        request_digest_v2(&base, Some(&"c".repeat(64))).unwrap()
    );
    assert_ne!(without, request_digest_v2(&memory, None).unwrap());
    let jcs = format!(
        r#"{{"base":"{base}","memory_context_sha256":null,"schema":"rsia.request_digest.v2"}}"#
    );
    assert_eq!(without, evo_core::hash(jcs.as_bytes()));
    assert!(request_digest_v2("abc", None).is_err());
    assert!(request_digest_v2(&base, Some(&"B".repeat(64))).is_err());
}

fn response() -> PrepareV2Response {
    PrepareV2Response {
        protocol_version: 2,
        run: Run {
            id: "run-1".into(),
            owner: "agent".into(),
            goal: "g".into(),
            snapshot_id: "s".into(),
            improver_version: "v".into(),
            capabilities: vec![],
            status: "prepared".into(),
            source: "x".into(),
            created_at: 0,
            host_class: None,
            ingress: None,
            host_registration: None,
            session_id: None,
            host_model: None,
            eval_arm_sha256: None,
        },
        skills: vec![],
        limitations: vec![],
        memory_context: Some(MemoryContext {
            text: "t".into(),
            sha256: "d".repeat(64),
            bytes: 1,
        }),
        receipt: Some(RecallReceipt {
            receipt_id: "rcpt_1".into(),
            snapshot_id: None,
            bank_id: BANK.into(),
            bank_epoch_id: EPOCH.into(),
            read_watermark_seq: 0,
            ns_revoke_seq: 0,
            policy_digest: "e".repeat(64),
            offered_ids: vec!["rec_1".into()],
            delivered_ids: vec!["rec_1".into()],
            attached_status: AttachedStatus::NotClaimed,
        }),
        notices: None,
        request_digest: canonical_fingerprint(&"x").unwrap(),
        replayed: false,
    }
}

#[test]
fn response_wire_keeps_nulls_and_is_closed() {
    let mut r = response();
    r.memory_context = None;
    r.receipt = None;
    r.validate().unwrap();
    let wire = serde_json::to_value(&r).unwrap();
    assert!(wire.as_object().unwrap().contains_key("memory_context"));
    assert!(wire.as_object().unwrap().contains_key("receipt"));
    assert!(!wire.as_object().unwrap().contains_key("notices"));
    serde_json::from_value::<PrepareV2Response>(wire.clone()).unwrap();
    for key in ["memory_context", "receipt"] {
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<PrepareV2Response>(missing).is_err());
    }
    let mut unknown = wire;
    unknown["extra"] = json!(1);
    assert!(serde_json::from_value::<PrepareV2Response>(unknown).is_err());
    let full = serde_json::to_value(response()).unwrap();
    assert_eq!(full["receipt"]["attached_status"], "not_claimed");
    assert!(full["receipt"]["snapshot_id"].is_null());
    let mut missing = full;
    missing["receipt"]
        .as_object_mut()
        .unwrap()
        .remove("snapshot_id");
    assert!(serde_json::from_value::<PrepareV2Response>(missing).is_err());
}

#[test]
fn response_invariants_are_checked() {
    response().validate().unwrap();
    let mut no_policy = response();
    no_policy.memory_context = None;
    let receipt = no_policy.receipt.as_mut().unwrap();
    receipt.policy_digest = "none".into();
    receipt.offered_ids.clear();
    receipt.delivered_ids.clear();
    no_policy.validate().unwrap();

    let breakers: &[fn(&mut PrepareV2Response)] = &[
        |r| r.protocol_version = 1,
        |r| r.request_digest = "x".into(),
        |r| r.receipt = None,
        |r| r.memory_context = None,
        |r| r.memory_context.as_mut().unwrap().sha256 = "x".into(),
        |r| r.receipt.as_mut().unwrap().delivered_ids.clear(),
        |r| r.receipt.as_mut().unwrap().offered_ids.clear(),
        |r| r.receipt.as_mut().unwrap().offered_ids = vec!["r".into(); 51],
        |r| {
            let receipt = r.receipt.as_mut().unwrap();
            receipt.offered_ids = vec!["r".into(); 6];
            receipt.delivered_ids = vec!["r".into(); 6];
        },
        |r| r.receipt.as_mut().unwrap().policy_digest = "none".into(),
        |r| r.receipt.as_mut().unwrap().policy_digest = "E".repeat(64),
    ];
    for (index, breaker) in breakers.iter().enumerate() {
        let mut r = response();
        breaker(&mut r);
        assert!(r.validate().is_err(), "breaker {index}");
    }
}
