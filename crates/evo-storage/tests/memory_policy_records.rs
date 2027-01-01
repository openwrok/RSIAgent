//! The memory policy enablement records (plan2:AM-51).
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{Context, Error, Role};
use evo_storage::Store;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::policy::{
    BenefitEvidence, NewPolicyEnablement, PolicyAction, PolicyApprovalPresence, enablement_id,
};
use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/policy-enablement.json");

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

fn enable(pointer: &str, key: &str) -> NewPolicyEnablement {
    NewPolicyEnablement {
        pointer: pointer.into(),
        request_key: key.into(),
        action: PolicyAction::Enable,
        policy: MemoryPolicyV1::shipped_default(),
        report_sha256: None,
        benefit_evidence: BenefitEvidence::None,
        unverified_host_class: false,
        approval_presence: PolicyApprovalPresence::Unenforced,
    }
}

async fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("policy.sqlite3"))
        .await
        .unwrap();
    (dir, store)
}

#[test]
fn ids_follow_the_vectors() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut cases = 0;
    for case in vectors["enablement_id"].as_array().unwrap() {
        let input = &case["input"];
        let id = enablement_id(
            input["pointer"].as_str().unwrap(),
            input["request_key"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(id, case["id"].as_str().unwrap());
        cases += 1;
    }
    assert_eq!(cases, 2);
}

#[tokio::test]
async fn the_largest_seq_is_in_force_per_pointer_and_namespace() {
    let (_dir, store) = open().await;
    let mut session = store.write_session().await.unwrap();
    let ctx = admin("a");
    let pointer = "p:generic:http";
    assert!(
        session
            .latest_memory_policy_enablement(&ctx, pointer)
            .await
            .unwrap()
            .is_none()
    );
    // Eleven records, so a text order of `seq` would answer 9 instead of 11.
    for index in 1..=11 {
        let written = session
            .append_memory_policy_enablement(&ctx, enable(pointer, &format!("k{index}")))
            .await
            .unwrap();
        assert_eq!(written.seq, index);
    }
    let other = session
        .append_memory_policy_enablement(&ctx, enable("q:generic:http", "k1"))
        .await
        .unwrap();
    assert_eq!(other.seq, 1);
    let held = session
        .latest_memory_policy_enablement(&ctx, pointer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.seq, 11);
    assert!(
        session
            .latest_memory_policy_enablement(&admin("b"), pointer)
            .await
            .unwrap()
            .is_none()
    );
    // A reused identity never overwrites.
    assert!(matches!(
        session
            .append_memory_policy_enablement(&ctx, enable(pointer, "k1"))
            .await,
        Err(MemoryError::Store(Error::Conflict(_)))
    ));
}

#[tokio::test]
async fn an_unsound_record_is_an_error_and_not_an_absent_one() {
    let (_dir, store) = open().await;
    let mut session = store.write_session().await.unwrap();
    let ctx = admin("a");
    let pointer = "p:generic:http";
    let written = session
        .append_memory_policy_enablement(&ctx, enable(pointer, "k1"))
        .await
        .unwrap();
    let sound = serde_json::to_value(&written).unwrap();
    let mut unknown_key = sound.clone();
    unknown_key["extra"] = json!(1);
    let mut missing_report = sound.clone();
    missing_report
        .as_object_mut()
        .unwrap()
        .remove("report_sha256");
    let mut wrong_digest = sound.clone();
    wrong_digest["policy_digest"] = json!("0".repeat(64));
    for bad in [unknown_key, missing_report, wrong_digest] {
        session
            .put(&ctx, "artifact", &written.id, "admin", &bad)
            .await
            .unwrap();
        assert!(
            session
                .latest_memory_policy_enablement(&ctx, pointer)
                .await
                .is_err(),
            "{bad}"
        );
    }
    session
        .put(&ctx, "artifact", &written.id, "admin", &sound)
        .await
        .unwrap();
    assert_eq!(
        session
            .latest_memory_policy_enablement(&ctx, pointer)
            .await
            .unwrap(),
        Some(written)
    );
}
