//! Instance bounds of the memory records (plan2:A1-13).
use evo_core::capacity::MAX_MEMORY_POLICY_ENABLEMENTS;
use evo_core::memory_policy::MemoryPolicyV1;
use evo_core::{Context, Role};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::policy::{
    BenefitEvidence, NewPolicyEnablement, PolicyAction, PolicyApprovalPresence, PolicyEnablement,
    enablement_id,
};
use evo_storage::{Session, Store};

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

fn record(pointer: &str, key: &str, action: PolicyAction) -> NewPolicyEnablement {
    NewPolicyEnablement {
        pointer: pointer.into(),
        request_key: key.into(),
        action,
        policy: MemoryPolicyV1::shipped_default(),
        report_sha256: None,
        benefit_evidence: BenefitEvidence::None,
        unverified_host_class: false,
        approval_presence: PolicyApprovalPresence::Unenforced,
    }
}

async fn append(
    session: &mut Session,
    namespace: &str,
    pointer: &str,
    key: &str,
    action: PolicyAction,
) -> Result<PolicyEnablement, MemoryError> {
    session
        .append_memory_policy_enablement(&admin(namespace), record(pointer, key, action))
        .await
}

/// `count` enable records, spread over two namespaces: the bound is per instance.
async fn filled(count: u64) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("policy.sqlite3"))
        .await
        .unwrap();
    let mut session = store.write_session().await.unwrap();
    // One real record, then copies of it with their own identity: appending
    // each one would read all the earlier ones again.
    let first = append(
        &mut session,
        "a",
        "p0:generic:http",
        "k0",
        PolicyAction::Enable,
    )
    .await
    .unwrap();
    for index in 1..count {
        let ctx = admin(if index % 2 == 0 { "a" } else { "b" });
        let mut copy = first.clone();
        copy.pointer = format!("p{index}:generic:http");
        copy.id = enablement_id(&copy.pointer, "k").unwrap();
        session
            .put(&ctx, "artifact", &copy.id, ctx.actor(), &copy)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
    (dir, store)
}

#[tokio::test]
async fn policy_enablements_is_accepted_just_below_the_limit() {
    let (_dir, store) = filled(MAX_MEMORY_POLICY_ENABLEMENTS - 1).await;
    let mut session = store.write_session().await.unwrap();
    let written = append(
        &mut session,
        "a",
        "p0:generic:http",
        "last",
        PolicyAction::Enable,
    )
    .await
    .unwrap();
    assert_eq!(written.action, PolicyAction::Enable);
}

#[tokio::test]
async fn policy_enablements_is_refused_at_the_limit() {
    let (_dir, store) = filled(MAX_MEMORY_POLICY_ENABLEMENTS).await;
    let mut session = store.write_session().await.unwrap();
    let refused = append(
        &mut session,
        "a",
        "p0:generic:http",
        "over",
        PolicyAction::Enable,
    )
    .await
    .unwrap_err();
    let MemoryError::Refused(refusal) = refused else {
        panic!("{refused}");
    };
    assert_eq!(refusal.code, "memory_capacity_exceeded");
    assert_eq!(
        refusal.details.unwrap(),
        serde_json::json!({
            "limit_name": "policy_enablements", "used": 1000, "limit": 1000, "delta": 1
        })
    );
    let disabled = append(
        &mut session,
        "a",
        "p0:generic:http",
        "off",
        PolicyAction::Disable,
    )
    .await
    .unwrap();
    assert_eq!(disabled.action, PolicyAction::Disable);
}
