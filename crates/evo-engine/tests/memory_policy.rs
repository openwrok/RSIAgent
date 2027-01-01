//! `memory.policy.enable` and `memory.policy.disable` through the dispatcher,
//! under the approval list compiled into the program (plan2:AM-51, plan2:D-93,
//! plan2:A2-24, plan2:A2-31). Approved policies are covered by the tests of the
//! command module, which can supply a list.
use evo_core::memory_policy::{DEFAULT_MEMORY_POLICY_SHA256, MemoryPolicyV1};
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandError, ManagementDispatcher, ManagementOutcome, command_refusal,
};
use evo_engine::host_certification::ApprovalPresence;
use evo_storage::Store;
use evo_storage::memory::policy::{
    BenefitEvidence, PolicyAction, PolicyApprovalPresence, PolicyEnablement,
};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::path::PathBuf;

const POINTER: &str = "proj:base:claude-code:mcp_bridge";
const ENABLE: &str = "memory.policy.enable";
const DISABLE: &str = "memory.policy.disable";

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    other: Context,
    dispatcher: ManagementDispatcher,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-policy.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("ns", "admin", Role::Admin).unwrap();
    let other = Context::new("ns", "second-admin", Role::Admin).unwrap();
    let evaluator = Context::new("ns", "evaluator", Role::Evaluator).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), other.clone(), evaluator])
            .unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
        admin,
        other,
        dispatcher,
    }
}

impl Fixture {
    async fn call(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> Result<Value, (u16, &'static str)> {
        match self.dispatcher.execute(ctx, operation, payload).await {
            Ok(ManagementOutcome::Command(value)) => Ok(value),
            Ok(ManagementOutcome::Job(_)) => panic!("a policy switch must not create a job"),
            Err(error) => {
                let refusal = command_refusal(operation, error).expect("a registered refusal");
                Err((refusal.status, refusal.code))
            }
        }
    }

    async fn counts(&self) -> [i64; 4] {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", self.path.display()))
            .await
            .unwrap();
        let mut counts = [0; 4];
        for (slot, sql) in counts.iter_mut().zip([
            "SELECT COUNT(*) FROM objects",
            "SELECT COUNT(*) FROM idempotency",
            "SELECT COUNT(*) FROM audit",
            "SELECT COUNT(*) FROM objects WHERE kind IN ('job','management_private_input')",
        ]) {
            *slot = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
        }
        counts
    }

    async fn in_force(&self, pointer: &str) -> PolicyEnablement {
        let mut session = self.store.session().await.unwrap();
        session
            .latest_memory_policy_enablement(&self.admin, pointer)
            .await
            .unwrap()
            .expect("an enablement record")
    }
}

fn unverified(key: &str) -> Value {
    json!({
        "request_key": key,
        "pointer": POINTER,
        "expected_policy_digest": DEFAULT_MEMORY_POLICY_SHA256,
        "unverified_benefit": true,
    })
}

fn disable(key: &str) -> Value {
    json!({"request_key": key, "pointer": POINTER, "reason": "stop"})
}

fn with(mut payload: Value, key: &str, value: Value) -> Value {
    payload[key] = value;
    payload
}

fn without(mut payload: Value, key: &str) -> Value {
    payload.as_object_mut().unwrap().remove(key);
    payload
}

#[tokio::test]
async fn the_unverified_form_enables_the_shipped_default_and_disable_ends_it() {
    let f = fixture().await;
    let before = f.counts().await;
    let first = f.call(&f.admin, ENABLE, unverified("e1")).await.unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["replayed"], false);
    assert_eq!(first.as_object().unwrap().len(), 3);

    let record = f.in_force(POINTER).await;
    assert_eq!(record.id, first["id"].as_str().unwrap());
    assert_eq!(record.action, PolicyAction::Enable);
    assert_eq!(record.policy, MemoryPolicyV1::shipped_default());
    assert_eq!(record.policy_digest, DEFAULT_MEMORY_POLICY_SHA256);
    assert_eq!(record.benefit_evidence, BenefitEvidence::None);
    assert_eq!(record.report_sha256, None);
    assert!(!record.unverified_host_class);
    assert_eq!(record.approval_presence, PolicyApprovalPresence::Unenforced);
    assert_eq!(record.actor, "admin");
    let after = f.counts().await;
    assert_eq!(
        after,
        [before[0] + 1, before[1] + 1, before[2] + 1, before[3]]
    );

    // The same key answers the first result and writes nothing.
    let again = f.call(&f.admin, ENABLE, unverified("e1")).await.unwrap();
    assert_eq!(again, with(first, "replayed", json!(true)));
    assert_eq!(f.counts().await, after);

    let off = f.call(&f.admin, DISABLE, disable("d1")).await.unwrap();
    assert_eq!(off["seq"], 2);
    assert_eq!(f.in_force(POINTER).await.action, PolicyAction::Disable);
    let after = f.counts().await;
    // A replay is decided before the state: nothing is enabled any more.
    let again = f.call(&f.admin, DISABLE, disable("d1")).await.unwrap();
    assert_eq!(again, with(off, "replayed", json!(true)));
    assert_eq!(
        f.call(&f.admin, DISABLE, disable("d2")).await,
        Err((409, "policy_not_enabled"))
    );
    assert_eq!(f.counts().await, after);

    // Enabling again is a new record; both stay.
    let third = f.call(&f.admin, ENABLE, unverified("e2")).await.unwrap();
    assert_eq!(third["seq"], 3);
}

#[tokio::test]
async fn disabling_a_pointer_never_enabled_is_refused_and_writes_nothing() {
    let f = fixture().await;
    let before = f.counts().await;
    assert_eq!(
        f.call(&f.admin, DISABLE, disable("d1")).await,
        Err((409, "policy_not_enabled"))
    );
    assert_eq!(f.counts().await, before);
}

#[tokio::test]
async fn both_unverified_marks_are_recorded() {
    let f = fixture().await;
    let payload = with(unverified("e1"), "unverified_host_class", json!(true));
    f.call(&f.admin, ENABLE, payload).await.unwrap();
    let record = f.in_force(POINTER).await;
    assert!(record.unverified_host_class);
    assert_eq!(record.benefit_evidence, BenefitEvidence::None);
}

#[tokio::test]
async fn approval_presence_is_the_value_the_server_holds() {
    let mut f = fixture().await;
    f.dispatcher = f
        .dispatcher
        .clone()
        .with_approval_presence(ApprovalPresence::Enforced);
    f.call(&f.admin, ENABLE, unverified("e1")).await.unwrap();
    assert_eq!(
        f.in_force(POINTER).await.approval_presence,
        PolicyApprovalPresence::Enforced
    );
}

#[tokio::test]
async fn other_digests_and_the_empty_list_are_refused_without_writes() {
    let f = fixture().await;
    let before = f.counts().await;
    let other = "0".repeat(64);
    assert_eq!(
        f.call(
            &f.admin,
            ENABLE,
            with(unverified("e1"), "expected_policy_digest", json!(other))
        )
        .await,
        Err((409, "policy_not_shipped_default"))
    );
    // With no released entry, even the default digest has no evidence.
    let evidence = with(
        without(unverified("e1"), "unverified_benefit"),
        "report_sha256",
        json!("a".repeat(64)),
    );
    assert_eq!(
        f.call(&f.admin, ENABLE, evidence).await,
        Err((409, "policy_report_mismatch"))
    );
    assert_eq!(f.counts().await, before);
    // Neither refusal is remembered under the key.
    f.call(&f.admin, ENABLE, unverified("e1")).await.unwrap();
}

#[tokio::test]
async fn malformed_requests_are_invalid_input_and_write_nothing() {
    let f = fixture().await;
    let before = f.counts().await;
    let base = unverified("e1");
    let report = json!("a".repeat(64));
    let mut enables = vec![
        without(base.clone(), "unverified_benefit"),
        with(base.clone(), "report_sha256", report.clone()),
        with(base.clone(), "unverified_benefit", json!(false)),
        with(base.clone(), "unverified_benefit", Value::Null),
        with(base.clone(), "unverified_host_class", json!(false)),
        with(base.clone(), "unverified_host_class", json!("true")),
        with(
            with(base.clone(), "report_sha256", report),
            "unverified_benefit",
            json!(false),
        ),
        with(base.clone(), "extra", json!(1)),
        with(base.clone(), "reason", json!("r")),
        with(base.clone(), "expected_policy_digest", json!("ABC")),
        without(base.clone(), "expected_policy_digest"),
        without(base.clone(), "request_key"),
        with(base.clone(), "request_key", json!("a b")),
        with(base.clone(), "request_key", json!("restore-scrub:r1")),
        json!(null),
    ];
    for pointer in [
        "base",
        "base:claude-code",
        "base:claude-code:stdio",
        "base:Claude:http",
        ":claude-code:http",
        "ba se:claude-code:http",
    ] {
        enables.push(with(base.clone(), "pointer", json!(pointer)));
    }
    for payload in enables {
        assert_eq!(
            f.call(&f.admin, ENABLE, payload.clone()).await,
            Err((400, "invalid_input")),
            "{payload}"
        );
    }
    for payload in [
        without(disable("d1"), "reason"),
        with(disable("d1"), "reason", json!("")),
        with(disable("d1"), "reason", json!("  ")),
        with(disable("d1"), "reason", json!("x".repeat(513))),
        with(disable("d1"), "reason", json!("a\u{0}b")),
        with(disable("d1"), "unverified_benefit", json!(true)),
        with(disable("d1"), "pointer", json!("base")),
        with(disable("d1"), "request_key", json!("restore-scrub:r1")),
    ] {
        assert_eq!(
            f.call(&f.admin, DISABLE, payload.clone()).await,
            Err((400, "invalid_input")),
            "{payload}"
        );
    }
    assert_eq!(f.counts().await, before);
    f.call(&f.admin, ENABLE, base).await.unwrap();
    f.call(
        &f.admin,
        DISABLE,
        with(disable("d1"), "reason", json!("x".repeat(512))),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_reused_request_key_conflicts_and_writes_nothing() {
    let f = fixture().await;
    f.call(&f.admin, ENABLE, unverified("e1")).await.unwrap();
    let before = f.counts().await;
    // Same actor with other content, another actor, and another operation
    // would all name the first record.
    for (ctx, operation, payload) in [
        (
            &f.admin,
            ENABLE,
            with(unverified("e1"), "unverified_host_class", json!(true)),
        ),
        (&f.other, ENABLE, unverified("e1")),
        (&f.admin, DISABLE, disable("e1")),
    ] {
        let error = f
            .dispatcher
            .execute(ctx, operation, payload)
            .await
            .unwrap_err();
        assert!(
            matches!(error, CommandError::Engine(Error::Conflict(_))),
            "{error:?}"
        );
    }
    assert_eq!(f.counts().await, before);
}
