//! Default-build verification that the master extraction kill-switch keeps
//! `extract_if_enabled` closed with zero work and zero writes even when a
//! caller passes `extraction_enabled = true` (plan2:D-39, plan2:A1-07).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role};
use evo_engine::memory_extract::candidates::{
    EXTRACTION_RULES_FINAL, extract_if_enabled, work_done,
};
use evo_engine::memory_extract::prepare::{DiffInput, TraceEvent};
use evo_storage::Store;
use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
use serde_json::{Value, json};
use tempfile::tempdir;

fn event(mut value: Value) -> TraceEvent {
    let object = value.as_object_mut().unwrap();
    for key in [
        "role",
        "tool_class",
        "call_id",
        "command",
        "path",
        "outcome",
        "exit_code",
        "content",
    ] {
        object.entry(key).or_insert(Value::Null);
    }
    serde_json::from_value(value).unwrap()
}

fn failing_exec() -> Vec<TraceEvent> {
    vec![
        event(json!({
            "event_index": 10,
            "kind": "tool_call",
            "tool_class": "exec",
            "call_id": "c1",
            "command": "cargo test",
        })),
        event(json!({
            "event_index": 11,
            "kind": "tool_result",
            "tool_class": "exec",
            "call_id": "c1",
            "outcome": "error",
            "exit_code": 101,
            "content": "error[E0308]: mismatched types",
        })),
    ]
}

#[tokio::test]
async fn extraction_killswitch_refuses_both_false_and_true_with_zero_work_and_zero_writes() {
    const { assert!(!EXTRACTION_RULES_FINAL) };
    assert!(ExtractionPermit::acquire().is_none());

    let dir = tempdir().unwrap();
    let store = Store::open(&dir.path().join("killswitch.sqlite3"))
        .await
        .unwrap();
    let admin = Context::new("ns-killswitch", "admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "bank-killswitch-1".into(),
                repo_id: "repo-1".into(),
                bank_label: "default".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    let bank = session.memory_bank(&admin, &created.bank_id).await.unwrap();
    assert!(!bank.extraction_enabled);
    session.commit().await.unwrap();

    let trace = failing_exec();
    let diff_text = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-a\n+b\n";
    let diff = Some(DiffInput {
        diff: diff_text,
        exact_replayable: true,
    });

    for enabled in [false, true] {
        for (events, patch) in [(&trace[..], diff), (&trace[..], None), (&[][..], None)] {
            let before = work_done();
            let err = extract_if_enabled(enabled, events, patch).unwrap_err();
            assert_eq!(work_done() - before, 0, "enabled={enabled} did work");
            assert!(
                matches!(err, Error::Conflict(ref code) if code == "extraction_disabled"),
                "enabled={enabled}: expected extraction_disabled, got {err:?}"
            );
        }
    }

    let mut session = store.session().await.unwrap();
    let bank_after = session.memory_bank(&admin, &created.bank_id).await.unwrap();
    assert_eq!(
        (
            bank_after.current_seq,
            bank_after.record_count,
            bank_after.active_count,
            bank_after.session_active_count,
            bank_after.extraction_enabled,
        ),
        (0, 0, 0, 0, false)
    );
    session.commit().await.unwrap();
    store.close().await;
}
