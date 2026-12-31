//! One extracted memory record in an otherwise untouched store, made through the
//! public ingest path. Its run is the service run `memory-run`.
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use serde_json::json;

pub async fn memory_record(store: &Store, namespace: &str) -> String {
    let admin = Context::new(namespace, "admin", Role::Admin).unwrap();
    let host = Context::new(namespace, "host-1", Role::Host).unwrap();
    let mut session = store.session().await.unwrap();
    let bank = session
        .create_memory_bank(
            &admin,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "memory-bank".into(),
                repo_id: "repo".into(),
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
                request_key: "memory-on".into(),
                bank_id: bank.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    session
        .put(
            &admin,
            "artifact",
            "memory-run",
            "admin",
            &json!({"id": "memory-run", "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
                "improver_version": "unavailable", "capabilities": [], "status": "prepared",
                "source": "trusted_host_snapshot", "created_at": 1,
                "host_class": "claude", "ingress": "http"}),
        )
        .await
        .unwrap();
    session
        .put(
            &admin,
            "artifact",
            "snapshot",
            "admin",
            &json!({"id": "snapshot"}),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", "memory-run", "artifact", "snapshot")
        .await
        .unwrap();
    let response = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            &IngestInput {
                bank_id: bank.bank_id,
                bank_epoch_id: bank.bank_epoch_id,
                ingest_id: "memory-ingest".into(),
                run_id: "memory-run".into(),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: "a".repeat(64),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: Default::default(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: hash(b"signal"),
                    narrative_summary: "stored record text".into(),
                    own_details: None,
                }],
                code_round: None,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    response.records[0].record_id.clone()
}

pub async fn revoke_record(store: &Store, namespace: &str, id: &str) {
    let admin = Context::new(namespace, "admin", Role::Admin).unwrap();
    let source = TypedObjectRef {
        kind: "memory_record".into(),
        id: id.into(),
    };
    LifecycleStore::begin_revoke(&admin, store, source, "revoked", 7)
        .await
        .unwrap();
}
