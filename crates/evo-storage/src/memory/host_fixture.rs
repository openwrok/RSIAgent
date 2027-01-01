//! Test fixture of the host memory operations: one bank and seeded runs.
use super::banks::{CreateBankRequest, DataUse, InstanceKind};
use super::error::MemoryError;
use crate::Store;
use evo_core::{Context, Role};
use serde_json::{Value, json};
use sqlx::Row;

pub(super) struct Env {
    _dir: tempfile::TempDir,
    pub store: Store,
    pub host: Context,
    pub admin: Context,
    pub bank_id: String,
    pub epoch: String,
}

pub(super) fn refusal<T: std::fmt::Debug>(result: Result<T, MemoryError>) -> &'static str {
    match result {
        Err(MemoryError::Refused(refusal)) => refusal.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// Repeated here because the store-open check reads one file at a time.
#[cfg(test)]
impl Env {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
        let host = Context::new("n", "reference-host-gateway", Role::Host).unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let bank = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "create".into(),
                    repo_id: "repo".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        Self {
            _dir: dir,
            store,
            host,
            admin,
            bank_id: bank.bank_id,
            epoch: bank.bank_epoch_id,
        }
    }

    async fn put_artifact(&self, id: &str, body: Value, upstream: &str) {
        let mut session = self.store.session().await.unwrap();
        session
            .put(&self.admin, "artifact", id, "agent-a", &body)
            .await
            .unwrap();
        session
            .put_edge(&self.admin, "artifact", id, "artifact", upstream)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    pub async fn run(&self, id: &str, host_class: &str, session_id: Option<&str>) {
        let mut body = json!({"id": id, "owner": "agent-a", "goal": "g",
            "snapshot_id": "snapshot", "improver_version": "unavailable",
            "capabilities": [], "status": "prepared", "source": "trusted_host_snapshot",
            "created_at": 1, "host_class": host_class, "ingress": "http"});
        if let Some(session_id) = session_id {
            body["session_id"] = json!(session_id);
        }
        self.put_artifact(id, body, "snapshot").await;
    }

    pub async fn archived_run(&self, id: &str, host_class: &str) {
        let body = json!({"schema_version": "rsia.service_run_archive.v1", "id": id,
            "owner": "agent-a", "snapshot_id": "snapshot", "created_at": 1,
            "original_sha256": "a".repeat(64), "archived_at_ms": 2,
            "host_class": host_class, "ingress": "http", "session_id": "s1"});
        self.put_artifact(id, body, "snapshot").await;
    }

    pub async fn sql(&self, statement: &str) {
        let mut session = self.store.session().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&mut *session.tx)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    pub async fn text(&self, query: &str) -> String {
        let mut session = self.store.session().await.unwrap();
        sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
            .fetch_one(&mut *session.tx)
            .await
            .unwrap()
    }

    pub async fn number(&self, query: &str) -> i64 {
        let mut session = self.store.session().await.unwrap();
        sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
            .fetch_one(&mut *session.tx)
            .await
            .unwrap()
    }

    /// Every table a host memory operation may write, as text.
    pub async fn snapshot_of_tables(&self) -> Vec<String> {
        let mut session = self.store.session().await.unwrap();
        let mut dump = Vec::new();
        for query in [
            "SELECT json_array(bank_id,state,current_seq,record_count,active_count,session_active_count) FROM memory_banks ORDER BY 1",
            "SELECT json_array(record_id,state,ended_seq,content_sha256) FROM memory_records ORDER BY 1",
            "SELECT json_array(snapshot_id,expires_at_ms,renew_count) FROM memory_snapshots ORDER BY 1",
            "SELECT json_array(intent_id,commit_seq) FROM memory_promotions ORDER BY 1",
            "SELECT json_array(bank_id,commit_seq,op) FROM memory_diff_events ORDER BY 1",
            "SELECT json_array(COUNT(*)) FROM memory_token_postings",
            "SELECT json_array(kind,id,body) FROM objects ORDER BY kind,id",
            "SELECT json_array(COUNT(*)) FROM dependencies",
            "SELECT json_array(COUNT(*)) FROM audit",
        ] {
            let rows = sqlx::query(query)
                .fetch_all(&mut *session.tx)
                .await
                .unwrap();
            dump.extend(rows.iter().map(|row| row.get::<String, _>(0)));
        }
        dump
    }

    /// `count` snapshots of the bank, alive or long expired.
    pub async fn seed_snapshots(&self, count: u32, alive: bool) {
        let (bank, epoch) = (&self.bank_id, &self.epoch);
        let expires = if alive { 4_000_000_000_000i64 } else { 2 };
        let created = expires - 1;
        let digest = "a".repeat(64);
        self.sql(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count}) INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms) SELECT 'seed'||i,'{bank}','{epoch}','seed'||i,'[\"proj\"]',0,0,'{digest}','v',1,'{digest}','{digest}',{created},{expires} FROM n"
        ))
        .await;
    }
}
