//! The persistent instance kind of a data directory (plan2:D-36, plan2:A2-18).
//!
//! A database first created for `ephemeral_eval` carries exactly one
//! `rsia.instance_kind.v1` record. A database without that record is
//! `persistent_dev`. The kind never changes afterwards.
use evo_core::{Context, Role};
use evo_storage::{
    INSTANCE_KIND_RECORD_ID, INSTANCE_KIND_SCHEMA, Store, lifecycle::parse_strict_json,
    memory::banks::InstanceKind,
};
use serde::{Deserialize, Serialize};

/// The actor that also registers the host surfaces at startup.
const INSTANCE_KIND_OWNER: &str = "service-admin";
const EPHEMERAL_EVAL: &str = "ephemeral_eval";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceKindRecordV1 {
    schema_version: String,
    instance_kind: String,
    created_at_ms: i64,
}

#[derive(Debug)]
pub enum InstanceKindError {
    /// The startup argument and the stored record disagree, the record is not
    /// readable as exactly one valid record, or an existing database without a
    /// record was started as `ephemeral_eval`.
    Mismatch,
    /// A memory bank holds a `data_use` this instance kind does not allow.
    DataUseMismatch,
    /// The store could not be read or written.
    Store(evo_core::Error),
}

impl std::fmt::Display for InstanceKindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mismatch => f.write_str("instance_kind_mismatch"),
            Self::DataUseMismatch => f.write_str("data_use_instance_mismatch"),
            Self::Store(error) => write!(f, "instance kind check failed: {error}"),
        }
    }
}

impl std::error::Error for InstanceKindError {}

impl From<evo_core::Error> for InstanceKindError {
    fn from(error: evo_core::Error) -> Self {
        Self::Store(error)
    }
}

/// `None` means no record; `Some(false)` a record that cannot be trusted.
fn judge(records: &[(String, String)]) -> Option<bool> {
    match records {
        [] => None,
        [(id, body)] => Some(
            id == INSTANCE_KIND_RECORD_ID
                && parse_strict_json(body)
                    .ok()
                    .and_then(|value| serde_json::from_value::<InstanceKindRecordV1>(value).ok())
                    .is_some_and(|record| {
                        record.schema_version == INSTANCE_KIND_SCHEMA
                            && record.instance_kind == EPHEMERAL_EVAL
                    }),
        ),
        _ => Some(false),
    }
}

/// Whether the formal authority must treat this database as an evaluation
/// instance: any record at all, and also one that cannot be read
/// (plan2:D-56, plan2:D-113).
pub async fn forbids_formal(store: &Store) -> bool {
    let records = async {
        let mut session = store.session().await?;
        session.instance_kind_records_instance().await
    }
    .await;
    !matches!(records, Ok(records) if records.is_empty())
}

/// Check the requested kind against the stored one and, on the first start of
/// an evaluation instance, write its record. Runs right after the database is
/// opened and before any other write or listener. A refusal writes nothing.
///
/// `database_existed` says whether the database file was there before it was
/// opened; the caller holds the data-directory lock, so the answer is stable.
pub async fn establish_instance_kind(
    store: &Store,
    namespace: &str,
    requested: InstanceKind,
    database_existed: bool,
) -> Result<(), InstanceKindError> {
    let admin = Context::new(namespace, INSTANCE_KIND_OWNER, Role::Admin)?;
    let mut session = store.write_session().await?;
    let records = session.instance_kind_records_instance().await?;
    let write = match (judge(&records), requested) {
        (None, InstanceKind::PersistentDev) => false,
        (None, InstanceKind::EphemeralEval) if !database_existed => true,
        (Some(true), InstanceKind::EphemeralEval) => false,
        _ => return Err(InstanceKindError::Mismatch),
    };
    if session
        .banks_mismatching(requested)
        .await
        .map_err(|error| InstanceKindError::Store(evo_core::Error::Conflict(error.to_string())))?
    {
        return Err(InstanceKindError::DataUseMismatch);
    }
    if write {
        let record = InstanceKindRecordV1 {
            schema_version: INSTANCE_KIND_SCHEMA.into(),
            instance_kind: EPHEMERAL_EVAL.into(),
            created_at_ms: session.now_millis()?,
        };
        session.put_instance_kind_record(&admin, &record).await?;
        session
            .audit(&admin, "instance_kind.record", INSTANCE_KIND_RECORD_ID)
            .await?;
    }
    session.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use evo_storage::sqlx;

    const EPHEMERAL: InstanceKind = InstanceKind::EphemeralEval;
    const PERSISTENT: InstanceKind = InstanceKind::PersistentDev;

    async fn raw(path: &std::path::Path) -> sqlx::SqliteConnection {
        use sqlx::Connection;
        sqlx::SqliteConnection::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap()
    }

    async fn records(store: &Store) -> Vec<(String, String)> {
        let mut session = store.session().await.unwrap();
        session.instance_kind_records_instance().await.unwrap()
    }

    #[tokio::test]
    async fn an_evaluation_database_keeps_its_kind() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("db")).await.unwrap();
        assert!(!forbids_formal(&store).await);
        establish_instance_kind(&store, "default", EPHEMERAL, false)
            .await
            .unwrap();
        let first = records(&store).await;
        assert_eq!(first.len(), 1);
        assert!(forbids_formal(&store).await);
        // Restart, also under another namespace.
        establish_instance_kind(&store, "other", EPHEMERAL, true)
            .await
            .unwrap();
        assert!(matches!(
            establish_instance_kind(&store, "default", PERSISTENT, true).await,
            Err(InstanceKindError::Mismatch)
        ));
        assert_eq!(records(&store).await, first);
        store.close().await;
    }

    #[tokio::test]
    async fn an_existing_database_without_a_record_is_refused_unwritten() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("db")).await.unwrap();
        assert!(matches!(
            establish_instance_kind(&store, "default", EPHEMERAL, true).await,
            Err(InstanceKindError::Mismatch)
        ));
        assert!(records(&store).await.is_empty());
        establish_instance_kind(&store, "default", PERSISTENT, true)
            .await
            .unwrap();
        assert!(records(&store).await.is_empty());
        store.close().await;
    }

    /// Nothing but a clean read of no record lets the formal authority work.
    #[tokio::test]
    async fn a_strange_or_unreadable_record_forbids_formal_work() {
        for (id, body) in [
            (INSTANCE_KIND_RECORD_ID, r#"{"x":1}"#),
            (
                "elsewhere",
                r#"{"schema_version":"rsia.instance_kind.v1","instance_kind":"ephemeral_eval","created_at_ms":1}"#,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("db");
            let store = Store::open(&path).await.unwrap();
            assert!(!forbids_formal(&store).await);
            let mut raw = raw(&path).await;
            sqlx::query(
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact',?,'o',?)",
            )
            .bind(id)
            .bind(body)
            .execute(&mut raw)
            .await
            .unwrap();
            assert!(forbids_formal(&store).await, "{id}");
            for kind in [EPHEMERAL, PERSISTENT] {
                let started = establish_instance_kind(&store, "default", kind, true).await;
                assert!(
                    matches!(started, Err(InstanceKindError::Mismatch)),
                    "{id}: {started:?}"
                );
            }
            store.close().await;
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("db");
        let store = Store::open(&path).await.unwrap();
        let mut raw = raw(&path).await;
        sqlx::query("ALTER TABLE objects RENAME TO objects_away")
            .execute(&mut raw)
            .await
            .unwrap();
        assert!(forbids_formal(&store).await);
        store.close().await;
    }

    /// The fixed id and the record format cannot be taken by another write.
    #[tokio::test]
    async fn no_other_write_takes_the_reserved_record() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("db")).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.write_session().await.unwrap();
        for (id, body) in [
            (INSTANCE_KIND_RECORD_ID, serde_json::json!({"x": 1})),
            (
                "elsewhere",
                serde_json::json!({"schema_version": INSTANCE_KIND_SCHEMA}),
            ),
        ] {
            assert!(matches!(
                session.put(&admin, "artifact", id, "admin", &body).await,
                Err(evo_core::Error::Invalid(_))
            ));
        }
        session
            .put(
                &admin,
                "artifact",
                "elsewhere",
                "admin",
                &serde_json::json!({"x": 1}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(records(&store).await.is_empty());
        store.close().await;
    }

    #[test]
    fn only_one_exact_record_is_trusted() {
        let row = |body: &str| (INSTANCE_KIND_RECORD_ID.to_owned(), body.to_owned());
        let good = r#"{"schema_version":"rsia.instance_kind.v1","instance_kind":"ephemeral_eval","created_at_ms":1}"#;
        assert_eq!(judge(&[]), None);
        assert_eq!(judge(&[row(good)]), Some(true));
        assert_eq!(judge(&[row(good), row(good)]), Some(false));
        for bad in [
            good.replace("ephemeral_eval", "persistent_dev"),
            good.replace('}', ",\"x\":1}"),
            good.replace('}', ",\"created_at_ms\":2}"),
            "{".to_owned(),
        ] {
            assert_eq!(judge(&[row(&bad)]), Some(false), "{bad}");
        }
    }
}
