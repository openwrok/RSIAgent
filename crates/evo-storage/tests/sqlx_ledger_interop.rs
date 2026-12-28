#![forbid(unsafe_code)]
//! The migration ledger is a format shared with databases written by earlier
//! builds and with `scripts/restore_backup.py`.
//!
//! `fixtures/sqlx_0_8_6_ledger.sqlite3` was written by sqlx 0.8.6 from the
//! migrations `0001` to `0008`; only `installed_on` was then set to a fixed
//! past instant, so the clock floor never depends on when it was made.

use evo_storage::Store;
use sqlx::{ConnectOptions, Connection, sqlite::SqliteConnectOptions};
use std::path::{Path, PathBuf};

const FIXTURE: &[u8] = include_bytes!("fixtures/sqlx_0_8_6_ledger.sqlite3");
const NEWEST_IN_FIXTURE: i64 = 8;
const LEDGER_DDL: &str = "CREATE TABLE _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
)";

/// Every column of every row up to the fixture's newest, as SQL literals.
type Rows = Vec<(String, String, String, String, String, String)>;

fn private_database(directory: &Path, bytes: Option<&[u8]>) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = directory.join("rsia.db");
    if let Some(bytes) = bytes {
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    path
}

async fn ledger(path: &Path) -> (String, Rows) {
    let mut connection = SqliteConnectOptions::new()
        .filename(path)
        .connect()
        .await
        .unwrap();
    let ddl = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name='_sqlx_migrations'")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    let rows = sqlx::query_as(
        "SELECT quote(version),quote(description),quote(installed_on),quote(success),
                quote(checksum),quote(execution_time)
         FROM _sqlx_migrations WHERE version<=? ORDER BY version",
    )
    .bind(NEWEST_IN_FIXTURE)
    .fetch_all(&mut connection)
    .await
    .unwrap();
    connection.close().await.unwrap();
    (ddl, rows)
}

#[tokio::test]
async fn store_open_accepts_the_earlier_ledger_without_changing_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = private_database(directory.path(), Some(FIXTURE));
    let before = ledger(&path).await;
    assert_eq!(before.0, LEDGER_DDL);
    assert_eq!(before.1.len(), 7);

    // A checksum mismatch would refuse the open.
    Store::open(&path).await.unwrap().close().await;

    assert_eq!(ledger(&path).await, before);
}

#[tokio::test]
async fn a_new_database_records_the_same_ledger_format_and_checksums() {
    let earlier_directory = tempfile::tempdir().unwrap();
    let earlier = ledger(&private_database(earlier_directory.path(), Some(FIXTURE))).await;

    let directory = tempfile::tempdir().unwrap();
    let path = private_database(directory.path(), None);
    Store::open(&path).await.unwrap().close().await;
    let current = ledger(&path).await;

    assert_eq!(current.0, earlier.0);
    // installed_on and execution_time differ from one run to the next.
    let stable = |rows: &Rows| -> Vec<_> {
        rows.iter()
            .map(|row| (row.0.clone(), row.1.clone(), row.3.clone(), row.4.clone()))
            .collect()
    };
    assert_eq!(stable(&current.1), stable(&earlier.1));
}

#[tokio::test]
async fn store_open_refuses_an_earlier_ledger_with_another_checksum() {
    let directory = tempfile::tempdir().unwrap();
    let path = private_database(directory.path(), Some(FIXTURE));
    let mut connection = SqliteConnectOptions::new()
        .filename(&path)
        .connect()
        .await
        .unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=8")
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    let before = ledger(&path).await;

    assert!(Store::open(&path).await.is_err());
    assert_eq!(ledger(&path).await, before);
}
