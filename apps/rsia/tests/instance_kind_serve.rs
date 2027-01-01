//! The instance kind of a data directory is fixed by its first start
//! (plan2:D-36, plan2:H2-12, plan2:A1-10).
#![cfg(unix)]

use evo_core::{Context, Role};
use evo_storage::Store;
use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
use evo_storage::sqlx::{self, Connection};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;

const EVALUATION: &[&str] = &["--instance-kind", "ephemeral_eval"];
const PERSISTENT: &[&str] = &["--instance-kind", "persistent_dev"];

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "rsia-instance-kind-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

enum Start {
    /// It listened; it was then killed.
    Served,
    Refused(Option<i32>, String),
}

/// Run `rsia serve` until it listens or exits.
fn serve(database: &Path, extra: &[&str]) -> Start {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .env_clear()
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(database)
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let (sender, receiver) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let mut line = String::new();
        while stderr.read_line(&mut line).unwrap() > 0 {
            if line.starts_with("rsia http listening on ") {
                let _ = sender.send(());
            }
            text.push_str(&line);
            line.clear();
        }
        let _ = stderr.read_to_string(&mut text);
        text
    });
    // An error means the process closed its stderr without listening.
    let listened = receiver.recv_timeout(Duration::from_secs(120));
    if listened != Err(mpsc::RecvTimeoutError::Disconnected) {
        child.kill().unwrap();
    }
    let status = child.wait().unwrap();
    let stderr = reader.join().unwrap();
    match listened {
        Ok(()) => Start::Served,
        Err(mpsc::RecvTimeoutError::Disconnected) => Start::Refused(status.code(), stderr),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("neither listened nor exited: {stderr}"),
    }
}

fn assert_serves(database: &Path, extra: &[&str]) {
    if let Start::Refused(code, stderr) = serve(database, extra) {
        panic!("{extra:?} exited with {code:?}: {stderr}");
    }
}

fn assert_refuses(database: &Path, extra: &[&str], code: &str) {
    match serve(database, extra) {
        Start::Served => panic!("{extra:?} must not listen"),
        Start::Refused(status, stderr) => {
            assert_eq!(status, Some(2), "{stderr}");
            assert!(stderr.lines().any(|line| line == code), "{stderr}");
        }
    }
}

/// Every row of every table, as SQL literals.
async fn rows(database: &Path) -> Vec<String> {
    let mut connection = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(database),
    )
    .await
    .unwrap();
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
            .fetch_all(&mut connection)
            .await
            .unwrap();
    let mut rows = Vec::new();
    for table in tables {
        let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
            .bind(&table)
            .fetch_all(&mut connection)
            .await
            .unwrap();
        let list = columns
            .iter()
            .map(|column| format!("quote(\"{column}\")"))
            .collect::<Vec<_>>()
            .join("||','||");
        let found: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {list} FROM \"{table}\" ORDER BY 1"
        )))
        .fetch_all(&mut connection)
        .await
        .unwrap();
        rows.extend(found.into_iter().map(|row| format!("{table}:{row}")));
    }
    connection.close().await.unwrap();
    rows
}

#[tokio::test]
async fn an_evaluation_directory_keeps_its_kind_across_starts() {
    let root = Scratch::new();
    let database = root.0.join("rsia.sqlite3");
    assert_serves(&database, EVALUATION);
    let first = rows(&database).await;
    assert_eq!(
        first
            .iter()
            .filter(|row| row.starts_with("objects:") && row.contains("rsia.instance_kind.v1"))
            .count(),
        1
    );
    for persistent in [PERSISTENT, &[]] {
        assert_refuses(&database, persistent, "instance_kind_mismatch");
        assert_eq!(rows(&database).await, first);
    }
    assert_serves(&database, EVALUATION);
}

#[tokio::test]
async fn a_database_without_the_record_never_becomes_an_evaluation_instance() {
    let root = Scratch::new();
    // The state a first evaluation start leaves when it is killed between the
    // creation of the database and its record.
    let interrupted = root.0.join("interrupted.sqlite3");
    Store::open(&interrupted).await.unwrap().close().await;
    let persistent = root.0.join("persistent.sqlite3");
    assert_serves(&persistent, &[]);
    for database in [interrupted, persistent] {
        let before = rows(&database).await;
        assert_refuses(&database, EVALUATION, "instance_kind_mismatch");
        assert_eq!(rows(&database).await, before);
        assert_serves(&database, &[]);
    }
}

#[tokio::test]
async fn a_bank_with_another_data_use_refuses_the_start() {
    let root = Scratch::new();
    for (name, kind, data_use, first, start) in [
        (
            "persistent",
            InstanceKind::EphemeralEval,
            DataUse::EphemeralEval,
            None,
            PERSISTENT,
        ),
        (
            "evaluation",
            InstanceKind::PersistentDev,
            DataUse::Development,
            Some(EVALUATION),
            EVALUATION,
        ),
    ] {
        let database = root.0.join(name);
        if let Some(first) = first {
            assert_serves(&database, first);
        }
        let store = Store::open(&database).await.unwrap();
        // Another namespace: the check covers the whole instance.
        let admin = Context::new("elsewhere", "service-admin", Role::Admin).unwrap();
        let mut session = store.write_session().await.unwrap();
        session
            .create_memory_bank(
                &admin,
                kind,
                &CreateBankRequest {
                    request_key: "bank-create".into(),
                    repo_id: "repo-1".into(),
                    bank_label: "main".into(),
                    data_use,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;
        let before = rows(&database).await;
        assert_refuses(&database, start, "data_use_instance_mismatch");
        assert_eq!(rows(&database).await, before);
    }
}
