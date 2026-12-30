//! The occurrence-time register, entry by entry (plan2:A1-02, plan2:RV-48,
//! plan2:RV-50).

use evo_storage::occurrence::{
    OCCURRENCE_TIME_COLUMNS,
    OccurrenceFormat::{self, SqliteUtcText, UnixSeconds},
    OccurrencePath, OccurrenceSelector, OccurrenceTimeColumn, occurrence_floor_millis,
};
use evo_storage::{MANAGEMENT_JOB_V2_SCHEMA, Store};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{ConnectOptions, Connection, Row};
use std::path::{Path, PathBuf};

/// Far after any test run; not a whole second.
const FUTURE_MILLIS: i64 = 4_000_000_000_123;
const FUTURE_SECONDS: i64 = 4_000_000_000;

/// Table, then the column or `column$.path`, then the schema of an object body;
/// the kind of that object; the format; whether it may be null.
const BEFORE_0009: [(&str, Option<&str>, OccurrenceFormat, bool); 21] = [
    ("_sqlx_migrations installed_on", None, SqliteUtcText, false),
    ("audit payload$.timestamp", None, UnixSeconds, false),
    ("root_budgets created_at", None, UnixSeconds, false),
    ("root_budgets stop_committed_at", None, UnixSeconds, true),
    (
        "root_budget_dispatch_groups created_at",
        None,
        UnixSeconds,
        false,
    ),
    (
        "root_budget_dispatch_groups stop_committed_at",
        None,
        UnixSeconds,
        true,
    ),
    ("root_budget_calls created_at", None, UnixSeconds, false),
    ("root_budget_calls dispatched_at", None, UnixSeconds, true),
    ("root_budget_calls finalized_at", None, UnixSeconds, true),
    (
        "root_budget_calls execution_closed_at",
        None,
        UnixSeconds,
        true,
    ),
    ("root_budget_events event_at", None, UnixSeconds, false),
    (
        "root_budget_events details$.sealed_at",
        None,
        UnixSeconds,
        true,
    ),
    ("revoke_cleanup_jobs created_at", None, UnixSeconds, false),
    ("revoke_cleanup_jobs updated_at", None, UnixSeconds, false),
    ("revoke_cleanup_events event_at", None, UnixSeconds, false),
    (
        "root_budget_stage_plan_bindings created_at",
        None,
        UnixSeconds,
        false,
    ),
    (
        "root_budget_stage_plan_controls created_at",
        None,
        UnixSeconds,
        false,
    ),
    (
        "root_budget_stage_plan_calls created_at",
        None,
        UnixSeconds,
        false,
    ),
    (
        "objects body$.created_at rsia.revoke_tombstone.v1",
        Some("tombstone"),
        UnixSeconds,
        false,
    ),
    (
        "objects body$.created_at rsia.management_job.v1",
        Some("job"),
        UnixSeconds,
        false,
    ),
    (
        "objects body$.created_at rsia.management_job.v2",
        Some("job"),
        UnixSeconds,
        false,
    ),
];

/// The twelve millisecond columns of migration 0009.
const COLUMNS_0009: [(&str, &str); 12] = [
    ("memory_banks", "created_at_ms"),
    ("memory_banks", "updated_at_ms"),
    ("memory_records", "created_at_ms"),
    ("memory_diff_events", "occurred_at_ms"),
    ("memory_snapshots", "created_at_ms"),
    ("memory_promotions", "created_at_ms"),
    ("memory_ingests", "recorded_at_ms"),
    ("code_threads", "created_at_ms"),
    ("code_rounds", "recorded_at_ms"),
    ("memory_recall_receipts", "recorded_at_ms"),
    ("view_candidate_index", "created_at_ms"),
    ("view_report_index", "created_at_ms"),
];
/// The thirteenth entry that came with 0009: an object body, in seconds.
const FINISHED_AT: &str = "objects body$.finished_at rsia.management_job.v2";

/// The three millisecond columns of migration 0010.
const COLUMNS_0010: [(&str, &str); 3] = [
    ("model_routing_policies", "created_at_ms"),
    ("model_routing_bindings", "bound_at_ms"),
    ("model_service_registrations", "registered_at_ms"),
];

fn key(entry: &OccurrenceTimeColumn) -> String {
    let at = match entry.path {
        OccurrencePath::Column(name) => name.to_owned(),
        OccurrencePath::Json { column, path } => format!("{column}{path}"),
    };
    match entry.selector {
        OccurrenceSelector::Row => format!("{} {at}", entry.table),
        OccurrenceSelector::Kind { schema, .. } => format!("{} {at} {schema}", entry.table),
    }
}

fn entry(wanted: &str) -> &'static OccurrenceTimeColumn {
    let found: Vec<_> = OCCURRENCE_TIME_COLUMNS
        .iter()
        .filter(|entry| key(entry) == wanted)
        .collect();
    assert_eq!(found.len(), 1, "{wanted}");
    found[0]
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Production source as scripts/check_record_formats.py reads it: no test files
/// and no inline test modules.
fn production_source(directory: &Path, text: &mut String) {
    for item in std::fs::read_dir(directory).unwrap() {
        let path = item.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if path.is_dir() {
            production_source(&path, text);
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            let mut lines = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
                .into_iter();
            while let Some(line) = lines.next() {
                if line.trim() != "#[cfg(test)]" {
                    text.push_str(&line);
                    text.push('\n');
                    continue;
                }
                let Some(next) = lines.find(|next| !next.trim().starts_with("#[")) else {
                    break;
                };
                if next.trim_end().ends_with('{') && next.contains("mod ") {
                    let closing = format!("{}}}", &next[..next.len() - next.trim_start().len()]);
                    lines.find(|end| *end == closing);
                } else {
                    text.push_str(&next);
                    text.push('\n');
                }
            }
        }
    }
}

/// Schemas of the stored formats in the source that declare an occurrence time.
fn declared_body_formats() -> Vec<String> {
    let mut source = String::new();
    for root in ["crates", "apps"] {
        for package in std::fs::read_dir(repo().join(root)).unwrap() {
            let src = package.unwrap().path().join("src");
            if src.is_dir() {
                production_source(&src, &mut source);
            }
        }
    }
    for item in std::fs::read_dir(repo().join("scripts")).unwrap() {
        let path = item.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.ends_with(".py") && !name.starts_with("test_") && name != "check_record_formats.py"
        {
            source.push_str(&std::fs::read_to_string(path).unwrap());
        }
    }
    let register = std::fs::read_to_string(repo().join("governance/record-formats.toml")).unwrap();
    let value = |section: &str, key: &str| {
        section.lines().find_map(|line| {
            let rest = line.strip_prefix(key)?.strip_prefix(" = ")?;
            Some(rest.trim_matches('"').to_owned())
        })
    };
    register
        .split("\n[[")
        .filter(|section| section.starts_with("format]]"))
        .filter(|section| value(section, "class").as_deref() == Some("stored"))
        .filter(|section| !section.contains("[format.named_only]"))
        .filter(|section| value(section, "occurrence_time").unwrap() != "none")
        .map(|section| value(section, "schema").unwrap())
        .filter(|schema| {
            ['"', '\'']
                .iter()
                .any(|quote| source.contains(&format!("{quote}{schema}{quote}")))
        })
        .collect()
}

#[test]
fn the_register_is_exactly_these_entries_plus_one_per_declared_body_format() {
    let formats = declared_body_formats();
    let mut expected: Vec<String> = BEFORE_0009.map(|(name, ..)| name.to_owned()).to_vec();
    expected.extend(
        COLUMNS_0009
            .iter()
            .chain(&COLUMNS_0010)
            .map(|(table, column)| format!("{table} {column}")),
    );
    expected.push(FINISHED_AT.to_owned());
    assert_eq!(expected.len(), 37);
    expected.sort();

    let (of_formats, mut others): (Vec<&OccurrenceTimeColumn>, Vec<_>) = OCCURRENCE_TIME_COLUMNS.iter().partition(
        |entry| matches!(entry.selector, OccurrenceSelector::Kind { schema, .. } if formats.iter().any(|f| f == schema)),
    );
    let mut named: Vec<String> = of_formats
        .iter()
        .map(|entry| match entry.selector {
            OccurrenceSelector::Kind { schema, .. } => schema.to_owned(),
            OccurrenceSelector::Row => unreachable!(),
        })
        .collect();
    named.sort();
    let mut declared = formats.clone();
    declared.sort();
    assert_eq!(named, declared);
    let mut actual: Vec<String> = others.drain(..).map(key).collect();
    actual.sort();
    assert_eq!(actual, expected);
}

#[test]
fn the_earlier_entries_have_their_kind_format_and_nullability() {
    for (name, kind, format, nullable) in BEFORE_0009 {
        let entry = entry(name);
        let selected = match entry.selector {
            OccurrenceSelector::Row => None,
            OccurrenceSelector::Kind { kind, .. } => Some(kind),
        };
        assert_eq!(selected, kind, "{name}");
        assert_eq!(
            std::mem::discriminant(&entry.format),
            std::mem::discriminant(&format),
            "{name}"
        );
        assert_eq!(entry.nullable, nullable, "{name}");
    }
}

#[test]
fn the_0009_and_0010_entries_have_their_format_and_nullability() {
    for (table, column) in COLUMNS_0009.iter().chain(&COLUMNS_0010) {
        let entry = entry(&format!("{table} {column}"));
        assert!(
            matches!(entry.format, OccurrenceFormat::UnixMillis),
            "{table}.{column}"
        );
        assert!(!entry.nullable, "{table}.{column}");
    }
    let finished = entry(FINISHED_AT);
    assert!(matches!(finished.format, OccurrenceFormat::UnixSeconds));
    assert!(finished.nullable);
    assert!(matches!(
        finished.selector,
        OccurrenceSelector::Kind {
            kind: "job",
            schema: MANAGEMENT_JOB_V2_SCHEMA
        }
    ));
}

/// A migrated database, opened with constraints off so one column can be set alone.
async fn migrated(dir: &Path) -> SqliteConnection {
    let path = dir.join("rsia.sqlite3");
    Store::open(&path).await.unwrap().close().await;
    SqliteConnectOptions::new()
        .filename(path)
        .foreign_keys(false)
        .pragma("ignore_check_constraints", "ON")
        .connect()
        .await
        .unwrap()
}

async fn floor(conn: &mut SqliteConnection) -> i64 {
    occurrence_floor_millis(conn).await.unwrap().unwrap()
}

/// The floor with one row in `table` holding `value` in `column`; the row is
/// rolled back.
async fn floor_with_row(conn: &mut SqliteConnection, table: &str, column: &str, value: i64) -> i64 {
    let mut tx = conn.begin().await.unwrap();
    let required = sqlx::query(
        "SELECT name, type FROM pragma_table_info(?) WHERE (\"notnull\" OR pk) AND name<>?",
    )
    .bind(table)
    .bind(column)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let mut names = vec![column.to_owned()];
    let mut values = vec![value.to_string()];
    for row in required {
        names.push(row.get("name"));
        let integer = row.get::<String, _>("type") == "INTEGER";
        values.push(if integer { "1" } else { "'x'" }.to_owned());
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {table}({}) VALUES({})",
        names.join(","),
        values.join(",")
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    floor(&mut tx).await
}

#[tokio::test]
async fn each_millisecond_column_moves_the_floor_and_a_seconds_value_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let mut conn = migrated(dir.path()).await;
    let base = floor(&mut conn).await;
    assert!(base < FUTURE_MILLIS);

    for (table, column) in COLUMNS_0009.iter().chain(&COLUMNS_0010) {
        let moved = floor_with_row(&mut conn, table, column, FUTURE_MILLIS).await;
        assert_eq!(moved, FUTURE_MILLIS, "{table}.{column}");
        // The same kind of instant in seconds reads as early 1970, so the
        // floor misses it.
        let wrong = floor_with_row(&mut conn, table, column, FUTURE_SECONDS).await;
        assert_eq!(wrong, base, "{table}.{column}");
        assert_ne!(wrong, FUTURE_SECONDS * 1000, "{table}.{column}");
    }
}

#[tokio::test]
async fn management_job_v2_finished_at_is_seconds_and_may_be_null() {
    let dir = tempfile::tempdir().unwrap();
    let mut conn = migrated(dir.path()).await;
    let base = floor(&mut conn).await;
    let cases = [
        (
            format!(",\"finished_at\":{FUTURE_SECONDS}"),
            FUTURE_SECONDS * 1000,
        ),
        (",\"finished_at\":null".to_owned(), base),
        (String::new(), base),
    ];
    for (field, expected) in cases {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns','job','mj','admin',?)",
        )
        .bind(format!(
            "{{\"schema_version\":\"{MANAGEMENT_JOB_V2_SCHEMA}\",\"created_at\":1{field}}}"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(floor(&mut tx).await, expected, "{field}");
    }
}

#[tokio::test]
async fn snapshot_expiry_and_recall_receipt_items_are_not_occurrence_times() {
    assert!(OCCURRENCE_TIME_COLUMNS.iter().all(|entry| {
        entry.table != "memory_recall_receipt_items" && !key(entry).contains("expires_at_ms")
    }));
    let dir = tempfile::tempdir().unwrap();
    let mut conn = migrated(dir.path()).await;
    let base = floor(&mut conn).await;
    let moved = floor_with_row(
        &mut conn,
        "memory_snapshots",
        "expires_at_ms",
        FUTURE_MILLIS,
    )
    .await;
    assert_eq!(moved, base);
}
