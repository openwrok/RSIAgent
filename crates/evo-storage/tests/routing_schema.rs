//! The model routing tables against the checked-in structure snapshot, their
//! registered occurrence-time columns, and the append-only rule
//! (plan2:AM-38, plan2:H2-01).
use evo_storage::occurrence::{OCCURRENCE_TIME_COLUMNS, OccurrencePath};
use serde_json::{Value, json};
use sqlx::{Connection, Row, SqliteConnection};
use std::path::{Path, PathBuf};

const SNAPSHOT: &str = include_str!("snapshots/model_routing_schema.json");

const TABLES: [(&str, &str); 3] = [
    ("model_routing_bindings", "bound_at_ms"),
    ("model_routing_policies", "created_at_ms"),
    ("model_service_registrations", "registered_at_ms"),
];

async fn migrated() -> SqliteConnection {
    let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations")
        .run(&mut connection)
        .await
        .unwrap();
    connection
}

async fn describe(connection: &mut SqliteConnection, table: &str) -> Value {
    let sql: String =
        sqlx::query_scalar("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?")
            .bind(table)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    let columns: Vec<Value> = sqlx::query(
        "SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden
         FROM pragma_table_xinfo(?) ORDER BY cid",
    )
    .bind(table)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .into_iter()
    .map(|r| {
        json!([
            r.get::<i64, _>(0),
            r.get::<String, _>(1),
            r.get::<String, _>(2),
            r.get::<i64, _>(3),
            r.get::<Option<String>, _>(4),
            r.get::<i64, _>(5),
            r.get::<i64, _>(6),
        ])
    })
    .collect();
    let mut indexes = Vec::new();
    for index in
        sqlx::query("SELECT name,\"unique\",origin,partial FROM pragma_index_list(?) ORDER BY name")
            .bind(table)
            .fetch_all(&mut *connection)
            .await
            .unwrap()
    {
        let name: String = index.get(0);
        let keys: Vec<Value> = sqlx::query(
            "SELECT seqno,name,\"desc\",coll FROM pragma_index_xinfo(?) WHERE \"key\"=1
             ORDER BY seqno",
        )
        .bind(&name)
        .fetch_all(&mut *connection)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            json!([
                r.get::<i64, _>(0),
                r.get::<String, _>(1),
                r.get::<i64, _>(2),
                r.get::<String, _>(3),
            ])
        })
        .collect();
        indexes.push(json!({
            "name": name,
            "unique": index.get::<i64, _>(1),
            "origin": index.get::<String, _>(2),
            "partial": index.get::<i64, _>(3),
            "keys": keys,
        }));
    }
    let foreign_keys: Vec<Value> = sqlx::query(
        "SELECT id,seq,\"table\",\"from\",\"to\",on_update,on_delete,\"match\"
         FROM pragma_foreign_key_list(?) ORDER BY id,seq",
    )
    .bind(table)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .into_iter()
    .map(|r| {
        json!([
            r.get::<i64, _>(0),
            r.get::<i64, _>(1),
            r.get::<String, _>(2),
            r.get::<String, _>(3),
            r.get::<String, _>(4),
            r.get::<String, _>(5),
            r.get::<String, _>(6),
            r.get::<String, _>(7),
        ])
    })
    .collect();
    json!({"sql": sql, "columns": columns, "indexes": indexes, "foreign_keys": foreign_keys})
}

#[tokio::test]
async fn the_routing_tables_match_the_snapshot() {
    let expected: Value = serde_json::from_str(SNAPSHOT).unwrap();
    let mut connection = migrated().await;
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema
         WHERE type='table' AND substr(name,1,6)='model_' ORDER BY name",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    assert_eq!(found, TABLES.map(|(table, _)| table));
    assert_eq!(expected.as_object().unwrap().len(), TABLES.len());
    for (table, _) in TABLES {
        assert_eq!(
            describe(&mut connection, table).await,
            expected[table],
            "{table}"
        );
    }
    let extras: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema
         WHERE type IN ('trigger','view') AND instr(sql,'model_rout')+instr(sql,'model_serv')>0",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    assert!(extras.is_empty(), "{extras:?}");
}

#[test]
fn every_routing_time_column_is_registered() {
    assert_eq!(OCCURRENCE_TIME_COLUMNS.len(), 40);
    for (table, column) in TABLES {
        let registered: Vec<&str> = OCCURRENCE_TIME_COLUMNS
            .iter()
            .filter(|entry| entry.table == table)
            .map(|entry| match entry.path {
                OccurrencePath::Column(name) => name,
                OccurrencePath::Json { column, .. } => column,
            })
            .collect();
        assert_eq!(registered, [column], "{table}");
    }
}

/// The statements in `source` that would change or remove a routing row.
fn mutations(source: &str) -> Vec<String> {
    // Rejoin Rust string continuations, then ignore case and layout.
    let joined = source.replace("\\\n", " ").to_lowercase();
    let text = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut found = Vec::new();
    for (table, _) in TABLES {
        for (at, _) in text.match_indices(table) {
            let before = text[..at].trim_end_matches(['"', '\\', '`', '[', ' ']);
            let before = before.strip_suffix("main.").unwrap_or(before).trim_end();
            let changes = [
                "update",
                "update or replace",
                "update or ignore",
                "update or abort",
                "update or rollback",
                "update or fail",
                "delete from",
                "replace into",
            ]
            .iter()
            .any(|verb| before.ends_with(verb));
            let statement = text[at..].split([';', '"']).next().unwrap_or_default();
            let upsert = before.ends_with("into") && statement.contains("do update");
            if changes || upsert {
                found.push(format!(
                    "{} {table}",
                    &before[before.len().saturating_sub(20)..]
                ));
            }
        }
    }
    found
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs" || e == "sql") {
            found.push(path);
        }
    }
}

#[test]
fn no_shipped_statement_updates_or_deletes_a_routing_row() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for group in ["crates", "apps"] {
        for package in std::fs::read_dir(root.join(group)).unwrap() {
            let package = package.unwrap().path();
            for part in ["src", "migrations"] {
                if package.join(part).is_dir() {
                    sources(&package.join(part), &mut files);
                }
            }
        }
    }
    assert!(files.iter().any(|f| f.ends_with("evo-storage/src/lib.rs")));
    assert!(
        files
            .iter()
            .any(|f| f.extension().is_some_and(|e| e == "sql"))
    );
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            mutations(&source),
            Vec::<String>::new(),
            "{}",
            file.display()
        );
    }
}

#[test]
fn the_append_only_scan_recognizes_each_form() {
    for (table, _) in TABLES {
        for statement in [
            format!("UPDATE {table} SET namespace=?"),
            format!("update or replace {table} set namespace=?"),
            format!("DELETE\n   FROM {table} WHERE namespace=?"),
            format!("DELETE FROM \\\n {table}"),
            format!("DELETE FROM main.\"{table}\""),
            format!("INSERT OR REPLACE INTO {table}(namespace) VALUES(?)"),
            format!("REPLACE INTO {table}(namespace) VALUES(?)"),
            format!(
                "INSERT INTO {table}(namespace) VALUES(?) ON CONFLICT DO UPDATE SET namespace=?"
            ),
        ] {
            assert_eq!(mutations(&statement).len(), 1, "{statement}");
        }
        for statement in [
            format!("INSERT INTO {table}(namespace) VALUES(?)"),
            format!("SELECT namespace FROM {table}"),
            format!("\"INSERT INTO {table} VALUES(?)\"; \"... ON CONFLICT DO UPDATE\""),
            format!("REFERENCES {table}(namespace) ON DELETE RESTRICT"),
        ] {
            assert!(mutations(&statement).is_empty(), "{statement}");
        }
    }
}
