//! Rules the draft memory schema carries by itself (plan2:AM-16, plan2:A1-10).
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use evo_storage::{PLAN2_MIGRATIONS_FROZEN, Store};

const DRAFTS: [&str; 2] = [
    include_str!("../migrations/0009_memory_substrate.sql"),
    include_str!("../migrations/0010_model_routing.sql"),
];

/// Two banks, one record in each, and one receipt in the first.
async fn receipt() -> (tempfile::TempDir, SqliteConnection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    drop(Store::open(&path).await.unwrap());
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for sql in [
        "PRAGMA foreign_keys=ON",
        "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
             created_at_ms,updated_at_ms)
         VALUES('one','a','repo','one','development','epoch',1,1),
               ('two','a','repo','two','development','epoch',1,1)",
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,
             narrative_summary,content_sha256,run_id,commit_seq,created_at_ms)
         SELECT 'record-'||bank_id,bank_id,'line',printf('%064d',0),'scope','working_fact','active',
             'text',printf('%064d',0),'run',1,1 FROM memory_banks",
        "INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,actor,actor_host_class,
             request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,
             ns_revoke_digest,policy_digest,offered_count,delivered_count,recorded_at_ms)
         VALUES('receipt','one','epoch','host','generic','key',printf('%064d',0),'run',1,0,'','',1,0,1)",
    ] {
        sqlx::query(sql).execute(&mut conn).await.unwrap();
    }
    (dir, conn)
}

async fn item(
    conn: &mut SqliteConnection,
    bank: &str,
    rank: i64,
    record: &str,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id)
         VALUES('receipt',?,'offered',?,?)",
    )
    .bind(bank)
    .bind(rank)
    .bind(record)
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// The key starts with the receipt and its bank, so the bank could differ
/// between two items of one rank. The reference to the receipt forbids it.
#[tokio::test]
async fn a_receipt_rank_cannot_be_used_again_under_another_bank() {
    let (_dir, mut conn) = receipt().await;
    item(&mut conn, "one", 1, "record-one").await.unwrap();
    let error = item(&mut conn, "two", 1, "record-two").await.unwrap_err();
    assert!(error.contains("FOREIGN KEY constraint failed"), "{error}");
}

#[tokio::test]
async fn a_receipt_has_one_item_for_a_rank_and_one_for_a_record() {
    let (_dir, mut conn) = receipt().await;
    sqlx::query(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,
             narrative_summary,content_sha256,run_id,commit_seq,created_at_ms)
         SELECT 'other',bank_id,'other line',printf('%064d',1),scope_id,kind,state,
             narrative_summary,content_sha256,run_id,2,created_at_ms
         FROM memory_records WHERE record_id='record-one'",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    item(&mut conn, "one", 1, "record-one").await.unwrap();
    for (rank, record, columns) in [
        (
            1,
            "other",
            ["receipt_id", "bank_id", "role", "rank"].as_slice(),
        ),
        (
            2,
            "record-one",
            ["receipt_id", "role", "record_id"].as_slice(),
        ),
    ] {
        let error = item(&mut conn, "one", rank, record).await.unwrap_err();
        let named: Vec<String> = columns
            .iter()
            .map(|column| format!("memory_recall_receipt_items.{column}"))
            .collect();
        assert!(
            error.contains(&format!("UNIQUE constraint failed: {}", named.join(", "))),
            "{error}"
        );
    }
    item(&mut conn, "one", 2, "other").await.unwrap();
}

/// Deleting a receipt looks its items up by receipt and bank. The bank alone
/// would walk every item the bank ever stored.
#[tokio::test]
async fn items_of_a_receipt_are_found_by_the_receipt() {
    let (_dir, mut conn) = receipt().await;
    let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN SELECT 1 FROM memory_recall_receipt_items WHERE receipt_id=? AND bank_id=?",
    )
    .bind("receipt")
    .bind("one")
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(plan.len(), 1, "{plan:?}");
    assert!(
        plan[0].3.contains("(receipt_id=? AND bank_id=?)"),
        "{plan:?}"
    );
}

/// The words a draft uses for work that is still open. A note may run over
/// several lines, so the comments are read as one text.
fn open_notes(sql: &str) -> Vec<&'static str> {
    let comments: Vec<&str> = sql
        .lines()
        .filter_map(|line| line.split_once("--"))
        .flat_map(|(_, note)| note.split_whitespace())
        .collect();
    let text = comments.join(" ").to_lowercase();
    ["not frozen", "before the migration is"]
        .into_iter()
        .filter(|words| text.contains(words))
        .collect()
}

#[test]
fn a_frozen_schema_has_no_open_notes() {
    assert_eq!(
        open_notes("CREATE TABLE a(b);\n-- Draft, not frozen.").len(),
        1
    );
    assert_eq!(
        open_notes("-- x must be added before\n--  the migration is frozen.").len(),
        1
    );
    for sql in DRAFTS {
        let notes = open_notes(sql);
        if PLAN2_MIGRATIONS_FROZEN {
            assert!(notes.is_empty(), "frozen with open notes: {notes:?}");
        } else {
            assert!(!notes.is_empty(), "a draft says that it is one");
        }
    }
}

/// All eleven tables defined in the memory substrate migration (plan2:AM-07,
/// plan2:A1-13).
const MEMORY_TABLES: [&str; 11] = [
    "memory_banks",
    "memory_records",
    "memory_diff_events",
    "memory_promotions",
    "memory_snapshots",
    "memory_recall_receipts",
    "memory_recall_receipt_items",
    "memory_token_postings",
    "memory_ingests",
    "code_threads",
    "code_rounds",
];

/// Seven memory substrate tables that must never have shipped `DELETE`,
/// `REPLACE`, `TRUNCATE`, or `DROP TABLE` statements.
const NON_DELETABLE_MEMORY_TABLES: [&str; 7] = [
    "memory_banks",
    "memory_records",
    "memory_diff_events",
    "memory_promotions",
    "memory_ingests",
    "code_threads",
    "code_rounds",
];

/// Three memory substrate tables physically deleted only by `memory.cleanup.run`
/// inside `crates/evo-storage/src/memory/cleanup.rs`.
const CLEANUP_ONLY_MEMORY_TABLES: [&str; 3] = [
    "memory_snapshots",
    "memory_recall_receipts",
    "memory_recall_receipt_items",
];

const POSTINGS_TABLE: &str = "memory_token_postings";

const POSTINGS_DELETE_FILES: [&str; 3] = [
    "crates/evo-storage/src/memory/cleanup.rs",
    "crates/evo-storage/src/memory/revoke.rs",
    "crates/evo-storage/src/memory/scrub.rs",
];

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Strips `//` and nested `/* */` comments from Rust source while keeping
/// string literals intact so embedded SQL literals remain inspectable.
fn strip_rust_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if matches!(bytes[i], b'r' | b'b' | b'c') {
            let mut j = i + 1;
            if matches!(bytes[i], b'b' | b'c') {
                if j < bytes.len() && bytes[j] == b'r' {
                    j += 1;
                } else {
                    j = usize::MAX;
                }
            }
            if j != usize::MAX {
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let close_marker = format!("\"{}", "#".repeat(hashes));
                    if let Some(rel_end) = source[j + 1..].find(&close_marker) {
                        let end = j + 1 + rel_end + close_marker.len();
                        out.push_str(&source[i..end]);
                        i = end;
                        continue;
                    }
                }
            }
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&source[start..i]);
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Blanks `#[cfg(test)] mod ... { ... }` blocks in rustfmt-formatted Rust code.
fn strip_cfg_test_modules(source: &str) -> String {
    let mut lines: Vec<String> = source.lines().map(ToOwned::to_owned).collect();
    let mut idx = 0;
    while idx < lines.len() {
        if lines[idx].trim() == "#[cfg(test)]" {
            let mut next = idx + 1;
            while next < lines.len() && lines[next].trim().starts_with("#[") {
                next += 1;
            }
            if next < lines.len() {
                let trimmed = lines[next].trim();
                let is_mod_block = (trimmed.starts_with("mod ")
                    || trimmed.starts_with("pub mod ")
                    || trimmed.starts_with("pub(crate) mod "))
                    && trimmed.ends_with('{');
                if is_mod_block {
                    let indent = &lines[next][..lines[next].len() - lines[next].trim_start().len()];
                    let closing = format!("{indent}}}");
                    if let Some(end) = ((next + 1)..lines.len()).find(|&n| lines[n] == closing) {
                        for line in &mut lines[idx..=end] {
                            line.clear();
                        }
                        idx = end + 1;
                        continue;
                    }
                }
            }
        }
        idx += 1;
    }
    lines.join("\n")
}

/// Strips SQL `--` line comments and `/* */` block comments.
fn strip_sql_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Finds destructive SQL verbs (`DELETE FROM`, `REPLACE INTO`,
/// `INSERT OR REPLACE INTO`, `TRUNCATE`, `DROP TABLE`) targeting any of the
/// eleven memory substrate tables. Returns `(table, verb, snippet)` matches.
fn find_memory_table_deletions(source: &str, is_sql: bool) -> Vec<(String, &'static str, String)> {
    let cleaned = if is_sql {
        strip_sql_comments(source)
    } else {
        strip_rust_comments(&strip_cfg_test_modules(source))
    };
    let joined = cleaned.replace("\\\n", " ").to_ascii_lowercase();
    let text = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    for table in MEMORY_TABLES {
        for (at, _) in text.match_indices(table) {
            let left_ok = at == 0 || !is_ident_char(bytes[at - 1]);
            let right = at + table.len();
            let right_ok = right == bytes.len() || !is_ident_char(bytes[right]);
            if !left_ok || !right_ok {
                continue;
            }
            let before = text[..at].trim_end_matches(['"', '\'', '\\', '`', '[', ' ']);
            let before = before.strip_suffix("main.").unwrap_or(before).trim_end();
            let before = before
                .strip_suffix("if exists")
                .unwrap_or(before)
                .trim_end();
            let verb = if before.ends_with("delete from") {
                Some("delete from")
            } else if before.ends_with("insert or replace into") {
                Some("insert or replace into")
            } else if before.ends_with("replace into") {
                Some("replace into")
            } else if before.ends_with("truncate table") || before.ends_with("truncate") {
                Some("truncate")
            } else if before.ends_with("drop table") {
                Some("drop table")
            } else {
                None
            };
            if let Some(verb) = verb {
                let start = before.len().saturating_sub(28);
                found.push((
                    table.to_owned(),
                    verb,
                    format!("{} {table}", &before[start..]),
                ));
            }
        }
    }
    found
}

fn collect_shipped_sources(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_shipped_sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs" || e == "sql") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            found.push(path);
        }
    }
}

#[test]
fn memory_tables_have_no_unapproved_delete_or_replace_statements() {
    use std::collections::{BTreeMap, BTreeSet};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for group in ["crates", "apps"] {
        for package in std::fs::read_dir(root.join(group)).unwrap() {
            let package = package.unwrap().path();
            for part in ["src", "migrations"] {
                if package.join(part).is_dir() {
                    collect_shipped_sources(&package.join(part), &mut files);
                }
            }
        }
    }
    files.sort();
    assert!(files.iter().any(|f| f.ends_with("memory/cleanup.rs")));
    assert!(
        files
            .iter()
            .any(|f| f.extension().is_some_and(|e| e == "sql"))
    );

    let mut observed: BTreeMap<(String, String), usize> = BTreeMap::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let is_sql = file.extension().is_some_and(|e| e == "sql");
        let source = std::fs::read_to_string(&file).unwrap();
        for (table, verb, snippet) in find_memory_table_deletions(&source, is_sql) {
            assert_eq!(
                verb, "delete from",
                "{rel}: forbidden destructive SQL verb `{verb}` on `{table}` ({snippet})"
            );
            assert!(
                !NON_DELETABLE_MEMORY_TABLES.contains(&table.as_str()),
                "{rel}: forbidden DELETE on non-deletable memory table `{table}` ({snippet})"
            );
            if CLEANUP_ONLY_MEMORY_TABLES.contains(&table.as_str()) {
                assert_eq!(
                    rel, "crates/evo-storage/src/memory/cleanup.rs",
                    "{rel}: DELETE on `{table}` is only permitted in memory/cleanup.rs ({snippet})"
                );
            } else if table == POSTINGS_TABLE {
                assert!(
                    POSTINGS_DELETE_FILES.contains(&rel.as_str()),
                    "{rel}: DELETE on `{table}` is only permitted in postings upkeep files ({snippet})"
                );
            } else {
                panic!("{rel}: unexpected table match `{table}` ({snippet})");
            }
            *observed.entry((rel.clone(), table)).or_insert(0) += 1;
        }
    }

    // Exact inventory of the permitted memory substrate DELETE sites.
    let mut expected: BTreeMap<(String, String), usize> = BTreeMap::new();
    for table in CLEANUP_ONLY_MEMORY_TABLES {
        expected.insert(
            (
                "crates/evo-storage/src/memory/cleanup.rs".into(),
                table.into(),
            ),
            1,
        );
    }
    for file in POSTINGS_DELETE_FILES {
        expected.insert((file.into(), POSTINGS_TABLE.into()), 1);
    }
    assert_eq!(observed, expected);

    let mut covered = BTreeSet::new();
    for t in NON_DELETABLE_MEMORY_TABLES {
        assert!(covered.insert(t));
    }
    for t in CLEANUP_ONLY_MEMORY_TABLES {
        assert!(covered.insert(t));
    }
    assert!(covered.insert(POSTINGS_TABLE));
    assert_eq!(covered.len(), MEMORY_TABLES.len());
}

#[test]
fn memory_table_delete_recognizer_catches_direct_cte_and_replace_forms() {
    for table in MEMORY_TABLES {
        for bad in [
            format!("DELETE FROM {table} WHERE bank_id=?"),
            format!("WITH doomed AS (SELECT 1) DELETE\n  FROM {table} WHERE bank_id=?"),
            format!("DELETE FROM main.\"{table}\" WHERE bank_id=?"),
            format!("DELETE FROM \\\n {table}"),
            format!("REPLACE INTO {table}(bank_id) VALUES(?)"),
            format!("INSERT OR REPLACE INTO {table}(bank_id) VALUES(?)"),
            format!("TRUNCATE TABLE {table}"),
            format!("DROP TABLE IF EXISTS {table}"),
        ] {
            let hits = find_memory_table_deletions(&bad, false);
            assert_eq!(hits.len(), 1, "expected 1 hit for `{bad}`, got {hits:?}");
            assert_eq!(hits[0].0, table);
        }

        for ok in [
            format!("INSERT INTO {table}(bank_id) VALUES(?)"),
            format!("SELECT 1 FROM {table} WHERE bank_id=?"),
            format!("REFERENCES {table}(bank_id) ON DELETE RESTRICT"),
            format!("// DELETE FROM {table}"),
            format!("/* DELETE FROM {table} */"),
        ] {
            let hits = find_memory_table_deletions(&ok, false);
            assert!(hits.is_empty(), "false positive on `{ok}`: {hits:?}");
        }
    }

    assert!(find_memory_table_deletions("-- DELETE FROM memory_records\n", true).is_empty());
    assert_eq!(
        find_memory_table_deletions("DELETE FROM memory_records;", true).len(),
        1
    );
}
