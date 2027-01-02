//! Rules the draft memory schema carries by itself (plan2:AM-16, plan2:A1-10).
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use evo_storage::{PLAN2_MIGRATIONS_FROZEN, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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

/// Expected Phase-2 table list matching `memory_tables_are_deleted_from_only_on_the_three_paths`
/// (`plan2:AM-07`, `plan2:A1-13`). The live inventory is derived from `CREATE TABLE`
/// statements in `DRAFTS`, never hand-maintained as the source of truth.
const EXPECTED_PHASE2_TABLES: [&str; 16] = [
    "memory_banks",
    "memory_records",
    "memory_diff_events",
    "memory_token_postings",
    "memory_snapshots",
    "memory_promotions",
    "memory_ingests",
    "code_threads",
    "code_rounds",
    "memory_recall_receipts",
    "memory_recall_receipt_items",
    "view_candidate_index",
    "view_report_index",
    "model_routing_policies",
    "model_routing_bindings",
    "model_service_registrations",
];

/// One reviewed, non-destructive hit allowed by the raw full-text scan.
/// Any hit outside this list fails, and any unused entry in this list fails.
#[derive(Clone, Copy, Debug)]
struct AllowedHit {
    file: &'static str,
    line: &'static str,
    reason: &'static str,
}

/// Exhaustive allowlist of all matching lines across shipped `.rs`, non-test `.py`,
/// and `.sql` files (`plan2:AM-07`, `plan2:A1-13`). Prefer over-reporting; never miss.
const ALLOWED_DESTRUCTIVE_HITS: &[AllowedHit] = &[
    AllowedHit {
        file: "crates/evo-bridge/src/capture/buffer.rs",
        line: "    opts.read(true).write(true).create(true).truncate(false);",
        reason: "std::fs::OpenOptions::truncate(false) when opening local capture spool file",
    },
    AllowedHit {
        file: "crates/evo-bridge/src/capture/buffer.rs",
        line: "        events.truncate(MAX_EVENTS_PER_BATCH);",
        reason: "Vec::truncate bounding in-memory event batch size",
    },
    AllowedHit {
        file: "crates/evo-bridge/src/capture/trusted_trace.rs",
        line: "    opts.read(true).write(true).create(true).truncate(false);",
        reason: "std::fs::OpenOptions::truncate(false) when opening local trusted trace file",
    },
    AllowedHit {
        file: "crates/evo-core/src/strategy.rs",
        line: "/// exactly this many (they truncate at two), so a stagnation window above it",
        reason: "Doc comment explaining strategy history cap",
    },
    AllowedHit {
        file: "crates/evo-core/src/strategy.rs",
        line: "    matching.truncate(HISTORY_MAX_MATCHES);",
        reason: "Vec::truncate bounding in-memory history matches",
    },
    AllowedHit {
        file: "crates/evo-engine/src/data_directory_lock.rs",
        line: "        options.create(true).read(true).write(true).truncate(false);",
        reason: "std::fs::OpenOptions::truncate(false) when acquiring data directory lock file",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views.rs",
        line: "        text.truncate(end);",
        reason: "String::truncate clamping view response text",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views/candidate_diff.rs",
        line: "        // flip false -> true). Item 0 must remain untruncated while items 1 and 2 truncate.",
        reason: "Unit test comment about diff size clamping",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views/candidates.rs",
        line: r#"            .expect("oversized diff must truncate cleanly");"#,
        reason: "Unit test assertion message for oversized diff truncation",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views/jobs_budget.rs",
        line: "        // Two oversized items (>446 KiB each): each must truncate to <=446 KiB",
        reason: "Unit test comment about budget view response size clamping",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views/releases.rs",
        line: "        scanned.truncate(MAX_REMAINING_SCAN_ROWS);",
        reason: "Vec::truncate bounding release scan rows in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/dispatch/views/releases.rs",
        line: "            bad_items.truncate(slots_left);",
        reason: "Vec::truncate bounding reported invalid items in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/formal_authority.rs",
        line: r#"c.execute(f"INSERT OR REPLACE INTO objects ({','.join(cols)}) VALUES ({placeholders})", vals)"#,
        reason: "Inline test helper fixture operating only on Phase-1 objects table",
    },
    AllowedHit {
        file: "crates/evo-engine/src/import.rs",
        line: "                ev.content.truncate(trunc_len);",
        reason: "String::truncate clamping imported event content in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/memory_extract/admit.rs",
        line: "    details.truncate(cut(&details, FIX_DETAILS_MAX_BYTES).len());",
        reason: "String::truncate clamping extracted fix details in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/memory_extract/admit.rs",
        line: "    details.truncate(cut(&details, PATCH_PREFIX_MAX_BYTES).len());",
        reason: "String::truncate clamping extracted patch prefix in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/memory_extract/echo.rs",
        line: "        remaining.truncate(found);",
        reason: "String::truncate slicing in-memory echo check buffer",
    },
    AllowedHit {
        file: "crates/evo-engine/src/memory_extract/prepare.rs",
        line: "    /// False once any byte was removed or replaced.",
        reason: "Doc comment describing byte redaction flag",
    },
    AllowedHit {
        file: "crates/evo-engine/src/monitoring.rs",
        line: "        digest.truncate(32);",
        reason: "String::truncate shortening hex digest prefix in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/monitoring.rs",
        line: "            found.truncate(CANDIDATES_PER_KIND);",
        reason: "Vec::truncate capping per-kind findings in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/monitoring.rs",
        line: "            listed.truncate(LISTED_PER_KIND);",
        reason: "Vec::truncate capping listed findings per kind in memory",
    },
    AllowedHit {
        file: "crates/evo-engine/src/zip_reader.rs",
        line: "            bytes.truncate(size);",
        reason: "Vec::truncate sizing in-memory zip reader buffer",
    },
    AllowedHit {
        file: "crates/evo-http/src/identities.rs",
        line: "                .truncate(true)",
        reason: "std::fs::OpenOptions::truncate(true) rewriting local token file in test",
    },
    AllowedHit {
        file: "crates/evo-storage/migrations/0007_formal_parent_kind.sql",
        line: "DROP TABLE objects;",
        reason: "Phase-1 migration rebuilding the Phase-1 objects table (not a Phase-2 table)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/budget.rs",
        line: "            entries.truncate(usize::from(page_size));",
        reason: "Vec::truncate trimming in-memory budget page results",
    },
    AllowedHit {
        file: "crates/evo-storage/src/lib.rs",
        line: "            // An incremental prefix may have been truncated or replaced. The",
        reason: "Code comment describing WAL/prefix replacement handling",
    },
    AllowedHit {
        file: "crates/evo-storage/src/lib.rs",
        line: r#"        assert!(t.search(&c, "\" OR * ; DROP TABLE objects").await.is_ok());"#,
        reason: "Unit test SQL-injection query string targeting FTS search on Phase-1 objects",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/cleanup.rs",
        line: "            postings.truncate(MAX_CLEANUP_PAGE);",
        reason: "Vec::truncate bounding cleanup posting page size in memory",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/ingest.rs",
        line: "    block.truncate(end);",
        reason: "String::truncate clamping inherited details block in memory",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: "    checkpoint_wal_truncate(store).await?;",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper call during offline restore-scrub",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: "    checkpoint_wal_truncate(store).await",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper call (occurrence 1)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: "async fn checkpoint_wal_truncate(store: &Store) -> Result<()> {",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper definition",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: r#"        sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")"#,
        reason: "SQLite WAL checkpoint PRAGMA truncating the WAL file after VACUUM",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: r#"            "wal_checkpoint(TRUNCATE) incomplete: busy={busy} log={log} checkpointed={checkpointed}""#,
        reason: "Diagnostic message for SQLite PRAGMA wal_checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/scrub.rs",
        line: "    checkpoint_wal_truncate(store).await",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper call (occurrence 2)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/memory/signal.rs",
        line: "    text.truncate(end);",
        reason: "String::truncate clamping normalized signal text in memory",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: "//! rows in one transaction, checkpoints WAL with `PRAGMA wal_checkpoint(TRUNCATE)`,",
        reason: "Module doc comment referencing SQLite PRAGMA wal_checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: "    /// Invoked right after `PRAGMA wal_checkpoint(TRUNCATE)` returns `busy == 0`",
        reason: "Doc comment referencing SQLite PRAGMA wal_checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: "    // Step 8: WAL checkpoint (TRUNCATE) verifying busy == 0 and -wal absent or 0 bytes.",
        reason: "Code comment referencing SQLite WAL checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: "        checkpoint_wal_truncate(conn, &handle.db_path, ckpt_hook).await?;",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper call during upgrade snapshot",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: r#"            "wal_checkpoint(TRUNCATE) did not complete (busy != 0)".into(),"#,
        reason: "Error message for SQLite PRAGMA wal_checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: r#"            "wal file {} remained non-empty ({} bytes) after wal_checkpoint(TRUNCATE)","#,
        reason: "Error message for SQLite PRAGMA wal_checkpoint(TRUNCATE)",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: "async fn checkpoint_wal_truncate(",
        reason: "SQLite PRAGMA wal_checkpoint(TRUNCATE) helper definition",
    },
    AllowedHit {
        file: "crates/evo-storage/src/upgrade_snapshot.rs",
        line: r#"    let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")"#,
        reason: "SQLite WAL checkpoint PRAGMA truncating the WAL file",
    },
    AllowedHit {
        file: "crates/evo-storage/src/views.rs",
        line: "    rollback_recorded.truncate(FINDING_CANDIDATE_CAP);",
        reason: "Vec::truncate capping rollback finding candidates in memory",
    },
    AllowedHit {
        file: "crates/rsia-checkpoint/src/private.rs",
        line: "        .truncate(false)",
        reason: "std::fs::OpenOptions::truncate(false) opening local checkpoint metadata",
    },
    AllowedHit {
        file: "crates/rsia-checkpoint/src/rollback.rs",
        line: "        .truncate(false)",
        reason: "std::fs::OpenOptions::truncate(false) opening local rollback lock file",
    },
    AllowedHit {
        file: "eval/memmin/store.py",
        line: "    # Residual check on NFKC-folded text: truncate from any remaining wrapper tag start.",
        reason: "Python comment describing in-memory text truncation",
    },
    AllowedHit {
        file: "eval/memmin/store.py",
        line: "            # If even the single top record exceeds max_bytes, truncate it safely so <= max_bytes holds.",
        reason: "Python comment describing in-memory byte budget truncation",
    },
    AllowedHit {
        file: "eval/runner/dispatch_ledger.py",
        line: "        os.ftruncate(fd, new_size)",
        reason: "POSIX os.ftruncate repairing torn JSONL ledger tail file",
    },
    AllowedHit {
        file: "eval/runner/dispatch_ledger.py",
        line: r#"                    "refusing to truncate or backfill at reserve without mutating file""#,
        reason: "Error string describing JSONL ledger reserve refusal",
    },
    AllowedHit {
        file: "eval/runner/dispatch_ledger.py",
        line: "            # PHASE 2: All checks passed -> apply eligible torn-tail repairs (backup + truncate + dir fsync).",
        reason: "Python comment describing JSONL ledger torn-tail repair",
    },
    AllowedHit {
        file: "eval/runner/lc02a_smoke.py",
        line: "    # --- (4d) token_cap_exceeded: input > cap_in sets flag ONLY, does NOT truncate ---",
        reason: "Python comment describing token cap behavior",
    },
    AllowedHit {
        file: "scripts/check_production_store_open.py",
        line: r#"    required = ["gate.evaluate().await?", "DataDirectoryLock::acquire(data)", "letdecision=gate.evaluate().await?", "data_directory(data)", "file.try_lock()", "directory.canonicalize()?", "directory.join(DATA_LOCK_FILE)", ".truncate(false)"]"#,
        reason: "Governance check asserting DataDirectoryLock uses OpenOptions::truncate(false)",
    },
    AllowedHit {
        file: "scripts/check_support_scope.py",
        line: r#"        "clause, owner_task and status (pending_recheck, superseded or replaced_by_binding); every entry is pinned as a reviewed (id, ""#,
        reason: "Python prose describing support-scope status values",
    },
];

/// Extracts all table names created by `CREATE TABLE [IF NOT EXISTS] <name>`
/// across the given migration SQL texts.
fn extract_created_tables(migrations: &[&str]) -> BTreeSet<String> {
    let mut tables = BTreeSet::new();
    for sql in migrations {
        let stripped: String = sql
            .lines()
            .map(|line| line.split_once("--").map_or(line, |(head, _)| head))
            .collect::<Vec<_>>()
            .join("\n");
        let tokens: Vec<&str> = stripped
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|tok| !tok.is_empty())
            .collect();
        let mut i = 0;
        while i + 2 < tokens.len() {
            if tokens[i].eq_ignore_ascii_case("create")
                && tokens[i + 1].eq_ignore_ascii_case("table")
            {
                let mut name_idx = i + 2;
                if name_idx + 3 < tokens.len()
                    && tokens[name_idx].eq_ignore_ascii_case("if")
                    && tokens[name_idx + 1].eq_ignore_ascii_case("not")
                    && tokens[name_idx + 2].eq_ignore_ascii_case("exists")
                {
                    name_idx += 3;
                }
                if let Some(name) = tokens.get(name_idx) {
                    tables.insert(name.to_ascii_lowercase());
                }
                i = name_idx + 1;
            } else {
                i += 1;
            }
        }
    }
    tables
}

fn verify_phase2_table_inventory(
    derived: &BTreeSet<String>,
    expected: &[&str],
) -> Result<(), String> {
    let expected_set: BTreeSet<String> = expected.iter().map(|t| (*t).to_owned()).collect();
    if derived.len() != expected_set.len() || derived != &expected_set {
        let missing: Vec<&String> = expected_set.difference(derived).collect();
        let extra: Vec<&String> = derived.difference(&expected_set).collect();
        return Err(format!(
            "Phase-2 table inventory mismatch: derived_count={} expected_count={} missing={missing:?} extra={extra:?}",
            derived.len(),
            expected_set.len()
        ));
    }
    Ok(())
}

fn matches_ascii_ci(bytes: &[u8], at: usize, word: &[u8]) -> bool {
    bytes
        .get(at..at + word.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(word))
}

/// Consumes one or more ASCII whitespace characters (including `\n`, `\r`, `\t`
/// escape sequences and Rust `\<newline>` continuations inside raw text).
fn consume_ws_plus(bytes: &[u8], mut i: usize) -> Option<usize> {
    let start = i;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'n' | b'r' | b't' | b'\n' | b'\r')
        {
            i += 2;
        } else {
            break;
        }
    }
    (i > start).then_some(i)
}

fn match_two_words(bytes: &[u8], at: usize, first: &[u8], second: &[u8]) -> Option<usize> {
    if !matches_ascii_ci(bytes, at, first) {
        return None;
    }
    let after_ws = consume_ws_plus(bytes, at + first.len())?;
    if matches_ascii_ci(bytes, after_ws, second) {
        Some(after_ws + second.len())
    } else {
        None
    }
}

/// Raw full-text case-insensitive scanner with zero lexical analysis (no quote,
/// comment, or character-literal state). Matches `REPLACE\s+INTO`, `OR\s+REPLACE`,
/// `DROP\s+TABLE`, `TRUNCATE` (not followed by `[A-Za-z0-9_]`), and (for `.sql`
/// files) `DELETE\s+FROM`. Returns the exact raw line(s) for each hit.
fn scan_destructive_lines(source: &str, include_delete_from: bool) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut line_starts = vec![0usize];
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            line_starts.push(idx + 1);
        }
    }
    let lines: Vec<&str> = source.lines().collect();
    let line_of = |byte_pos: usize| -> usize {
        line_starts
            .partition_point(|&start| start <= byte_pos)
            .saturating_sub(1)
    };

    let mut seen_spans = BTreeSet::new();
    let mut hits = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let matched_end = match_two_words(bytes, i, b"replace", b"into")
            .or_else(|| match_two_words(bytes, i, b"or", b"replace"))
            .or_else(|| match_two_words(bytes, i, b"drop", b"table"))
            .or_else(|| {
                include_delete_from
                    .then(|| match_two_words(bytes, i, b"delete", b"from"))
                    .flatten()
            })
            .or_else(|| {
                if matches_ascii_ci(bytes, i, b"truncate") {
                    let end = i + b"truncate".len();
                    let next_is_ident = bytes
                        .get(end)
                        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_');
                    (!next_is_ident).then_some(end)
                } else {
                    None
                }
            });
        if let Some(end) = matched_end {
            let start_line = line_of(i);
            let end_line = line_of(end.saturating_sub(1));
            if seen_spans.insert((start_line, end_line)) && end_line < lines.len() {
                let text = lines[start_line..=end_line].join("\n");
                hits.push(text);
            }
        }
        i += 1;
    }
    hits
}

fn walk_files(dir: &Path, predicate: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| matches!(n, ".git" | "target" | "out"));
            if !skip {
                walk_files(&path, predicate, out);
            }
        } else if predicate(&path) {
            out.push(path);
        }
    }
}

fn collect_repo_scan_targets(root: &Path) -> Vec<(String, PathBuf, bool)> {
    let mut rs_paths = Vec::new();
    for top in ["crates", "apps"] {
        let group = root.join(top);
        if !group.is_dir() {
            continue;
        }
        for member in std::fs::read_dir(&group).unwrap() {
            let pkg = member.unwrap().path();
            if !pkg.is_dir() {
                continue;
            }
            let build_rs = pkg.join("build.rs");
            if build_rs.is_file() {
                rs_paths.push(build_rs);
            }
            walk_files(
                &pkg.join("src"),
                &|p| p.extension().is_some_and(|e| e == "rs"),
                &mut rs_paths,
            );
        }
    }

    let mut py_sql_paths = Vec::new();
    walk_files(
        root,
        &|p| p.extension().is_some_and(|e| e == "py" || e == "sql"),
        &mut py_sql_paths,
    );

    let mut targets = Vec::new();
    for path in rs_paths {
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        targets.push((rel, path, false));
    }
    for path in py_sql_paths {
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with(".sql") {
            targets.push((rel, path, true));
        } else if rel.ends_with(".py") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_test = name.starts_with("test_")
                || name.ends_with("_test.py")
                || format!("/{rel}").contains("/tests/");
            if !is_test {
                targets.push((rel, path, false));
            }
        }
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));
    targets
}

fn verify_destructive_hits(
    observed: &[(String, String)],
    allowed: &[AllowedHit],
    derived_tables: &BTreeSet<String>,
) -> Result<(), String> {
    let mut allowed_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in allowed {
        if entry.reason.trim().is_empty() {
            return Err(format!(
                "allowlist entry {}: `{}` is missing a reason",
                entry.file, entry.line
            ));
        }
        let lower_line = entry.line.to_ascii_lowercase();
        for table in derived_tables {
            if lower_line.contains(table) {
                return Err(format!(
                    "allowlist entry {}: `{}` must not target Phase-2 table `{table}`",
                    entry.file, entry.line
                ));
            }
        }
        *allowed_counts
            .entry((entry.file.to_owned(), entry.line.to_owned()))
            .or_insert(0) += 1;
    }

    let mut observed_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (file, line) in observed {
        *observed_counts
            .entry((file.clone(), line.clone()))
            .or_insert(0) += 1;
    }

    let mut unlisted = Vec::new();
    let mut unused = Vec::new();
    for (key, &obs) in &observed_counts {
        let allow = allowed_counts.get(key).copied().unwrap_or(0);
        if obs > allow {
            unlisted.push(format!("{}: `{}` (extra={})", key.0, key.1, obs - allow));
        }
    }
    for (key, &allow) in &allowed_counts {
        let obs = observed_counts.get(key).copied().unwrap_or(0);
        if allow > obs {
            unused.push(format!("{}: `{}` (unused={})", key.0, key.1, allow - obs));
        }
    }

    if !unlisted.is_empty() || !unused.is_empty() {
        return Err(format!(
            "destructive SQL allowlist mismatch: unlisted={unlisted:?}; unused_allowlist={unused:?}"
        ));
    }
    Ok(())
}

#[tokio::test]
async fn phase2_tables_and_destructive_sql_allowlist_hold() {
    let derived_tables = extract_created_tables(&DRAFTS);
    verify_phase2_table_inventory(&derived_tables, &EXPECTED_PHASE2_TABLES).unwrap();

    // Cross-check derived CREATE TABLE list against a freshly migrated SQLite store.
    let (_dir, mut conn) = receipt().await;
    let migrated_tables: BTreeSet<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' \
         AND (name LIKE 'memory_%' OR name LIKE 'code_%' \
              OR name LIKE 'view_%' OR name LIKE 'model_%')",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert_eq!(
        derived_tables, migrated_tables,
        "derived CREATE TABLE list from DRAFTS must match migrated Phase-2 tables"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let targets = collect_repo_scan_targets(&root);
    assert!(
        targets
            .iter()
            .any(|(rel, _, _)| rel == "crates/evo-storage/src/upgrade_scan.rs"),
        "expected shipped Rust files in scan targets"
    );
    assert!(
        targets
            .iter()
            .any(|(rel, _, _)| rel == "scripts/check_production_store_open.py"),
        "expected non-test Python files in scan targets"
    );
    assert!(
        targets
            .iter()
            .any(|(rel, _, is_sql)| *is_sql && rel.ends_with(".sql")),
        "expected SQL migration files in scan targets"
    );

    let mut observed = Vec::new();
    for (rel, path, is_sql) in targets {
        let source = std::fs::read_to_string(&path).unwrap();
        for line in scan_destructive_lines(&source, is_sql) {
            observed.push((rel.clone(), line));
        }
    }
    verify_destructive_hits(&observed, ALLOWED_DESTRUCTIVE_HITS, &derived_tables).unwrap();
}

#[test]
fn adding_an_unlisted_destructive_line_fails() {
    let derived_tables = extract_created_tables(&DRAFTS);
    // Regression: a Rust char literal containing `"` before an unauthorized
    // destructive SQL statement must still be caught with zero lexer state.
    let rs_with_char_literal = "fn probe(c: char) -> bool { c == '\"' }\n\
                                const SQL: &str = \"REPLACE INTO memory_records VALUES (1)\";\n";
    let rs_hits: Vec<(String, String)> = scan_destructive_lines(rs_with_char_literal, false)
        .into_iter()
        .map(|line| ("crates/evo-storage/src/upgrade_scan.rs".to_owned(), line))
        .collect();
    assert_eq!(rs_hits.len(), 1, "expected raw scan hit: {rs_hits:?}");
    let err = verify_destructive_hits(&rs_hits, &[], &derived_tables).unwrap_err();
    assert!(err.contains("unlisted="), "{err}");

    // `.sql` scan additionally catches `DELETE FROM`.
    let sql_hits: Vec<(String, String)> =
        scan_destructive_lines("DELETE\n  FROM memory_records WHERE record_id = ?;\n", true)
            .into_iter()
            .map(|line| ("crates/evo-storage/migrations/fake.sql".to_owned(), line))
            .collect();
    assert_eq!(sql_hits.len(), 1, "expected SQL DELETE hit: {sql_hits:?}");
    let sql_err = verify_destructive_hits(&sql_hits, &[], &derived_tables).unwrap_err();
    assert!(sql_err.contains("unlisted="), "{sql_err}");
}

#[test]
fn an_extra_allowlist_entry_fails() {
    let derived_tables = extract_created_tables(&DRAFTS);
    let extra = [AllowedHit {
        file: "crates/evo-storage/src/nonexistent.rs",
        line: "    stale.truncate(1);",
        reason: "stale unused allowlist entry",
    }];
    let err = verify_destructive_hits(&[], &extra, &derived_tables).unwrap_err();
    assert!(err.contains("unused_allowlist="), "{err}");
}

#[test]
fn a_missing_table_in_derived_inventory_fails() {
    let mut derived_tables = extract_created_tables(&DRAFTS);
    assert!(derived_tables.remove("model_routing_bindings"));
    let err = verify_phase2_table_inventory(&derived_tables, &EXPECTED_PHASE2_TABLES).unwrap_err();
    assert!(err.contains("model_routing_bindings"), "{err}");
}
