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

/// All fifteen Phase-2 tables protected from destructive SQL operations
/// (`plan2:AM-07`, `plan2:A1-13`). Rust and script `DELETE FROM` enforcement is
/// owned by `memory_tables_are_deleted_from_only_on_the_three_paths`; this
/// suite covers only the incremental surface: `.sql` files (all destructive
/// verbs including `DELETE FROM`) plus `REPLACE` / `INSERT OR REPLACE` /
/// `UPDATE OR REPLACE` / `TRUNCATE` / `DROP TABLE` across shipped `.rs`,
/// `.sql`, and non-test `scripts/*.py` files.
const PROTECTED_PHASE2_TABLES: [&str; 15] = [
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
    "view_candidate_index",
    "view_report_index",
    "model_routing_policies",
    "model_provider_registrations",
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
        if let Some((_, next)) = parse_rust_string_literal(source, i) {
            out.push_str(&source[i..next]);
            i = next;
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parses a Rust string literal (`"..."`, `b"..."`, `c"..."`, `r#"..."#`,
/// `br#"..."#`, `cr#"..."#`) starting at byte offset `start`, returning
/// `(unescaped_text, next_byte_offset)`.
fn parse_rust_string_literal(source: &str, start: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    let mut i = start;
    let mut is_raw = false;
    if matches!(bytes[i], b'b' | b'c') {
        if i + 1 < bytes.len() && bytes[i + 1] == b'r' {
            is_raw = true;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            i += 1;
        } else {
            return None;
        }
    } else if bytes[i] == b'r' {
        is_raw = true;
        i += 1;
    }

    if is_raw {
        let mut hashes = 0usize;
        while i < bytes.len() && bytes[i] == b'#' {
            hashes += 1;
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            return None;
        }
        let body_start = i + 1;
        let close_marker = format!("\"{}", "#".repeat(hashes));
        let rel_end = source[body_start..].find(&close_marker)?;
        let content = source[body_start..body_start + rel_end].to_owned();
        return Some((content, body_start + rel_end + close_marker.len()));
    }

    if bytes[i] != b'"' {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'\n' | b'\r' => {
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                }
                _ => {
                    let ch = source[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else if bytes[i] == b'"' {
            return Some((out, i + 1));
        } else {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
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

/// Extracts all SQL-candidate string payloads from stripped Rust source,
/// folding `concat!(...)` invocations (mapping non-literal arguments to
/// `{dynamic}`) so split SQL tokens are reconstructed before SQL scanning.
fn extract_rust_sql_candidates(source: &str) -> Vec<String> {
    let cleaned = strip_rust_comments(&strip_cfg_test_modules(source));
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if cleaned[i..].starts_with("concat!") && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut j = i + "concat!".len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'(' | b'[' | b'{') {
                let open = bytes[j];
                let close = match open {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                j += 1;
                let mut joined = String::new();
                let mut depth = 1usize;
                let mut arg_has_literal = false;
                let mut arg_has_non_literal = false;
                while j < bytes.len() && depth > 0 {
                    if let Some((lit, next)) = parse_rust_string_literal(&cleaned, j) {
                        if depth == 1 {
                            joined.push_str(&lit);
                            arg_has_literal = true;
                        }
                        j = next;
                        continue;
                    }
                    let b = bytes[j];
                    if b == open {
                        depth += 1;
                        arg_has_non_literal = true;
                    } else if b == close {
                        depth -= 1;
                        if depth == 0 {
                            if !arg_has_literal && arg_has_non_literal {
                                joined.push_str("{dynamic}");
                            }
                            j += 1;
                            break;
                        }
                    } else if depth == 1 && b == b',' {
                        if !arg_has_literal && arg_has_non_literal {
                            joined.push_str("{dynamic}");
                        }
                        arg_has_literal = false;
                        arg_has_non_literal = false;
                    } else if depth == 1 && !b.is_ascii_whitespace() {
                        arg_has_non_literal = true;
                    }
                    j += 1;
                }
                if !joined.is_empty() {
                    out.push(joined);
                }
                i = j;
                continue;
            }
        }
        if let Some((lit, next)) = parse_rust_string_literal(&cleaned, i) {
            out.push(lit);
            i = next;
            continue;
        }
        let ch = cleaned[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

/// Extracts string literals from a Python script while skipping `#` comments.
fn extract_python_sql_candidates(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
            i += if triple { 3 } else { 1 };
            let mut lit = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    match bytes[i + 1] {
                        b'n' => lit.push('\n'),
                        b'r' => lit.push('\r'),
                        b't' => lit.push('\t'),
                        b'\n' => {}
                        other => lit.push(other as char),
                    }
                    i += 2;
                    continue;
                }
                if triple {
                    if i + 2 < bytes.len()
                        && bytes[i] == q
                        && bytes[i + 1] == q
                        && bytes[i + 2] == q
                    {
                        i += 3;
                        break;
                    }
                } else if bytes[i] == q {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().unwrap();
                lit.push(ch);
                i += ch.len_utf8();
            }
            out.push(lit);
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

/// Strips SQL `--` line comments and `/* */` block comments, replacing each
/// comment with whitespace so adjacent tokens stay separated.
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
            out.push(' ');
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            out.push(' ');
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlTok {
    Word(String),
    Quoted(String),
    Dynamic,
    Dot,
    LParen,
    RParen,
    Other,
}

fn tokenize_sql(sql: &str) -> Vec<SqlTok> {
    let cleaned = strip_sql_comments(sql);
    let bytes = cleaned.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'`' | b'\'' | b'[') {
            let close = if b == b'[' { b']' } else { b };
            i += 1;
            let mut inner = String::new();
            while i < bytes.len() {
                if bytes[i] == close {
                    if i + 1 < bytes.len() && bytes[i + 1] == close && close != b']' {
                        inner.push(close as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = cleaned[i..].chars().next().unwrap();
                inner.push(ch);
                i += ch.len_utf8();
            }
            if inner.contains('{')
                || inner.contains('}')
                || inner.contains("%s")
                || inner.starts_with('$')
            {
                toks.push(SqlTok::Dynamic);
            } else {
                toks.push(SqlTok::Quoted(inner.to_ascii_lowercase()));
            }
            continue;
        }
        if b == b'{' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'}' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            toks.push(SqlTok::Dynamic);
            continue;
        }
        if b == b'%' && i + 1 < bytes.len() && matches!(bytes[i + 1], b's' | b'(') {
            i += 2;
            if bytes[i - 1] == b'(' {
                while i < bytes.len() && bytes[i] != b')' {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            toks.push(SqlTok::Dynamic);
            continue;
        }
        if b == b'$' && i + 1 < bytes.len() && is_ident_char(bytes[i + 1]) {
            i += 1;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            toks.push(SqlTok::Dynamic);
            continue;
        }
        if b == b'.' {
            toks.push(SqlTok::Dot);
            i += 1;
            continue;
        }
        if b == b'(' {
            toks.push(SqlTok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            toks.push(SqlTok::RParen);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            toks.push(SqlTok::Word(cleaned[start..i].to_ascii_lowercase()));
            continue;
        }
        let ch = cleaned[i..].chars().next().unwrap();
        i += ch.len_utf8();
        toks.push(SqlTok::Other);
    }
    toks
}

/// Parses `[schema .] table` or `<dynamic>` starting at `tokens[idx]`.
fn parse_sql_target(tokens: &[SqlTok], idx: usize) -> Option<String> {
    let first = tokens.get(idx)?;
    match first {
        SqlTok::Word(name) | SqlTok::Quoted(name) => {
            if tokens.get(idx + 1) == Some(&SqlTok::Dot) {
                match tokens.get(idx + 2) {
                    Some(SqlTok::Word(tbl) | SqlTok::Quoted(tbl)) => Some(tbl.clone()),
                    _ => Some("<dynamic>".to_owned()),
                }
            } else {
                Some(name.clone())
            }
        }
        SqlTok::Dynamic => {
            if tokens.get(idx + 1) == Some(&SqlTok::Dot) {
                match tokens.get(idx + 2) {
                    Some(SqlTok::Word(tbl) | SqlTok::Quoted(tbl)) => Some(tbl.clone()),
                    _ => Some("<dynamic>".to_owned()),
                }
            } else {
                Some("<dynamic>".to_owned())
            }
        }
        _ => None,
    }
}

fn is_forbidden_target(target: &str) -> bool {
    target == "<dynamic>" || PROTECTED_PHASE2_TABLES.contains(&target)
}

/// Scans one SQL snippet for forbidden destructive statements targeting any
/// protected Phase-2 table or a dynamic table name.
fn find_destructive_sql_in_snippet(sql: &str, include_delete: bool) -> Vec<(String, &'static str)> {
    let tokens = tokenize_sql(sql);
    let mut hits = Vec::new();
    let is_word = |idx: usize, expected: &str| matches!(tokens.get(idx), Some(SqlTok::Word(w)) if w == expected);

    for i in 0..tokens.len() {
        if include_delete && is_word(i, "delete") && is_word(i + 1, "from") {
            if let Some(target) = parse_sql_target(&tokens, i + 2)
                && is_forbidden_target(&target)
            {
                hits.push((target, "delete from"));
            }
            continue;
        }
        if is_word(i, "replace") && is_word(i + 1, "into") {
            if let Some(target) = parse_sql_target(&tokens, i + 2)
                && is_forbidden_target(&target)
            {
                hits.push((target, "replace into"));
            }
            continue;
        }
        if is_word(i, "update") && is_word(i + 1, "or") && is_word(i + 2, "replace") {
            if let Some(target) = parse_sql_target(&tokens, i + 3)
                && is_forbidden_target(&target)
            {
                hits.push((target, "update or replace"));
            }
            continue;
        }
        if is_word(i, "truncate") {
            if i > 0 && tokens[i - 1] == SqlTok::LParen {
                continue;
            }
            if matches!(tokens.get(i + 1), Some(SqlTok::LParen | SqlTok::RParen)) {
                continue;
            }
            let target_idx = if is_word(i + 1, "table") {
                i + 2
            } else {
                i + 1
            };
            if let Some(target) = parse_sql_target(&tokens, target_idx)
                && is_forbidden_target(&target)
            {
                hits.push((target, "truncate"));
            }
            continue;
        }
        if is_word(i, "drop") && is_word(i + 1, "table") {
            let target_idx = if is_word(i + 2, "if") && is_word(i + 3, "exists") {
                i + 4
            } else {
                i + 2
            };
            if let Some(target) = parse_sql_target(&tokens, target_idx)
                && is_forbidden_target(&target)
            {
                hits.push((target, "drop table"));
            }
        }
    }
    hits
}

fn find_incremental_destructive_sql(source: &str, kind: &str) -> Vec<(String, &'static str)> {
    match kind {
        "sql" => find_destructive_sql_in_snippet(source, true),
        "rs" => extract_rust_sql_candidates(source)
            .into_iter()
            .flat_map(|s| find_destructive_sql_in_snippet(&s, false))
            .collect(),
        "py" => extract_python_sql_candidates(source)
            .into_iter()
            .flat_map(|s| find_destructive_sql_in_snippet(&s, false))
            .collect(),
        other => panic!("unexpected source kind {other}"),
    }
}

fn collect_shipped_files(
    directory: &std::path::Path,
    ext: &str,
    found: &mut Vec<std::path::PathBuf>,
) {
    if !directory.is_dir() {
        return;
    }
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_shipped_files(&path, ext, found);
        } else if path.extension().is_some_and(|e| e == ext) {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if ext == "rs" && (name == "tests.rs" || name.ends_with("_tests.rs")) {
                continue;
            }
            if ext == "py" && name.starts_with("test_") {
                continue;
            }
            found.push(path);
        }
    }
}

fn collect_cfg_test_path_files(
    files: &[std::path::PathBuf],
) -> std::collections::BTreeSet<std::path::PathBuf> {
    let mut skipped = std::collections::BTreeSet::new();
    for file in files {
        let parent = file.parent().unwrap();
        let text = std::fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for w in lines.windows(2) {
            if w[0].trim() == "#[cfg(test)]"
                && let Some(rest) = w[1].trim().strip_prefix("#[path = \"")
                && let Some(rel) = rest.strip_suffix("\"]")
            {
                skipped.insert(parent.join(rel));
            }
        }
    }
    skipped
}

/// Incremental destructive-SQL guard complementing
/// `memory_tables_are_deleted_from_only_on_the_three_paths`:
/// - Scans all `.sql` migrations for `DELETE FROM`, `REPLACE INTO`,
///   `INSERT OR REPLACE INTO`, `UPDATE OR REPLACE`, `TRUNCATE`, and `DROP TABLE`.
/// - Scans all shipped `.rs` and non-test `scripts/*.py` files for `REPLACE INTO`,
///   `INSERT OR REPLACE INTO`, `UPDATE OR REPLACE`, `TRUNCATE`, and `DROP TABLE`
///   (deferring Rust/script `DELETE FROM` enforcement to the companion check).
#[test]
fn memory_tables_have_no_unapproved_sql_delete_or_destructive_verbs() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut sql_files = Vec::new();
    let mut rs_files = Vec::new();
    let mut py_files = Vec::new();

    for group in ["crates", "apps"] {
        for package in std::fs::read_dir(root.join(group)).unwrap() {
            let package = package.unwrap().path();
            collect_shipped_files(&package.join("migrations"), "sql", &mut sql_files);
            collect_shipped_files(&package.join("src"), "rs", &mut rs_files);
        }
    }
    collect_shipped_files(&root.join("scripts"), "py", &mut py_files);

    sql_files.sort();
    rs_files.sort();
    py_files.sort();
    assert!(!sql_files.is_empty(), "expected SQL migration files");
    assert!(!rs_files.is_empty(), "expected shipped Rust source files");
    assert!(!py_files.is_empty(), "expected non-test Python scripts");

    let cfg_test_files = collect_cfg_test_path_files(&rs_files);
    let mut violations = Vec::new();

    for (files, kind) in [(&sql_files, "sql"), (&rs_files, "rs"), (&py_files, "py")] {
        for file in files {
            if kind == "rs" && cfg_test_files.contains(file) {
                continue;
            }
            let rel = file
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(file).unwrap();
            for (target, verb) in find_incremental_destructive_sql(&source, kind) {
                violations.push(format!("{rel}: forbidden `{verb}` targeting `{target}`"));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "forbidden destructive SQL found:\n{}",
        violations.join("\n")
    );
}

#[test]
fn destructive_sql_recognizer_catches_concat_quoted_schema_comments_and_dynamic_targets() {
    // 1. `concat!` macro in Rust (split across pieces and with non-literal variable).
    for (label, rust_src, expected_target, expected_verb) in [
        (
            "concat_insert_or_replace",
            r#"sqlx::query(concat!("INSERT OR ", "REPLACE INTO ", "memory_", "records", "(id) VALUES (?)"))"#,
            "memory_records",
            "replace into",
        ),
        (
            "concat_update_or_replace",
            r#"sqlx::query(concat!("UPDATE OR ", "REPLACE ", "memory_banks", " SET label=?"))"#,
            "memory_banks",
            "update or replace",
        ),
        (
            "concat_dynamic_drop_table",
            r#"sqlx::query(concat!("DROP TABLE ", table_ident))"#,
            "<dynamic>",
            "drop table",
        ),
        // 2. Quoted and schema-qualified table names.
        (
            "quoted_schema_replace_into",
            r#"sqlx::query("REPLACE INTO main.\"memory_records\" VALUES (?)")"#,
            "memory_records",
            "replace into",
        ),
        (
            "quoted_schema_update_or_replace",
            r#"sqlx::query("UPDATE OR REPLACE `temp`.`code_threads` SET state = 'x'")"#,
            "code_threads",
            "update or replace",
        ),
        (
            "bracket_schema_truncate",
            r#"sqlx::query("TRUNCATE TABLE [main].[code_rounds]")"#,
            "code_rounds",
            "truncate",
        ),
        (
            "single_quoted_schema_drop_if_exists",
            r#"sqlx::query("DROP TABLE IF EXISTS 'main'.'memory_ingests'")"#,
            "memory_ingests",
            "drop table",
        ),
        // 3. SQL inline comments inside Rust string literals.
        (
            "sql_inline_comments_update_or_replace",
            r#"sqlx::query("UPDATE /* c1 */ OR /* c2 */ REPLACE /* c3 */ main./* c4 */\"memory_promotions\" SET x=1")"#,
            "memory_promotions",
            "update or replace",
        ),
        (
            "sql_line_and_block_comments_replace_into",
            "sqlx::query(\"INSERT OR -- hidden\\n REPLACE INTO /* block */ memory_snapshots VALUES (?)\")",
            "memory_snapshots",
            "replace into",
        ),
        (
            "sql_no_space_block_comments_drop_table",
            r#"sqlx::query("DROP/*x*/TABLE/*y*/IF/*z*/EXISTS/*w*/memory_recall_receipts")"#,
            "memory_recall_receipts",
            "drop table",
        ),
        // 4. `{t}` / `{}` dynamic variable table names.
        (
            "dynamic_braces_replace_into",
            r#"format!("REPLACE INTO {t} VALUES (?)")"#,
            "<dynamic>",
            "replace into",
        ),
        (
            "dynamic_quoted_schema_insert_or_replace",
            r#"format!("INSERT OR REPLACE INTO main.\"{t}\" VALUES (?)")"#,
            "<dynamic>",
            "replace into",
        ),
        (
            "dynamic_braces_update_or_replace",
            r#"format!("UPDATE OR REPLACE {t} SET label = ?")"#,
            "<dynamic>",
            "update or replace",
        ),
        (
            "dynamic_empty_braces_truncate",
            r#"format!("TRUNCATE TABLE {}", tbl)"#,
            "<dynamic>",
            "truncate",
        ),
        (
            "dynamic_braces_drop_table_if_exists",
            r#"format!("DROP TABLE IF EXISTS {t}")"#,
            "<dynamic>",
            "drop table",
        ),
    ] {
        let hits = find_incremental_destructive_sql(rust_src, "rs");
        assert_eq!(
            hits,
            vec![(expected_target.to_owned(), expected_verb)],
            "Rust case `{label}` failed: {hits:?}"
        );
    }

    // 5. `.sql` migrations catch DELETE FROM (direct, CTE, commented, schema-qualified, dynamic)
    //    plus REPLACE / UPDATE OR REPLACE / TRUNCATE / DROP TABLE.
    for (label, sql_src, expected_target, expected_verb) in [
        (
            "sql_delete_with_inline_comments_and_schema",
            "WITH doomed AS (SELECT 1) DELETE /* c */ FROM /* c */ \"main\".\"memory_records\" WHERE bank_id=?;",
            "memory_records",
            "delete from",
        ),
        (
            "sql_update_or_replace",
            "UPDATE /* c */ OR REPLACE main.memory_token_postings SET df = 0;",
            "memory_token_postings",
            "update or replace",
        ),
        (
            "sql_truncate_bare",
            "TRUNCATE memory_diff_events;",
            "memory_diff_events",
            "truncate",
        ),
        (
            "sql_drop_table_dynamic",
            "DROP TABLE IF EXISTS {t};",
            "<dynamic>",
            "drop table",
        ),
    ] {
        let hits = find_incremental_destructive_sql(sql_src, "sql");
        assert_eq!(
            hits,
            vec![(expected_target.to_owned(), expected_verb)],
            "SQL case `{label}` failed: {hits:?}"
        );
    }

    // 6. Python scripts catch quoted/dynamic destructive SQL inside string literals.
    assert_eq!(
        find_incremental_destructive_sql("conn.execute(f'UPDATE OR REPLACE {t} SET x=1')\n", "py"),
        vec![("<dynamic>".to_owned(), "update or replace")]
    );
    assert_eq!(
        find_incremental_destructive_sql(
            "conn.execute(\"DROP /* c */ TABLE main.`view_candidate_index`\")\n",
            "py"
        ),
        vec![("view_candidate_index".to_owned(), "drop table")]
    );

    // 7. Benign constructs produce zero false positives.
    for (kind, ok_src) in [
        (
            "rs",
            r#"sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)"); vec.truncate(0); // DROP TABLE memory_records"#,
        ),
        (
            "rs",
            r#"sqlx::query("SELECT 1 FROM memory_records WHERE bank_id = ?")"#,
        ),
        (
            "sql",
            "-- DELETE FROM memory_records;\nCREATE TABLE t (x INT REFERENCES memory_banks(bank_id) ON DELETE RESTRICT);\nDROP TABLE objects;\n",
        ),
        (
            "py",
            "# UPDATE OR REPLACE memory_records SET x=1\nconn.execute('SELECT 1 FROM memory_banks')\n",
        ),
    ] {
        let hits = find_incremental_destructive_sql(ok_src, kind);
        assert!(
            hits.is_empty(),
            "false positive on ({kind}) `{ok_src}`: {hits:?}"
        );
    }
}
