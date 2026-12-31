"""What docs/operations.md says a revocation leaves behind (plan2:D-77)."""

import re
import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADING = "## What a revocation leaves behind"

# Each paragraph and every name it puts in backticks.
TABLES = {
    "Cleared": {"memory_records", "code_rounds", "memory_token_postings", "idempotency"},
    "Kept, without text": {
        "memory_recall_receipts",
        "memory_recall_receipt_items",
        "memory_diff_events",
        "memory_ingests",
        "memory_promotions",
        "memory_snapshots",
    },
    "May remain on the medium": set(),
    "Copies outside the engine": set(),
}
COLUMNS = {
    "Cleared": {
        "narrative_summary",
        "own_details",
        "inherited_details_block",
        "patch_blob",
    },
    "Kept, without text": {
        "content_sha256",
        "signal_sha256",
        "payload_sha256",
        "original_patch_sha256",
        "redacted_patch_sha256",
    },
    "May remain on the medium": set(),
    "Copies outside the engine": set(),
}
# Not in the plan's list, but kept all the same.
KEPT_BESIDES_THE_LIST = {
    "worktree_state_sha256",
    "request_payload_sha256",
    "memory_context_sha256",
    "request_digest",
    "first_response_digest",
    "acceptance_attestation_digest",
    "ns_revoke_digest",
    "policy_digest",
    "first_response_json",
}
# Not a table or a column: a field of a stored body, a record format, a host's field.
OTHER = {
    "Cleared": {"goal"},
    "Kept, without text": {"rsia.memory_acceptance.v1", "ingest_trace"},
    "Copies outside the engine": {"transcript_path"},
}


def section(text):
    if text.count(HEADING + "\n") != 1:
        raise ValueError("the section is not there exactly once")
    return text.split(HEADING + "\n")[1].split("\n## ")[0]


def paragraphs(text):
    """The names in backticks of each paragraph, `table.column` as two."""
    out = {}
    for title, body in re.findall(r"^- \*\*(.+?):\*\*(.*?)(?=^- |\Z)", text, re.M | re.S):
        names = re.findall(r"`([^`]+)`", body)
        out[title] = set()
        for name in names:
            split = re.fullmatch(r"([a-z_]+)\.([a-z_]+)", name)
            out[title].update(split.groups() if split else [name])
    return out


def schema():
    database = sqlite3.connect(":memory:")
    for path in sorted((ROOT / "crates/evo-storage/migrations").glob("*.sql")):
        database.executescript(path.read_text(encoding="utf-8"))
    tables = [row[0] for row in database.execute("SELECT name FROM sqlite_schema WHERE type='table'")]
    return {
        table: {row[1] for row in database.execute(f'PRAGMA table_info("{table}")')}
        for table in tables
    }


class RevocationResidueDoc(unittest.TestCase):
    def setUp(self):
        self.section = section((ROOT / "docs/operations.md").read_text(encoding="utf-8"))

    def test_each_paragraph_names_its_tables_and_columns_and_no_others(self):
        want = {
            title: TABLES[title] | COLUMNS[title] | OTHER.get(title, set()) for title in TABLES
        }
        want["Kept, without text"] |= KEPT_BESIDES_THE_LIST
        self.assertEqual(paragraphs(self.section), want)

    def test_no_digest_column_of_a_memory_table_is_left_out(self):
        digests = {
            column
            for table, columns in schema().items()
            if table.startswith(("memory_", "code_"))
            for column in columns
            if column.endswith(("_sha256", "_digest"))
        }
        listed = COLUMNS["Kept, without text"] | KEPT_BESIDES_THE_LIST
        self.assertEqual(digests, listed - {"first_response_json"})

    def test_every_name_is_in_the_database(self):
        tables = schema()
        for title in TABLES:
            self.assertLessEqual(TABLES[title], tables.keys())
            self.assertLessEqual(COLUMNS[title], set().union(*tables.values()))
        run = (ROOT / "crates/evo-storage/src/revocation.rs").read_text(encoding="utf-8")
        self.assertIn("pub goal: String,", run)
        for table, column in [
            ("memory_records", "narrative_summary"),
            ("memory_records", "own_details"),
            ("memory_records", "inherited_details_block"),
            ("memory_records", "content_sha256"),
            ("memory_records", "signal_sha256"),
            ("memory_ingests", "payload_sha256"),
            ("code_rounds", "patch_blob"),
            ("code_rounds", "original_patch_sha256"),
            ("code_rounds", "redacted_patch_sha256"),
        ]:
            self.assertIn(column, tables[table], table)

    def test_complete_is_not_said_to_erase_the_disk(self):
        text = " ".join(self.section.split())
        self.assertIn("**It does not mean that the text is gone from the disk.**", text)
        self.assertIn(
            "replaying `ingest_trace` with the same idempotency key returns that stored first response and does not reflect subsequent revocations",
            text,
        )
        self.assertIn(
            "Revoking a single memory record directly does not guarantee clearing code-round patches written in the same ingest; to clear every patch of that run, revoke the service run itself.",
            text,
        )

    def test_a_lost_or_foreign_name_is_seen(self):
        for old, new in [
            ("`code_rounds.patch_blob`", "`code_rounds.redacted_patch_sha256`"),
            ("`memory_snapshots`", "snapshots"),
            ("- **May remain on the medium:**", "- May remain on the medium:"),
        ]:
            changed = self.section.replace(old, new)
            self.assertNotEqual(changed, self.section, old)
            self.assertNotEqual(paragraphs(changed), paragraphs(self.section), old)

    def test_memory_cleanup_doc_states_prior_retention_and_backup_restore_behavior(self):
        ops = (ROOT / "docs/operations.md").read_text(encoding="utf-8")
        heading = "## Memory cleanup (`memory.cleanup.run`)"
        self.assertEqual(ops.count(heading + "\n"), 1)
        body = " ".join(ops.split(heading + "\n")[1].split("\n## ")[0].split())
        self.assertIn(
            "if an earlier cleanup ran with a shorter `receipt_retention_days`, idle archiving only sees the recall receipts that still remain.",
            body,
        )
        self.assertIn("`backup.create` (`Store::backup`) backs up only `rsia.sqlite3` and `blobs/` and excludes `exports/`", body)
        self.assertIn("`scripts/restore_backup.py` refuses backup directories containing `exports/`", body)


if __name__ == "__main__":
    unittest.main()
