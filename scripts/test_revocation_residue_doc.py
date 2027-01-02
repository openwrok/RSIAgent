"""What docs/operations.md says a revocation leaves behind (plan2:D-77)."""

import re
import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADING = "## What a revocation leaves behind"
SCRUB_HEADING = "## Physical erasure boundary of `rsia restore-scrub`"
REOPEN_HEADING = "## Continuing reopened cleanup jobs"
ARCHIVE_BACKUP_HEADING = "## Fresh backup after service-run archiving"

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


def section(text, heading=HEADING):
    if text.count(heading + "\n") != 1:
        raise ValueError(f"the section {heading!r} is not there exactly once")
    return text.split(heading + "\n")[1].split("\n## ")[0]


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
        doc = (ROOT / "docs/operations.md").read_text(encoding="utf-8")
        self.section = section(doc, HEADING)
        self.scrub_section = section(doc, SCRUB_HEADING)
        self.reopen_section = section(doc, REOPEN_HEADING)
        self.archive_backup_section = section(doc, ARCHIVE_BACKUP_HEADING)
        self.known_limits = (ROOT / "docs/known-limits.md").read_text(encoding="utf-8")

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

    def test_restore_scrub_physical_erasure_boundary_is_stated(self):
        text = " ".join(self.scrub_section.split())
        self.assertIn("`PRAGMA secure_delete = ON`", text)
        self.assertIn("`VACUUM`", text)
        self.assertIn("`PRAGMA wal_checkpoint(TRUNCATE)`", text)
        self.assertIn(
            "raw bytes of the three SQLite files inside the restored data directory (the main database file, `-wal`, and `-shm`)",
            text,
        )
        self.assertIn("older backup files", text)
        self.assertIn("physical storage-device", text)
        self.assertIn("free pages left behind by routine online revocation cleanup", text)
        # Operational requirements: every restore (including zero new revocations),
        # in-DB marker, epoch rotation, --rsia-bin / RSIA_BIN / --defer-scrub /
        # --scrub-timeout, manual command, and leftover .dest.restore-* staging dirs.
        self.assertIn("including restores with zero new revocations", text)
        self.assertIn("`PRAGMA user_version = 1`", text)
        self.assertIn("`bank_epoch_id`", text)
        self.assertIn("`--rsia-bin /path/to/rsia`", text)
        self.assertIn("`RSIA_BIN=/path/to/rsia`", text)
        self.assertIn("`--defer-scrub`", text)
        self.assertIn("`--scrub-timeout <seconds>`", text)
        self.assertIn("rsia restore-scrub --data-dir <restored-dir> --trusted-revocations-db <trusted-anchor-db>", text)
        self.assertIn("`.dest.restore-*`", text)
        self.assertIn("older intermediate build that includes migration `0010`", text)

        known_limits = " ".join((ROOT / "docs/known-limits.md").read_text(encoding="utf-8").split())
        self.assertIn("including restores with zero new revocations", known_limits)
        self.assertIn("`PRAGMA user_version = 1`", known_limits)
        self.assertIn("`--rsia-bin <path/to/rsia>`", known_limits)
        self.assertIn("`RSIA_BIN=<path/to/rsia>`", known_limits)
        self.assertIn("`--defer-scrub`", known_limits)
        self.assertIn("`bank_epoch_id`", known_limits)
        self.assertIn(
            "rsia restore-scrub --data-dir <restored-dir> --trusted-revocations-db <trusted-anchor-db>",
            known_limits,
        )

    def test_fresh_backup_after_service_run_archiving_is_documented(self):
        ops = " ".join(self.archive_backup_section.split())
        limits = " ".join(self.known_limits.split())
        for text in (ops, limits):
            self.assertNotIn("cleanup or", text.lower())
            self.assertNotIn("management_operation_not_wired", text)
            self.assertNotIn("do not pass `run_archive_after_days`", text)
            self.assertIn("`rsia.service_run_archive.v1`", text)
            self.assertIn("`run_archive_after_days`", text)
            self.assertIn("irreversibl", text.lower())
            self.assertIn(
                "in any namespace that has a revocation watermark in the backup, if any service run was archived after the backup",
                text.lower(),
            )
            self.assertIn(
                "namespaces without a watermark in the backup are outside this check",
                text,
            )
            self.assertIn("fresh backup", text.lower())
        self.assertIn(
            "in a namespace that has no revocation watermark, restoring an older pre-archive backup brings the erased service-run bodies back.",
            ops.lower(),
        )
        self.assertIn(
            "older pre-archive backup files themselves still contain the original unarchived service-run text and must be deleted manually.",
            ops.lower(),
        )
        self.assertIn(
            "verify the machine clock before running service-run archiving, because a clock set forward will archive service runs prematurely.",
            ops.lower(),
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
        self.assertIn(
            "contain at least every deleted recall receipt and may also contain receipts that remain in the database if the process exited before commit; whether a receipt is still in the database is authoritative",
            body,
        )
        self.assertIn(
            "same recall receipt may appear across export files from different jobs; deduplicate exported records by `receipt_id`",
            body,
        )
        self.assertIn(
            "last line of an export file may be incomplete; discard a trailing line that fails to parse",
            body,
        )
        self.assertIn(
            "When a cleanup job fails and its result omits `export_file`, a file for that job id (`cleanup-<job_id>.jsonl`) may still remain under `exports/`",
            body,
        )
        self.assertNotIn("management_operation_not_wired", body)
        self.assertNotIn("do not pass `run_archive_after_days`", body)
        self.assertIn("`run_archive_after_days`", body)
        self.assertIn("irreversibly rewrites", body)
        self.assertIn("HTTP `410` `run_archived`", body)
        self.assertIn("new `record_application` (`/v1/host/application`) calls", body)
        self.assertIn("pre-archive `record_application` and `ingest_trace` identical replays still return `200`", body)
        self.assertIn("HTTP `409` `service_run_archive_capacity_exceeded`", body)
        self.assertIn("8.87 ms median and 46.28 ms max", body)
        self.assertIn(
            "queue-wait (`write_session` acquisition) 0.30 ms P50, 45.07 ms P95, 129.08 ms P99, and 170.71 ms max",
            body,
        )
        self.assertIn(
            "lock-hold (`ingest_memory_trace` + `commit`) 0.91 ms P50, 3.04 ms P95, 6.89 ms P99, and 11.23 ms max",
            body,
        )
        self.assertIn(
            "Each receipt-cleanup page (up to 500 deleted rows) holds the single SQLite write transaction open across deleting the page from `memory_recall_receipts`, appending and `fsync`-ing `exports/cleanup-<job_id>.jsonl` and `exports/`, and committing SQLite",
            body,
        )
        self.assertIn(
            "5,000 receipts without receipt items, with 90 concurrent writes",
            body,
        )
        self.assertIn(
            "slower rotational or network-backed storage increases per-page writer wait proportionally to `fsync` latency",
            body,
        )

    def test_reopened_cleanup_jobs_resume_procedure_is_documented(self):
        ops = " ".join(self.reopen_section.split())
        self.assertIn("`CLEANUP_RULES_VERSION`", ops)
        self.assertIn('"event":"cleanup_rules_reopen"', ops)
        self.assertIn("up to 20 `reopened_job_ids`", ops)
        self.assertIn("WHERE state <> 'complete'", ops)
        self.assertIn("sqlite3 -readonly", ops)
        self.assertIn("remaining in `pending`", ops)
        self.assertIn("watchdog", ops)
        self.assertIn("expected state", ops)
        self.assertIn("do not** write wrapper scripts", ops.lower())
        self.assertIn("Confirm first that you will not roll back to the earlier build", ops)
        self.assertIn("Check remaining management-job capacity headroom before calling `cleanup.continue`.", ops)
        self.assertIn("permanently consumes one management-job capacity slot", ops)
        self.assertIn("Use a fresh `request_key` on every `cleanup.continue` call.", ops)
        self.assertIn("`edge_page_limit` = `1000`", ops)
        self.assertIn("cleanup_state: failed", ops)
        self.assertIn("do not retry it repeatedly", ops)
        self.assertIn("`Run`, `Event`, and `Skill` capacity bounds", ops)
        self.assertIn("HTTP `409`", ops)
        self.assertIn("`scripts/restore_backup.py --defer-scrub`", ops)
        self.assertIn(
            "does **not** reopen jobs that were already `complete` under an older `CLEANUP_RULES_VERSION`",
            ops,
        )
        self.assertIn("`job_id`", ops)
        self.assertIn("`last_error`", ops)
        self.assertIn("`revoke_cleanup_events`", ops)

        limits = " ".join((ROOT / "docs/known-limits.md").read_text(encoding="utf-8").split())
        self.assertNotIn("They are not reopened", limits)
        self.assertIn('"event":"cleanup_rules_reopen"', limits)
        self.assertIn("reopened to `pending`", limits)
        self.assertIn("without running automatically", limits)
        self.assertIn("do not loop `cleanup.continue`", limits)
        self.assertIn("`Run`, `Event`, and `Skill` capacity bounds", limits)
        self.assertIn("`--defer-scrub`", limits)
        self.assertIn("leaving older-version `complete` jobs in a backup for first startup", limits)
        self.assertIn("operations.md#continuing-reopened-cleanup-jobs", limits)
        self.assertGreaterEqual(limits.count("operations.md#continuing-reopened-cleanup-jobs"), 2)
        feedback_bullet = next(
            line
            for line in (ROOT / "docs/known-limits.md").read_text(encoding="utf-8").splitlines()
            if "Feedback or a skill proposal on a run, stopped by an earlier version" in line
        )
        self.assertIn("operations.md#continuing-reopened-cleanup-jobs", feedback_bullet)


if __name__ == "__main__":
    unittest.main()
