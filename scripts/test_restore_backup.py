"""Migration-prefix upgrade in scripts/restore_backup.py (AG-104, E08 / plan §11).

Pure Python. The fixtures execute the repository's migration files with sqlite3
and write the `_sqlx_migrations` rows the way sqlx 0.8.6 writes them, then build
an rsia.backup.v2 package the way `Store::backup` does (VACUUM INTO plus a
manifest read from the database). The real script runs as a subprocess.

These tests pin the prefix rule, the sqlx description and checksum derivation,
the one-transaction-per-migration upgrade and every rejection. The Rust test
crates/evo-storage/tests/restore_prefix_upgrade_v42.rs proves the upgraded
database equal to `Store::open` on ledgers the real sqlx migrator wrote.
"""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from scripts import restore_backup as restore

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/restore_backup.py"
MIGRATIONS = ROOT / "crates/evo-storage/migrations"
CURRENT = [1, 2, 4, 5, 6, 7, 8, 9, 10]
# The descriptions sqlx 0.8.6 derives from the current file names.
DESCRIPTIONS = {
    1: "runtime",
    2: "revoke graph",
    4: "replay worlds",
    5: "root budget",
    6: "revoke cleanup",
    7: "formal parent kind",
    8: "root stage plan",
    9: "memory substrate",
    10: "model routing",
}
# sqlx-sqlite 0.8.6 `ensure_migrations_table`.
LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
);
"""
NOT_A_PREFIX = "unsupported manifest migrations: not a prefix of the current migration set"
PREDATES = "backup predates the root budget ledger (0005); protected facts cannot be verified"
RECEIPT_KEYS = {
    "schema_version",
    "backup_manifest_sha256",
    "replayed_revoke_events",
    "isolated",
    "trusted_anchor",
    "receipt_scope",
    "new_namespaces",
}
ANCHOR_KEYS = {"path_local_only", "watermarks", "control_plane_digest", "verified_at", "scope"}


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


WATERMARKS = {"legacy-a": (3, sha256_text("legacy-a-3")), "legacy-b": (1, sha256_text("legacy-b-1"))}


def migration_file(version):
    (path,) = MIGRATIONS.glob(f"{version:04d}_*.sql")
    return path


def connect(path):
    if not path.exists():
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    con = sqlite3.connect(path, isolation_level=None)
    con.execute("PRAGMA foreign_keys=ON")
    return con


def sqlx_migrate(con, versions):
    """Apply `versions` the way sqlx 0.8.6 does: one transaction per file with its ledger row."""
    con.executescript(LEDGER_DDL)
    for version in versions:
        raw = migration_file(version).read_bytes()
        con.executescript("BEGIN;\n" + raw.decode())
        con.execute(
            "INSERT INTO _sqlx_migrations ( version, description, success, checksum, execution_time ) "
            "VALUES ( ?, ?, TRUE, ?, -1 )",
            (version, DESCRIPTIONS[version], hashlib.sha384(raw).digest()),
        )
        con.execute("COMMIT")
        con.execute("UPDATE _sqlx_migrations SET execution_time = 1000 WHERE version = ?", (version,))


def tombstone(source_id, seq, digest, reason="revoked before the backup", created_at=5):
    return {
        "id": source_id,
        "schema_version": "rsia.revoke_tombstone.v1",
        "source_kind": "run",
        "reason": reason,
        "watermark_seq": seq,
        "watermark_digest": digest,
        "created_at": created_at,
    }


def seed(con, versions):
    """Facts of every kind the restore reads, in two watermarked namespaces, with gapped rowids."""
    objects = [
        (8, "legacy-a", "artifact", "first", "owner-first", ' { "id" : "first", "v" : 1 } ', 19),
        (100, "legacy-a", "run", "run-1", "host", '{"id":"run-1","schema_version":"rsia.optimization.source.v1"}', 2),
        (117, "legacy-a", "budget", "budget-1", "admin", '{"id":"budget-1","limit":10}', 1),
        (
            134,
            "legacy-a",
            "artifact",
            "ledger-1",
            "admin",
            json.dumps(
                {
                    "id": "ledger-1",
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "record_kind": "exposure_ledger_v1",
                    "payload": {"spent": 1},
                }
            ),
            4,
        ),
        (151, "legacy-a", "tombstone", "run-0", "admin", json.dumps(tombstone("run-0", 2, sha256_text("legacy-a-2"))), 1),
        (900, "legacy-b", "evaluation", "eval-1", "owner-b", '{"id":"eval-1","score":0.5}', 7),
        (3, "legacy-b", "artifact", "shared", "owner-b", '{"id":"shared","v":"other namespace"}', 31),
    ]
    con.executemany(
        "INSERT INTO objects(rowid,namespace,kind,id,owner,body,revision) VALUES(?,?,?,?,?,?,?)", objects
    )
    for namespace, (seq, digest) in WATERMARKS.items():
        con.execute("INSERT INTO revoke_watermark VALUES(?,?,?)", (namespace, seq, digest))
    con.executescript(
        """
        INSERT INTO idempotency VALUES('legacy-a','actor','operation','key','payload','shared',' { "ok" : true } ',0);
        INSERT INTO audit(seq,namespace,payload,previous_hash,digest) VALUES(27,'legacy-a',' { "event" : "old" } ','previous','digest');
        INSERT INTO dependencies VALUES('legacy-a','artifact','first','run','run-1');
        INSERT INTO skill_fts(namespace,candidate_id,tokens) VALUES('legacy-a','shared','old tokens');
        """
    )
    if 4 in versions:
        con.execute("INSERT INTO replay_worlds VALUES('legacy-a','world',1,' { \"sealed\" : true } ')")
    if 5 in versions:
        con.executescript(
            """
            INSERT INTO root_budgets(billing_scope,root_budget_id,authorizing_namespace,currency,pricing_version,payment_subject,authorization_receipt_digest,per_call_cap_micros,total_limit_micros,spent_micros,reserved_micros,created_at)
             VALUES('scope','root','legacy-a','USD','price','payer','authorization',100,1000,11,7,123);
            INSERT INTO root_budget_namespaces VALUES('scope','legacy-a');
            INSERT INTO root_budget_dispatch_groups(billing_scope,dispatch_group_id,owner_namespace,created_at) VALUES('scope','group','legacy-a',123);
            INSERT INTO root_budget_calls(billing_scope,call_id,dispatch_group_id,namespace,stage,actual_input_digest,reserved_micros,state,lease_token,lease_epoch,lease_until,created_at)
             VALUES('scope','call','group','legacy-a','optimization','input',7,'reserved','lease',3,300,123);
            INSERT INTO root_budget_events(seq,billing_scope,call_id,event_kind,event_at,details) VALUES(41,'scope','call','reserved',123,' { "old" : true } ');
            """
        )
    if 6 in versions:
        con.executescript(
            """
            INSERT INTO revoke_cleanup_jobs(namespace,job_id,source_kind,source_id,watermark_seq,watermark_digest,state,created_at,updated_at)
             VALUES('legacy-a','cleanup','run','run-0',2,'watermark','pending',123,124);
            INSERT INTO revoke_cleanup_frontier(seq,namespace,job_id,node_kind,node_id) VALUES(61,'legacy-a','cleanup','artifact','first');
            INSERT INTO revoke_cleanup_events(seq,namespace,job_id,node_kind,node_id,event_kind,event_at,details)
             VALUES(71,'legacy-a','cleanup','artifact','first','queued',124,' { "old" : true } ');
            """
        )


def insert_memory_record(path, record_id, namespace="legacy-a"):
    con = connect(path)
    con.execute(
        "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,created_at_ms,updated_at_ms) "
        "VALUES('bank',?,'repo','main','development','epoch',1,1)",
        (namespace,),
    )
    con.execute(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,"
        "content_sha256,run_id,commit_seq,created_at_ms) "
        "VALUES(?,'bank','lineage',?,'project','working_fact','active','text',?,'run-1',1,1)",
        (record_id, "a" * 64, "b" * 64),
    )
    con.close()


def quoted(name):
    return '"' + name.replace('"', '""') + '"'


def database_image(path):
    """Schema SQL, the ledger without its timing columns, and every table's rows (with rowids)."""
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        schema = con.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
        ledger = con.execute(
            "SELECT quote(version),quote(description),quote(success),quote(checksum) FROM _sqlx_migrations ORDER BY version"
        ).fetchall()
        tables = {}
        for (table,) in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name<>'_sqlx_migrations' ORDER BY name"
        ).fetchall():
            columns = [row[0] for row in con.execute("SELECT name FROM pragma_table_info(?) ORDER BY cid", (table,))]
            try:
                con.execute(f"SELECT rowid FROM {quoted(table)} LIMIT 0")
                columns = ["rowid", *columns]
            except sqlite3.OperationalError:
                pass  # WITHOUT ROWID (FTS5 shadow tables)
            selected = ",".join(f"quote({column if column == 'rowid' else quoted(column)})" for column in columns)
            tables[table] = sorted(con.execute(f"SELECT {selected} FROM {quoted(table)}").fetchall())
        integrity = con.execute("PRAGMA integrity_check").fetchall()
        foreign_keys = con.execute("PRAGMA foreign_key_check").fetchall()
        return {"schema": schema, "ledger": ledger, "tables": tables, "integrity": integrity, "foreign_keys": foreign_keys}
    finally:
        con.close()


class Scenario:
    """A historical live database on `versions`, its backups, and anchors made from it."""

    def __init__(self, test, versions):
        self.base = Path(tempfile.mkdtemp(prefix="ag104-")).resolve()
        test.addCleanup(shutil.rmtree, self.base, True)
        self.versions = list(versions)
        self.history = self.base / "history.sqlite3"
        con = connect(self.history)
        sqlx_migrate(con, self.versions)
        seed(con, self.versions)
        con.close()

    def anchor(self, name="live", upgrade=True):
        """The current control plane: the live database after the binary upgrade."""
        directory = self.base / name
        directory.mkdir(mode=0o700)
        path = directory / "rsia.sqlite3"
        with self.history.open("rb") as reader, os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as writer:
            shutil.copyfileobj(reader, writer)
        if upgrade:
            con = connect(path)
            sqlx_migrate(con, [version for version in CURRENT if version not in self.versions])
            con.close()
        return path

    def backup(self, name="backup", *, db_sql=None, manifest=None):
        """VACUUM INTO and a manifest read from that database, like `Store::backup`.

        `db_sql` changes the copied database after the manifest's migration and
        watermark lists were read; `manifest` mutates the document."""
        directory = self.base / name
        directory.mkdir(mode=0o700)
        database = directory / "rsia.sqlite3"
        os.close(os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        con = connect(self.history)
        con.execute("VACUUM INTO ?", (str(database),))
        con.close()
        con = connect(database)
        migrations = [
            {"version": version, "description": description, "checksum_hex": bytes(checksum).hex(), "success": bool(success)}
            for version, description, checksum, success in con.execute(
                "SELECT version,description,checksum,success FROM _sqlx_migrations ORDER BY version"
            )
        ]
        watermarks = [
            {"namespace": namespace, "seq": seq, "digest": digest}
            for namespace, seq, digest in con.execute("SELECT namespace,seq,digest FROM revoke_watermark ORDER BY namespace")
        ]
        if db_sql:
            con.executescript(db_sql)
        con.close()
        data = database.read_bytes()
        schema_version = "rsia.backup.v3" if max(self.versions) >= 9 else "rsia.backup.v2"
        document = {
            "schema_version": schema_version,
            "complete": True,
            "database": {"path": "rsia.sqlite3", "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)},
            "blobs": [],
            "migrations": migrations,
            "watermarks": watermarks,
            "created_at": 1,
        }
        if manifest:
            manifest(document)
        with os.fdopen(os.open(
            directory / "backup-manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        ), "wb") as writer:
            writer.write(json.dumps(document, indent=2).encode())
        return directory

    def delta(self, backup, events=None, latest=None):
        """The exact revoke delta; `events`/`latest` replace legacy-a's tail."""
        manifest = (backup / "backup-manifest.json").read_bytes()
        namespaces = []
        for mark in json.loads(manifest)["watermarks"]:
            entry = {
                "namespace": mark["namespace"],
                "base_seq": mark["seq"],
                "base_digest": mark["digest"],
                "events": [],
                "latest_seq": mark["seq"],
                "latest_digest": mark["digest"],
            }
            if mark["namespace"] == "legacy-a" and events is not None:
                entry["events"] = events
                entry["latest_seq"], entry["latest_digest"] = latest
            namespaces.append(entry)
        path = backup.parent / f"{backup.name}-delta-{len(list(backup.parent.glob('*-delta-*')))}.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": "rsia.revoke_delta.v1",
                    "base_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                    "namespaces": namespaces,
                }
            )
        )
        return path

    def restore(self, backup, anchor, name="restored", delta=None):
        dest = self.base / name
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--backup", str(backup),
                "--dest", str(dest),
                "--revoke-delta", str(delta or self.delta(backup)),
                "--trusted-revocations-db", str(anchor),
                "--defer-scrub",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        return dest, result


class PrefixRuleTests(unittest.TestCase):
    def test_only_the_current_set_or_a_prefix_through_0005_is_restorable(self):
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5, 6, 7, 8, 9, 10]), [])
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5, 6, 7, 8, 9]), [10])
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5, 6, 7, 8]), [9, 10])
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5, 6, 7]), [8, 9, 10])
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5, 6]), [7, 8, 9, 10])
        self.assertEqual(restore.missing_migrations([1, 2, 4, 5]), [6, 7, 8, 9, 10])
        for versions in ([1, 2, 4], [1, 2], [1]):
            with self.assertRaisesRegex(restore.IsolationError, r"^backup predates the root budget ledger \(0005\); protected facts cannot be verified$"):
                restore.missing_migrations(versions)
        for versions in (
            [],
            [1, 2, 4, 5, 7],
            [1, 2, 4, 5, 6, 7, 999],
            [1, 2, 4, 5, 999],
            [2, 4, 5],
            [1, 2, 3, 4, 5],
            [1, 1, 2, 4, 5],
            [1, 2, 5, 4],
            [7],
        ):
            with self.assertRaisesRegex(restore.IsolationError, f"^{NOT_A_PREFIX}$"):
                restore.missing_migrations(versions)

    def test_descriptions_follow_the_sqlx_file_name_rule(self):
        self.assertEqual(restore.sqlx_description("0007_formal_parent_kind.sql"), "formal parent kind")
        self.assertEqual(restore.sqlx_description("0001_runtime.sql"), "runtime")
        # split once at "_"; trim_end_matches strips a repeated suffix; type suffixes
        self.assertEqual(restore.sqlx_description("12_a_b_c.sql"), "a b c")
        self.assertEqual(restore.sqlx_description("12_twice.sql.sql"), "twice")
        self.assertEqual(restore.sqlx_description("12_up_step.up.sql"), "up step")
        self.assertEqual(restore.sqlx_description("12_down_step.down.sql"), "down step")
        self.assertEqual(restore.sqlx_description("12_.sql"), "")

    def test_code_migrations_read_each_file_once_with_sqlx_checksums(self):
        code = restore.code_migrations()
        self.assertEqual(sorted(code), CURRENT)
        for version, (description, raw, checksum) in code.items():
            path = migration_file(version)
            self.assertEqual(description, DESCRIPTIONS[version])
            self.assertEqual(raw, path.read_bytes())
            self.assertEqual(checksum, hashlib.sha384(path.read_bytes()).hexdigest())
        self.assertEqual(restore.current_migrations(), {version: entry[2] for version, entry in code.items()})


class RecordedLedgerTests(unittest.TestCase):
    """A ledger recorded from sqlx 0.8.6 itself, which the Rust interop test also opens."""

    FIXTURE = ROOT / "crates/evo-storage/tests/fixtures/sqlx_0_8_6_ledger.sqlite3"

    def test_the_recorded_ledger_passes_the_restore_reader(self):
        expected = {v: c for v, c in restore.current_migrations().items() if v <= 8}
        con = sqlite3.connect(self.FIXTURE.as_uri() + "?mode=ro", uri=True)
        self.addCleanup(con.close)
        (ddl,) = con.execute("SELECT sql FROM sqlite_master WHERE name='_sqlx_migrations'").fetchone()
        self.assertEqual(ddl, LEDGER_DDL.strip().rstrip(";").replace("IF NOT EXISTS ", ""))
        restore.verify_db_schema(con, expected)
        with self.assertRaisesRegex(restore.IsolationError, "checksums differ"):
            restore.verify_db_schema(con, {**expected, 8: "00" * 48})
        rows = con.execute("SELECT version,description FROM _sqlx_migrations").fetchall()
        self.assertEqual(dict(rows), {v: DESCRIPTIONS[v] for v in expected})


class UpgradeStepTests(unittest.TestCase):
    def test_every_missing_migration_commits_in_its_own_transaction(self):
        scenario = Scenario(self, [1, 2, 4, 5])
        database = scenario.base / "copy.sqlite3"
        shutil.copyfile(scenario.history, database)
        con = connect(database)
        con.execute("CREATE TABLE objects_formal_parent(x)")  # makes 0007 fail
        objects_sql = con.execute("SELECT sql FROM sqlite_master WHERE name='objects'").fetchone()
        con.close()
        with self.assertRaisesRegex(sqlite3.OperationalError, "objects_formal_parent already exists"):
            restore.apply_missing_migrations(database, [1, 2, 4, 5])
        con = connect(database)
        # 0006 and its ledger row committed; 0007 rolled back as a whole.
        self.assertEqual([row[0] for row in con.execute("SELECT version FROM _sqlx_migrations ORDER BY version")], [1, 2, 4, 5, 6])
        self.assertIsNotNone(con.execute("SELECT 1 FROM sqlite_master WHERE name='revoke_cleanup_jobs'").fetchone())
        self.assertEqual(con.execute("SELECT sql FROM sqlite_master WHERE name='objects'").fetchone(), objects_sql)
        self.assertEqual(con.execute("SELECT count(*) FROM objects_formal_parent").fetchone(), (0,))
        self.assertFalse(Path(str(database) + "-journal").exists())
        con.close()

    def test_a_migration_that_ends_its_own_transaction_is_refused(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        database = scenario.base / "copy.sqlite3"
        shutil.copyfile(scenario.history, database)
        code = restore.code_migrations()
        rogue = b"CREATE TABLE rogue(x);\nCOMMIT;\n"
        code[7] = (code[7][0], rogue, hashlib.sha384(rogue).hexdigest())
        with mock.patch.object(restore, "code_migrations", return_value=code):
            with self.assertRaisesRegex(restore.IsolationError, "^migration 7 ended its own transaction$"):
                restore.apply_missing_migrations(database, [1, 2, 4, 5, 6])
        con = connect(database)
        self.assertEqual([row[0] for row in con.execute("SELECT version FROM _sqlx_migrations ORDER BY version")], [1, 2, 4, 5, 6])
        con.close()

    def test_the_current_set_is_not_touched(self):
        scenario = Scenario(self, CURRENT)
        before = scenario.history.read_bytes()
        self.assertEqual(restore.apply_missing_migrations(scenario.history, CURRENT), [])
        self.assertEqual(scenario.history.read_bytes(), before)


class RestoreTests(unittest.TestCase):
    def assert_restored(self, dest, result, events, applied, new=(), upgraded_from=None, *, deferred=True):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        named = "".join(f"NEW_NAMESPACE {json.dumps(namespace)}\n" for namespace in new)
        expected_prefix = f"{named}RESTORE_OK events={events} migrations_applied={applied}\n"
        if deferred:
            self.assertTrue(result.stdout.startswith(expected_prefix), result.stdout)
            tail = result.stdout[len(expected_prefix):]
            self.assertTrue(tail.startswith("SCRUB_DEFERRED "), result.stdout)
            self.assertIn("service cannot start until offline scrub completes", tail)
            self.assertIn(f"rsia restore-scrub --data-dir {dest}", tail)
            self.assertEqual(len(tail.splitlines()), 1)
        else:
            self.assertEqual(result.stdout, expected_prefix)
        con = sqlite3.connect((dest / "rsia.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)
        try:
            marker = con.execute("PRAGMA user_version").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(marker, restore.RESTORE_SCRUB_PENDING_USER_VERSION if deferred else 0)
        receipt = json.loads((dest / "restore.json").read_text())
        if upgraded_from is None and applied != "none" and "9" in applied.split(","):
            upgraded_from = "rsia.backup.v2"
        expected_keys = RECEIPT_KEYS | ({"upgraded_from"} if upgraded_from is not None else set())
        self.assertEqual(set(receipt), expected_keys)
        self.assertEqual(set(receipt["trusted_anchor"]), ANCHOR_KEYS)
        self.assertEqual(receipt["schema_version"], "rsia.restore_receipt.v3")
        self.assertEqual(receipt["new_namespaces"], list(new))
        if upgraded_from is not None:
            self.assertEqual(receipt["upgraded_from"], upgraded_from)
        self.assertEqual(receipt["replayed_revoke_events"], events)
        self.assertIs(receipt["isolated"], False)

    def assert_isolated(self, scenario, dest, result, reason):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, f"ISOLATE {reason}; not mounting\n")
        self.assertFalse(dest.exists())
        leftovers = [path.name for path in scenario.base.iterdir() if path.name.startswith(f".{dest.name}.restore-")]
        self.assertEqual(leftovers, [])

    def test_a_0006_backup_is_upgraded_before_publication_and_equals_the_upgraded_anchor(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        backup = scenario.backup()
        anchor = scenario.anchor()
        dest, result = scenario.restore(backup, anchor)
        self.assert_restored(dest, result, 0, "7,8,9,10")
        self.assertEqual(sorted(path.name for path in dest.iterdir()), ["restore.json", "restore.migrations.json", "rsia.sqlite3"])
        record = (dest / "restore.migrations.json").read_text()
        self.assertTrue(record.endswith("\n"))
        self.assertEqual(
            json.loads(record),
            {
                "schema": "rsia.restore_migrations.v1",
                "source_versions": [1, 2, 4, 5, 6],
                "applied": [
                    {"version": 7, "checksum_sha384": hashlib.sha384(migration_file(7).read_bytes()).hexdigest()},
                    {"version": 8, "checksum_sha384": hashlib.sha384(migration_file(8).read_bytes()).hexdigest()},
                    {"version": 9, "checksum_sha384": hashlib.sha384(migration_file(9).read_bytes()).hexdigest()},
                    {"version": 10, "checksum_sha384": hashlib.sha384(migration_file(10).read_bytes()).hexdigest()},
                ],
                "current_versions": CURRENT,
                "upgraded_from": "rsia.backup.v2",
            },
        )
        self.assertEqual(list(json.loads(record)), ["schema", "source_versions", "applied", "current_versions", "upgraded_from"])
        restored, upgraded = database_image(dest / "rsia.sqlite3"), database_image(anchor)
        self.assertEqual(restored, upgraded)
        self.assertEqual(restored["integrity"], [("ok",)])
        self.assertEqual(restored["foreign_keys"], [])
        # The backup's ledger rows are kept byte for byte; the new row is written like sqlx's.
        con = sqlite3.connect(dest / "rsia.sqlite3")
        old = sqlite3.connect(backup / "rsia.sqlite3")
        everything = "SELECT version,description,installed_on,success,checksum,execution_time FROM _sqlx_migrations"
        self.assertEqual(con.execute(everything + " WHERE version<7 ORDER BY version").fetchall(), old.execute(everything + " ORDER BY version").fetchall())
        row = con.execute(
            "SELECT version,description,typeof(installed_on),typeof(success),success,typeof(checksum),length(checksum),typeof(execution_time),execution_time>=0 FROM _sqlx_migrations WHERE version=7"
        ).fetchone()
        self.assertEqual(row, (7, "formal parent kind", "text", "integer", 1, "blob", 48, "integer", 1))
        self.assertEqual(
            con.execute("SELECT rowid,namespace,kind,id,owner,body,revision FROM objects ORDER BY rowid").fetchall(),
            old.execute("SELECT rowid,namespace,kind,id,owner,body,revision FROM objects ORDER BY rowid").fetchall(),
        )
        con.close()
        old.close()
        # The backup itself was only read.
        self.assertEqual(sorted(path.name for path in backup.iterdir()), ["backup-manifest.json", "rsia.sqlite3"])

    def test_a_0005_backup_replays_a_later_revocation_after_the_upgrade(self):
        scenario = Scenario(self, [1, 2, 4, 5])
        backup = scenario.backup()
        anchor = scenario.anchor()
        base_seq, base_digest = WATERMARKS["legacy-a"]
        latest_digest = sha256_text("legacy-a-4")
        body = json.dumps(tombstone("run-1", base_seq + 1, latest_digest, "revoked after the backup", 9))
        con = connect(anchor)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone','run-1','admin',?)", (body,))
        con.execute("UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace='legacy-a'", (base_seq + 1, latest_digest))
        con.close()
        event = {
            "seq": base_seq + 1,
            "previous_digest": base_digest,
            "digest": latest_digest,
            "source_kind": "run",
            "source_id": "run-1",
            "tombstone_digest": sha256_text(body),
            "reason": "revoked after the backup",
            "created_at": 9,
        }
        delta = scenario.delta(backup, [event], (base_seq + 1, latest_digest))
        dest, result = scenario.restore(backup, anchor, delta=delta)
        self.assert_restored(dest, result, 1, "6,7,8,9,10")
        self.assertEqual(json.loads((dest / "restore.migrations.json").read_text())["applied"], [
            {"version": 6, "checksum_sha384": hashlib.sha384(migration_file(6).read_bytes()).hexdigest()},
            {"version": 7, "checksum_sha384": hashlib.sha384(migration_file(7).read_bytes()).hexdigest()},
            {"version": 8, "checksum_sha384": hashlib.sha384(migration_file(8).read_bytes()).hexdigest()},
            {"version": 9, "checksum_sha384": hashlib.sha384(migration_file(9).read_bytes()).hexdigest()},
            {"version": 10, "checksum_sha384": hashlib.sha384(migration_file(10).read_bytes()).hexdigest()},
        ])
        con = sqlite3.connect(dest / "rsia.sqlite3")
        self.assertEqual(con.execute("SELECT version FROM _sqlx_migrations ORDER BY version").fetchall(), [(v,) for v in CURRENT])
        self.assertEqual(con.execute("SELECT seq,digest FROM revoke_watermark WHERE namespace='legacy-a'").fetchone(), (base_seq + 1, latest_digest))
        self.assertEqual(
            json.loads(con.execute("SELECT body FROM objects WHERE namespace='legacy-a' AND kind='tombstone' AND id='run-1'").fetchone()[0]),
            json.loads(body),
        )
        self.assertEqual(con.execute("SELECT source_id,state FROM revoke_cleanup_jobs").fetchall(), [("run-1", "pending")])
        self.assertEqual(con.execute("SELECT count(*) FROM revoke_cleanup_frontier").fetchone(), (3,))
        self.assertEqual(con.execute("SELECT event_kind FROM revoke_cleanup_events").fetchall(), [("logical_block_restored",)])
        con.close()

    def test_a_current_set_backup_is_restored_as_before(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        dest, result = scenario.restore(backup, anchor)
        self.assert_restored(dest, result, 0, "none")
        self.assertEqual(sorted(path.name for path in dest.iterdir()), ["restore.json", "rsia.sqlite3"])
        restored_bytes = (dest / "rsia.sqlite3").read_bytes()
        backup_bytes = (backup / "rsia.sqlite3").read_bytes()
        # Only the 100-byte SQLite header changes (PRAGMA user_version=1 + change counter);
        # every table, index, and page beyond the header is byte-for-byte identical.
        self.assertEqual(restored_bytes[100:], backup_bytes[100:])
        self.assertEqual(database_image(dest / "rsia.sqlite3"), database_image(backup / "rsia.sqlite3"))

    def test_a_gap_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4, 5, 7])
        dest, result = scenario.restore(scenario.backup(), scenario.anchor())
        self.assert_isolated(scenario, dest, result, NOT_A_PREFIX)

    def test_an_unknown_future_version_is_isolated(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup(
            db_sql="INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) VALUES(999,'future',TRUE,zeroblob(48),0)",
            manifest=lambda m: m["migrations"].append({"version": 999, "description": "future", "checksum_hex": "00" * 48, "success": True}),
        )
        dest, result = scenario.restore(backup, scenario.anchor())
        self.assert_isolated(scenario, dest, result, NOT_A_PREFIX)

    def test_a_prefix_older_than_0005_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4])
        dest, result = scenario.restore(scenario.backup(), scenario.anchor())
        self.assert_isolated(scenario, dest, result, PREDATES)

    def test_a_changed_checksum_inside_the_prefix_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        anchor = scenario.anchor()
        tamper = "UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=1"
        # recorded in both the database and the manifest, as a backup of that database would
        both = scenario.backup("both", db_sql=tamper, manifest=lambda m: m["migrations"][0].update(checksum_hex="00" * 48))
        dest, result = scenario.restore(both, anchor, "restored-both")
        self.assert_isolated(scenario, dest, result, "manifest migration checksums differ from current code")
        # only in the database
        database_only = scenario.backup("database-only", db_sql=tamper)
        dest, result = scenario.restore(database_only, anchor, "restored-database-only")
        self.assert_isolated(scenario, dest, result, "database migration checksums differ from current code")

    def test_an_unsuccessful_migration_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        anchor = scenario.anchor()
        failed = "UPDATE _sqlx_migrations SET success=0 WHERE version=5"
        both = scenario.backup("both", db_sql=failed, manifest=lambda m: m["migrations"][3].update(success=False))
        dest, result = scenario.restore(both, anchor, "restored-both")
        self.assert_isolated(scenario, dest, result, "migration is not successful")
        database_only = scenario.backup("database-only", db_sql=failed)
        dest, result = scenario.restore(database_only, anchor, "restored-database-only")
        self.assert_isolated(scenario, dest, result, "backup database has an unsuccessful migration")

    def test_a_manifest_that_disagrees_with_its_database_is_isolated(self):
        current = Scenario(self, CURRENT)
        backup = current.backup(manifest=lambda m: m["migrations"].pop())
        dest, result = current.restore(backup, current.anchor())
        self.assert_isolated(current, dest, result, "backup database migrations differ from its manifest")
        prefix = Scenario(self, [1, 2, 4, 5, 6])
        backup = prefix.backup(
            manifest=lambda m: m["migrations"].append(
                {
                    "version": 7,
                    "description": DESCRIPTIONS[7],
                    "checksum_hex": hashlib.sha384(migration_file(7).read_bytes()).hexdigest(),
                    "success": True,
                }
            )
        )
        dest, result = prefix.restore(backup, prefix.anchor())
        self.assert_isolated(prefix, dest, result, "backup database migrations differ from its manifest")

    def test_an_anchor_on_a_prefix_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        backup = scenario.backup()
        dest, result = scenario.restore(backup, scenario.anchor("stale-anchor", upgrade=False))
        self.assert_isolated(scenario, dest, result, "database migration checksums differ from current code")
        # the same backup against an upgraded anchor is restorable
        dest, result = scenario.restore(backup, scenario.anchor(), "restored-current-anchor")
        self.assert_restored(dest, result, 0, "7,8,9,10")

    def test_a_migration_that_fails_on_the_copy_is_isolated(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        backup = scenario.backup(db_sql="CREATE TABLE objects_formal_parent(x)")
        dest, result = scenario.restore(backup, scenario.anchor())
        self.assert_isolated(scenario, dest, result, "table objects_formal_parent already exists")


    def test_service_run_archive_restores_and_an_older_backup_is_refused(self):
        import re
        rust = (ROOT / "crates/evo-storage/src/lifecycle.rs").read_text()
        self.assertIn("PROTECTED_ARCHIVE_SCHEMA_VERSIONS: [&str; 1] = [SERVICE_RUN_ARCHIVE_SCHEMA];", rust)
        source = (ROOT / "crates/evo-storage/src/memory/run_archive.rs").read_text()
        schema = re.search(r'SERVICE_RUN_ARCHIVE_SCHEMA: &str = "([^"]+)";', source).group(1)
        present = {"id":"service","owner":"agent","goal":"g","snapshot_id":"snap","improver_version":"unavailable","capabilities":[],"status":"prepared","source":"trusted_host_snapshot","created_at":1}
        archived = {"schema_version":schema,"id":"service","owner":"agent","snapshot_id":"snap","created_at":1,"original_sha256":sha256_text(json.dumps(present)),"archived_at_ms":2}
        scenario = Scenario(self, CURRENT)
        con = connect(scenario.history)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','artifact','service','agent',?)", (json.dumps(present),))
        con.close()
        older = scenario.backup("older")
        con = connect(scenario.history)
        con.execute("UPDATE objects SET body=? WHERE id='service'", (json.dumps(archived),))
        con.close()
        anchor = scenario.anchor()
        backup = scenario.backup("archived")
        dest, result = scenario.restore(backup, anchor, "archived-restore")
        self.assert_restored(dest, result, 0, "none")
        con = connect(dest / "rsia.sqlite3")
        self.assertEqual(json.loads(con.execute("SELECT body FROM objects WHERE id='service'").fetchone()[0]), archived)
        con.close()
        dest, result = scenario.restore(older, anchor, "older-restore")
        self.assert_isolated(scenario, dest, result, "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup")

    def test_current_proposal_restore_protection_matches_rust(self):
        import re
        rust=(ROOT / "crates/evo-storage/src/lifecycle.rs").read_text()
        body=re.search(r"PROTECTED_ACTION_SCHEMA_VERSIONS: \[&str; 14\] = \[(.*?)\];",rust,re.S).group(1)
        schemas=re.findall(r'"([^"]+)"',body)
        self.assertEqual(len(schemas),14)
        self.assertEqual(schemas[11],"rsia.monitoring.consolidation_proposal.v2")
        self.assertEqual(schemas[12],"rsia.management_job.v2")
        self.assertEqual(schemas[-1],"rsia.practice_attempt_set.v2")
        self.assertEqual(schemas[-3:],["rsia.monitoring.consolidation_proposal.v2","rsia.management_job.v2","rsia.practice_attempt_set.v2"])
        con=sqlite3.connect(":memory:")
        self.addCleanup(con.close)
        con.execute("CREATE TABLE objects(namespace,kind,id,body)")
        for index,schema in enumerate(schemas):
            con.execute("INSERT INTO objects VALUES('n','artifact',?,?)",(str(index),json.dumps({"id":str(index),"schema_version":schema,"content":"fixture content"})))
        facts=restore.protected_facts(con,{"n"})
        self.assertEqual(len(facts),14)
        self.assertEqual({fact[3]["schema_version"] for fact in facts},set(schemas))

    def test_practice_v2_stage_v2_restore_protection_and_tamper_isolation(self):
        scenario=Scenario(self,CURRENT)
        con=connect(scenario.history)
        raw={"practice-v1":'{"id":"practice-v1","schema_version":"rsia.practice_attempt_set.v1","attempts":[]}',
             "practice-v2":'{"id":"practice-v2","schema_version":"rsia.practice_attempt_set.v2","state":"running","started":{"request_id":"bound-request"}}',
             "stage-v1":'{"artifact_id":"stage-v1","schema_version":"rsia.optimization.stage_fact.v1","payload":{"legacy":true}}',
             "stage-v2":'{"artifact_id":"stage-v2","schema_version":"rsia.optimization.stage_fact.v2","payload":{"job_scope":{"job_id":"bound-job","groups":[]}}}'}
        for identity,body in raw.items():
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','artifact',?,'admin',?)",(identity,body))
        con.close()
        anchor=scenario.anchor()
        before=database_image(anchor)
        backup=scenario.backup("healthy-practice-stage")
        dest,result=scenario.restore(backup,anchor,"healthy-practice-stage-restore")
        self.assert_restored(dest,result,0,"none")
        con=connect(dest / "rsia.sqlite3")
        for identity,body in raw.items():
            self.assertEqual(con.execute("SELECT body FROM objects WHERE id=?",(identity,)).fetchone()[0],body)
        con.close()
        for identity,path in (("practice-v2","$.started.request_id"),("stage-v2","$.payload.job_scope.job_id")):
            changed=scenario.backup("changed-"+identity,db_sql="UPDATE objects SET body=json_set(body,'"+path+"','substituted') WHERE id='"+identity+"'")
            dest,result=scenario.restore(changed,anchor,"refused-"+identity)
            self.assert_isolated(scenario,dest,result,"consumed query/alpha/dispatch/accounting facts changed; make a fresh backup")
            self.assertEqual(database_image(anchor),before)

    def test_current_proposal_tamper_isolates_restore(self):
        scenario=Scenario(self,CURRENT)
        con=connect(scenario.history)
        for suffix in ("v1","v2"):
            body=json.dumps({"id":"proposal-"+suffix,"schema_version":"rsia.monitoring.consolidation_proposal."+suffix,"payload":"original source-derived content"})
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','artifact',?,'admin',?)",("proposal-"+suffix,body))
        con.close()
        anchor=scenario.anchor()
        backup=scenario.backup("healthy-proposals")
        dest,result=scenario.restore(backup,anchor,"healthy-proposal-restore")
        self.assert_restored(dest,result,0,"none")
        changed=scenario.backup("changed-proposal",db_sql="UPDATE objects SET body=json_set(body,'$.payload','changed source-derived content') WHERE id='proposal-v2'")
        before=database_image(anchor)
        dest,result=scenario.restore(changed,anchor,"refused-proposal-restore")
        self.assert_isolated(scenario,dest,result,"consumed query/alpha/dispatch/accounting facts changed; make a fresh backup")
        self.assertEqual(database_image(anchor),before)

    def test_current_host_raw_precision_refusal_preserves_old_restore_bytes(self):
        scenario=Scenario(self,CURRENT)
        # Complete reviewed source/manifest/extraction, with the exact typed
        # field order that the Rust producer fingerprints. This grants no role.
        declaration={"name":"option","value_type":"object","enum_values":[],"default":{"kind":"value","value":{"decimal":0.1}}}
        original=json.dumps({"schema_version":"rsia.host_reviewed_declarations.v1","host":"restore-host","host_version":"1","declarations":[declaration]},separators=(",",":"))
        source={"schema_version":"rsia.host_source_envelope.v1","source_kind":"reviewed_fixture","source_schema":"rsia.host_reviewed_declarations.v1","extractor_version":"rsia.host_reviewed_declarations.extractor.v1","original_utf8":original}
        encoded=lambda v:json.dumps(v,ensure_ascii=False,separators=(",",":"))
        digest=lambda v:sha256_text(encoded(v))
        item={"name":"option","coverage":"unsupported","mapped_field":None,"consumer":None,"reason":"restore content control","renamed_from":None,"test_ref":None,"capability":None,
            "value_type":"object","enum_values":[],"default":declaration["default"]}
        manifest={"schema_version":"rsia.host_surface.v2","host":"restore-host","host_version":"1","adapter_version":"1","source_kind":"reviewed_fixture",
            "source_schema":source["source_schema"],"extractor_version":source["extractor_version"],"source_envelope_digest":digest(source),"source_digest":sha256_text(original),"items":[item],"retired":[]}
        body={"id":"host-new","schema_version":"rsia.host_surface_record.v2","manifest":manifest,"manifest_digest":digest(manifest),"source":source,
            "extracted":["option"],"extracted_typed":[declaration],"predecessor_surface_id":None,
            "upgrade_diff":{key:["option"] if key=="added" else [] for key in ("added","removed","renamed","type_changed","enum_changed","default_changed","mapping_changed","legacy_untyped")}}
        current=encoded(body)
        legacy='{"id":"host-old","schema_version":"rsia.host_surface_record.v1","default":{"kind":"value","value":0.100000000000000001}}'
        con=connect(scenario.history)
        for identity,raw in (("host-old",legacy),("host-new",current)):
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','artifact',?,'admin',?)",(identity,raw))
        con.close()
        anchor=scenario.anchor()
        backup=scenario.backup("healthy-host-raw")
        dest,result=scenario.restore(backup,anchor,"healthy-host-restore")
        self.assert_restored(dest,result,0,"none")
        con=connect(dest / "rsia.sqlite3")
        self.assertEqual(con.execute("SELECT body FROM objects WHERE id='host-old'").fetchone()[0],legacy)
        self.assertEqual(con.execute("SELECT body FROM objects WHERE id='host-new'").fetchone()[0],current)
        con.close()
        before_anchor=database_image(anchor)
        escaped_duplicate=original.replace('"decimal":0.1','"decimal":0.1,"\\u0064ecimal":0.1')
        with self.assertRaisesRegex(restore.IsolationError,"duplicate JSON object key"):
            restore.read_host_json_tokens(escaped_duplicate)
        faults={"outer-precision":current.replace('"decimal":0.1','"decimal":0.100000000000000001',1)}
        for fault,raw_source in {
            "source-precision":original.replace("0.1","0.100000000000000001"),
            "source-escaped-key":original.replace('"decimal":0.1','"decimal":0.1,"\\u0064ecimal":0.1'),
            "source-mismatch":original.replace("0.1","0.2"),
            "source-resource":original.replace("0.1","["*257+"0"+"]"*257),
        }.items():
            changed=json.loads(current);changed["source"]["original_utf8"]=raw_source;faults[fault]=encoded(changed)
        wrong=json.loads(current);wrong["id"]="another-physical-id"
        with self.assertRaisesRegex(restore.IsolationError,"invalid current host raw JSON"):
            restore.read_current_host_raw(encoded(wrong),"legacy-a","artifact","host-new")
        for fault,damaged in faults.items():
            with self.subTest(fault=fault):
                self.assertNotEqual(damaged,current)
                con=connect(scenario.history)
                con.execute("UPDATE objects SET body=? WHERE id='host-new'",(damaged,));con.close()
                changed=scenario.backup("damaged-host-"+fault)
                before_backup=database_image(changed / "rsia.sqlite3")
                dest,result=scenario.restore(changed,anchor,"refused-host-"+fault)
                self.assert_isolated(scenario,dest,result,"invalid current host raw JSON")
                self.assertEqual(database_image(anchor),before_anchor)
                self.assertEqual(database_image(changed / "rsia.sqlite3"),before_backup)

    def test_restore_refuses_trace_export_history_rollback(self):
        # AG-175: rsia.trace_export.v1 records and their rsia.redacted.v1
        # tombstones are consumed facts. A backup that rolls that history back
        # (either row missing, or the tombstone reshaped) is isolated exactly
        # like the other consumed accounting facts.
        def member(path,digest,size):
            return {"path":path,"digest_sha256":digest,"size_bytes":size}

        candidate_digest=sha256_text("trace-export-candidate")
        delivery={
            "receipt_digest":sha256_text("trace-export-receipt"),
            "local_export_ref":"trace-exports/%s/restore-export"%sha256_text("legacy-a"),
            "remote_erasure_disclaimer":"remote erasure of downloaded copies cannot be guaranteed"}
        record={
            "schema_version":"rsia.trace_export.v1",
            "id":"trace-export-6b1f2a9c0d4e5f60718293a4",
            "export_id":"restore-export",
            "phase":"delivered",
            "prepare_job_id":"management-job-prepare",
            "publish_job_id":"management-job-publish",
            "candidate_digest":candidate_digest,
            "members":[
                member("traces/0000.json",sha256_text("member-0"),32),
                member("manifest.json",sha256_text("manifest"),32)],
            "delivery":delivery,
            "local_cost":{"wall_seconds":1,"bytes":64},
            "source_snapshots":[],
            "owner_actor":"admin",
            "created_at":1,
            "updated_at":2}
        record_body=json.dumps(record)
        # The one tombstone shape the Rust lifecycle redaction constructs
        # (redacted_object_body): identity, the replaced digest and exactly the
        # retained metadata of a delivered export.
        tombstone={
            "id":"trace-export-9c3e5a7b1d2f40618273a4b5",
            "schema_version":"rsia.redacted.v1",
            "state":"source_revoked",
            "original_kind":"artifact",
            "original_schema":"rsia.trace_export.v1",
            "original_digest":sha256_text("revoked export record body"),
            "metadata":{
                "export_id":"revoked-export",
                "phase":"delivered",
                "prepare_job_id":"management-job-prepare",
                "publish_job_id":"management-job-publish",
                "candidate_digest":candidate_digest,
                "delivery":delivery,
                "owner_actor":"admin"}}
        scenario=Scenario(self,CURRENT)
        con=connect(scenario.history)
        for body in (record_body,json.dumps(tombstone)):
            con.execute(
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','artifact',?,'admin',?)",
                (json.loads(body)["id"],body))
        con.close()
        anchor=scenario.anchor()
        # An intact history restores; both rows survive the copy untouched.
        healthy=scenario.backup("healthy-trace-history")
        dest,result=scenario.restore(healthy,anchor,"healthy-trace-restore")
        self.assert_restored(dest,result,0,"none")
        restored=sqlite3.connect(dest / "rsia.sqlite3")
        try:
            kept=dict(restored.execute(
                "SELECT id,body FROM objects WHERE id IN (?,?)",
                (record["id"],tombstone["id"])).fetchall())
        finally:
            restored.close()
        self.assertEqual(kept[record["id"]],record_body)
        self.assertEqual(kept[tombstone["id"]],json.dumps(tombstone))
        # Every rollback of that history is refused against the live anchor.
        rollbacks={
            "whole-history":"DELETE FROM objects WHERE id IN ('%s','%s')"%(record["id"],tombstone["id"]),
            "delivered-record-only":"DELETE FROM objects WHERE id='%s'"%record["id"],
            "redacted-tombstone-only":"DELETE FROM objects WHERE id='%s'"%tombstone["id"]}
        before_anchor=database_image(anchor)
        for name,sql in rollbacks.items():
            with self.subTest(rollback=name):
                rolled_back=scenario.backup(f"rolled-back-{name}",db_sql=sql)
                before_backup=database_image(rolled_back / "rsia.sqlite3")
                dest,result=scenario.restore(rolled_back,anchor,f"refused-{name}")
                self.assert_isolated(scenario,dest,result,
                    "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup")
                self.assertEqual(database_image(anchor),before_anchor)
                self.assertEqual(database_image(rolled_back / "rsia.sqlite3"),before_backup)
        # A reshaped tombstone is isolated by the trace_redacted segment itself,
        # before any comparison can treat it as an unknown schema.
        reshaped=scenario.backup("reshaped-tombstone",
            db_sql="UPDATE objects SET body=json_set(body,'$.state','other') WHERE id='%s'"%tombstone["id"])
        dest,result=scenario.restore(reshaped,anchor,"refused-reshaped")
        self.assert_isolated(scenario,dest,result,"trace export redaction shape differs")


def _host_database_family(path):
    path=Path(path)
    family={}
    for suffix in ("","-wal","-shm"):
        member=Path(str(path)+suffix)
        if not member.exists():
            assert suffix
            continue
        assert member.is_file() and not member.is_symlink()
        family[suffix]=(member.stat().st_mode,member.read_bytes())
    return family


def _host_private_database_image(path):
    # Opening a read-only WAL database can update SHM. Observe a complete
    # private family copy and prove the original bytes/permissions unchanged.
    path=Path(path);before=_host_database_family(path)
    with tempfile.TemporaryDirectory(prefix="host-raw-observer-") as private:
        copy=Path(private)/path.name
        for suffix,(mode,raw) in before.items():
            member=Path(str(copy)+suffix);member.write_bytes(raw);member.chmod(mode)
        image=database_image(copy)
    assert _host_database_family(path)==before
    return image,before


@contextmanager
def _host_anchor_read_observer(test,path):
    """Attribute this closed-Store fixture's WAL setup, then restore its cold image."""
    path=Path(path);cold_family=_host_database_family(path)
    test.assertEqual(set(cold_family),{""},"existing anchor WAL/SHM must remain untouched")
    cold=_host_private_database_image(path)
    test.assertEqual(cold[1],cold_family)
    diagnostic={"cold":{suffix:{"mode":mode,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        for suffix,(mode,raw) in cold_family.items()}}
    observer=sqlite3.connect(path.resolve().as_uri()+"?mode=rw",uri=True,isolation_level=None)
    try:
        observer.execute("PRAGMA query_only=ON")
        observer.execute("BEGIN")
        observer.execute("SELECT count(*) FROM sqlite_master").fetchone()
        warm=_host_private_database_image(path)
        diagnostic["warm"]={suffix:{"mode":mode,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
            for suffix,(mode,raw) in warm[1].items()}
        test.assertEqual(warm[0],cold[0],"observer setup changed the complete logical image")
        test.assertEqual(warm[1][""],cold_family[""],"observer setup changed main DB bytes/permissions")
        try:
            yield warm,diagnostic
        finally:
            test.assertEqual(_host_private_database_image(path),warm,
                "CLI changed the complete warm anchor image: "+repr(diagnostic))
    finally:
        observer.close()
        closed=_host_private_database_image(path)
        diagnostic["closed"]={suffix:{"mode":mode,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
            for suffix,(mode,raw) in closed[1].items()}
        test.assertEqual(closed,cold,"observer close did not restore the cold full family: "+repr(diagnostic))


def _host_backup_image(path):
    image={}
    for member in sorted(Path(path).rglob("*")):
        assert not member.is_symlink()
        image[str(member.relative_to(path))]=(member.is_dir(),member.stat().st_mode,None if member.is_dir() else member.read_bytes())
    return image


def _host_rewrite_backup(backup,identity,wire):
    database=backup/"rsia.sqlite3"
    con=connect(database)
    try:
        changed=con.execute("UPDATE objects SET body=? WHERE namespace='name-coverage' AND kind='artifact' AND id=?",(wire,identity))
        assert changed.rowcount==1
    finally:
        con.close()
    manifest_path=backup/"backup-manifest.json"
    manifest=json.loads(manifest_path.read_text())
    raw=database.read_bytes()
    manifest["database"]["sha256"]=hashlib.sha256(raw).hexdigest()
    manifest["database"]["bytes"]=len(raw)
    manifest_path.write_text(json.dumps(manifest,indent=2)+"\n")


# Actual Rust producer bytes, including all six exported fields.
RUST_CURRENT_HOST_MARKER_BYTES = b'{"manifest_wire":"{\\"schema_version\\":\\"rsia.host_surface.v2\\",\\"host\\":\\"reference\\",\\"host_version\\":\\"0.1.0\\",\\"adapter_version\\":\\"r8-9\\",\\"source_kind\\":\\"reviewed_fixture\\",\\"source_schema\\":\\"rsia.host_reviewed_declarations.v1\\",\\"extractor_version\\":\\"rsia.host_reviewed_declarations.extractor.v1\\",\\"source_envelope_digest\\":\\"0ccd87b4fc71dd55c8cdfa719712d6beb2cbd62f278df453cfdfb1a7eae9e137\\",\\"source_digest\\":\\"c156ec7bdc91a14c3e4b35dad968ccfe48dfc81ce9d75bcf2145abb231d482f5\\",\\"items\\":[{\\"name\\":\\"enabled\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":true}},{\\"name\\":\\"disabled\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":false}},{\\"name\\":\\"count\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"integer\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":1}},{\\"name\\":\\"mode\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"enum\\",\\"enum_values\\":[\\"a\\",\\"b\\"],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"b\\"}},{\\"name\\":\\"reserved\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":null},\\"kind\\":\\"value\\",\\"value\\":null}}},{\\"name\\":\\"numbers\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"exponent_high\\":1e+16,\\"exponent_low\\":1e-6,\\"fixed_high\\":1000000000000000.0,\\"fixed_low\\":0.00001,\\"flags\\":[true,false,{\\"on\\":true}],\\"fraction\\":0.1,\\"large_int\\":1e+21,\\"negative_zero\\":-0.0,\\"one\\":1.0,\\"zero\\":-0.0}}},{\\"name\\":\\"boundary\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"string\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\"}},{\\"name\\":\\"compact_numbers\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"n\\":[1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16]}}},{\\"name\\":\\"raw_zeros\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"zero_0\\":0.0,\\"zero_1\\":-0.0,\\"zero_10\\":0.0,\\"zero_11\\":-0.0,\\"zero_2\\":0.0,\\"zero_3\\":-0.0,\\"zero_4\\":0.0,\\"zero_5\\":-0.0,\\"zero_6\\":0.0,\\"zero_7\\":-0.0,\\"zero_8\\":0.0,\\"zero_9\\":-0.0}}}],\\"retired\\":[]}","number_wires":[{"bits":"0000000000000000","wire":"0.0"},{"bits":"0000000000000001","wire":"5e-324"},{"bits":"0000000000000002","wire":"1e-323"},{"bits":"000fffffffffffff","wire":"2.225073858507201e-308"},{"bits":"0010000000000000","wire":"2.2250738585072014e-308"},{"bits":"0010000000000001","wire":"2.225073858507202e-308"},{"bits":"3eb0c6f7a0b5ed8c","wire":"9.999999999999997e-7"},{"bits":"3eb0c6f7a0b5ed8d","wire":"1e-6"},{"bits":"3eb0c6f7a0b5ed8e","wire":"1.0000000000000002e-6"},{"bits":"3ee4f8b588e368f0","wire":"9.999999999999999e-6"},{"bits":"3ee4f8b588e368f1","wire":"0.00001"},{"bits":"3ee4f8b588e368f2","wire":"0.000010000000000000003"},{"bits":"3fb9999999999999","wire":"0.09999999999999999"},{"bits":"3fb999999999999a","wire":"0.1"},{"bits":"3fb999999999999b","wire":"0.10000000000000002"},{"bits":"3feb0e7009b61cdf","wire":"0.84551240822557"},{"bits":"3feb0e7009b61ce0","wire":"0.8455124082255701"},{"bits":"3feb0e7009b61ce1","wire":"0.8455124082255702"},{"bits":"3fefffffffffffff","wire":"0.9999999999999999"},{"bits":"3ff0000000000000","wire":"1.0"},{"bits":"3ff0000000000001","wire":"1.0000000000000002"},{"bits":"3ff0000000000002","wire":"1.0000000000000004"},{"bits":"3ff3c0ca428c59fa","wire":"1.2345678901234565"},{"bits":"3ff3c0ca428c59fb","wire":"1.2345678901234567"},{"bits":"3ff3c0ca428c59fc","wire":"1.234567890123457"},{"bits":"4003ffffffffffff","wire":"2.4999999999999996"},{"bits":"4004000000000000","wire":"2.5"},{"bits":"4004000000000001","wire":"2.5000000000000004"},{"bits":"430c6bf52633ffff","wire":"999999999999999.9"},{"bits":"430c6bf526340000","wire":"1000000000000000.0"},{"bits":"430c6bf526340001","wire":"1000000000000000.1"},{"bits":"4341c37937e07fff","wire":"9999999999999998.0"},{"bits":"4341c37937e08000","wire":"1e+16"},{"bits":"4341c37937e08001","wire":"1.0000000000000002e+16"},{"bits":"444b1ae4d6e2ef4f","wire":"9.999999999999999e+20"},{"bits":"444b1ae4d6e2ef50","wire":"1e+21"},{"bits":"444b1ae4d6e2ef51","wire":"1.0000000000000001e+21"},{"bits":"44b52d02c7e14af5","wire":"9.999999999999997e+22"},{"bits":"44b52d02c7e14af6","wire":"1e+23"},{"bits":"44b52d02c7e14af7","wire":"1.0000000000000001e+23"},{"bits":"7feffffffffffffe","wire":"1.7976931348623155e+308"},{"bits":"7fefffffffffffff","wire":"1.7976931348623157e+308"},{"bits":"8000000000000000","wire":"-0.0"},{"bits":"8000000000000001","wire":"-5e-324"},{"bits":"8000000000000002","wire":"-1e-323"},{"bits":"800fffffffffffff","wire":"-2.225073858507201e-308"},{"bits":"8010000000000000","wire":"-2.2250738585072014e-308"},{"bits":"8010000000000001","wire":"-2.225073858507202e-308"},{"bits":"beb0c6f7a0b5ed8c","wire":"-9.999999999999997e-7"},{"bits":"beb0c6f7a0b5ed8d","wire":"-1e-6"},{"bits":"beb0c6f7a0b5ed8e","wire":"-1.0000000000000002e-6"},{"bits":"bee4f8b588e368f0","wire":"-9.999999999999999e-6"},{"bits":"bee4f8b588e368f1","wire":"-0.00001"},{"bits":"bee4f8b588e368f2","wire":"-0.000010000000000000003"},{"bits":"bfb9999999999999","wire":"-0.09999999999999999"},{"bits":"bfb999999999999a","wire":"-0.1"},{"bits":"bfb999999999999b","wire":"-0.10000000000000002"},{"bits":"bfeb0e7009b61cdf","wire":"-0.84551240822557"},{"bits":"bfeb0e7009b61ce0","wire":"-0.8455124082255701"},{"bits":"bfeb0e7009b61ce1","wire":"-0.8455124082255702"},{"bits":"bfefffffffffffff","wire":"-0.9999999999999999"},{"bits":"bff0000000000000","wire":"-1.0"},{"bits":"bff0000000000001","wire":"-1.0000000000000002"},{"bits":"bff0000000000002","wire":"-1.0000000000000004"},{"bits":"bff3c0ca428c59fa","wire":"-1.2345678901234565"},{"bits":"bff3c0ca428c59fb","wire":"-1.2345678901234567"},{"bits":"bff3c0ca428c59fc","wire":"-1.234567890123457"},{"bits":"c003ffffffffffff","wire":"-2.4999999999999996"},{"bits":"c004000000000000","wire":"-2.5"},{"bits":"c004000000000001","wire":"-2.5000000000000004"},{"bits":"c30c6bf52633ffff","wire":"-999999999999999.9"},{"bits":"c30c6bf526340000","wire":"-1000000000000000.0"},{"bits":"c30c6bf526340001","wire":"-1000000000000000.1"},{"bits":"c341c37937e07fff","wire":"-9999999999999998.0"},{"bits":"c341c37937e08000","wire":"-1e+16"},{"bits":"c341c37937e08001","wire":"-1.0000000000000002e+16"},{"bits":"c44b1ae4d6e2ef4f","wire":"-9.999999999999999e+20"},{"bits":"c44b1ae4d6e2ef50","wire":"-1e+21"},{"bits":"c44b1ae4d6e2ef51","wire":"-1.0000000000000001e+21"},{"bits":"c4b52d02c7e14af5","wire":"-9.999999999999997e+22"},{"bits":"c4b52d02c7e14af6","wire":"-1e+23"},{"bits":"c4b52d02c7e14af7","wire":"-1.0000000000000001e+23"},{"bits":"ffeffffffffffffe","wire":"-1.7976931348623155e+308"},{"bits":"ffefffffffffffff","wire":"-1.7976931348623157e+308"}],"raw_token_faults":["0e9223372036854775808","0e-9223372036854775809","0e00000000000000000009223372036854775808","0.0e-9223372036854775808","-0.0e-9223372036854775808","10e9223372036854775807","1e-1000000000000000000","1e1000000000000000000","0.100000000000000001","00e1","0e+","0.e1"],"raw_zero_tokens":["0e1000000000000000000","-0e1000000000000000000","0e-1000000000000000000","-0e-1000000000000000000","0e9223372036854775807","-0e9223372036854775807","0e-9223372036854775808","-0e-9223372036854775808","0e+00000000000000000009223372036854775807","-0e-00000000000000000009223372036854775808","0.0e9223372036854775807","-0.0e-9223372036854775807"],"record_wire":"{\\"id\\":\\"surface-name-coverage\\",\\"schema_version\\":\\"rsia.host_surface_record.v2\\",\\"manifest\\":{\\"schema_version\\":\\"rsia.host_surface.v2\\",\\"host\\":\\"reference\\",\\"host_version\\":\\"0.1.0\\",\\"adapter_version\\":\\"r8-9\\",\\"source_kind\\":\\"reviewed_fixture\\",\\"source_schema\\":\\"rsia.host_reviewed_declarations.v1\\",\\"extractor_version\\":\\"rsia.host_reviewed_declarations.extractor.v1\\",\\"source_envelope_digest\\":\\"0ccd87b4fc71dd55c8cdfa719712d6beb2cbd62f278df453cfdfb1a7eae9e137\\",\\"source_digest\\":\\"c156ec7bdc91a14c3e4b35dad968ccfe48dfc81ce9d75bcf2145abb231d482f5\\",\\"items\\":[{\\"name\\":\\"enabled\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":true}},{\\"name\\":\\"disabled\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":false}},{\\"name\\":\\"count\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"integer\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":1}},{\\"name\\":\\"mode\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"enum\\",\\"enum_values\\":[\\"a\\",\\"b\\"],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"b\\"}},{\\"name\\":\\"reserved\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":null},\\"kind\\":\\"value\\",\\"value\\":null}}},{\\"name\\":\\"numbers\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"exponent_high\\":1e+16,\\"exponent_low\\":1e-6,\\"fixed_high\\":1000000000000000.0,\\"fixed_low\\":0.00001,\\"flags\\":[true,false,{\\"on\\":true}],\\"fraction\\":0.1,\\"large_int\\":1e+21,\\"negative_zero\\":-0.0,\\"one\\":1.0,\\"zero\\":-0.0}}},{\\"name\\":\\"boundary\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"string\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\"}},{\\"name\\":\\"compact_numbers\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"n\\":[1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16]}}},{\\"name\\":\\"raw_zeros\\",\\"coverage\\":\\"unsupported\\",\\"mapped_field\\":null,\\"consumer\\":null,\\"reason\\":\\"unmapped reviewed software fixture\\",\\"renamed_from\\":null,\\"test_ref\\":null,\\"capability\\":null,\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"zero_0\\":0.0,\\"zero_1\\":-0.0,\\"zero_10\\":0.0,\\"zero_11\\":-0.0,\\"zero_2\\":0.0,\\"zero_3\\":-0.0,\\"zero_4\\":0.0,\\"zero_5\\":-0.0,\\"zero_6\\":0.0,\\"zero_7\\":-0.0,\\"zero_8\\":0.0,\\"zero_9\\":-0.0}}}],\\"retired\\":[]},\\"manifest_digest\\":\\"c46ac130d4771e559c428b29d4f15ee68f89c951d3e1bfdd97eff02388d24b52\\",\\"source\\":{\\"schema_version\\":\\"rsia.host_source_envelope.v1\\",\\"source_kind\\":\\"reviewed_fixture\\",\\"source_schema\\":\\"rsia.host_reviewed_declarations.v1\\",\\"extractor_version\\":\\"rsia.host_reviewed_declarations.extractor.v1\\",\\"original_utf8\\":\\"{\\\\\\"declarations\\\\\\":[{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":true},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"enabled\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"bool\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":false},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"disabled\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"bool\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":1},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"count\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"integer\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":\\\\\\"b\\\\\\"},\\\\\\"enum_values\\\\\\":[\\\\\\"a\\\\\\",\\\\\\"b\\\\\\"],\\\\\\"name\\\\\\":\\\\\\"mode\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"enum\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":null},\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":null}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"reserved\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"exponent_high\\\\\\":1e+16,\\\\\\"exponent_low\\\\\\":1e-6,\\\\\\"fixed_high\\\\\\":1000000000000000.0,\\\\\\"fixed_low\\\\\\":0.00001,\\\\\\"flags\\\\\\":[true,false,{\\\\\\"on\\\\\\":true}],\\\\\\"fraction\\\\\\":0.1,\\\\\\"large_int\\\\\\":1000000000000000000000,\\\\\\"negative_zero\\\\\\":-0,\\\\\\"one\\\\\\":1.0,\\\\\\"zero\\\\\\":-0.0}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"numbers\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":\\\\\\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\\\\\"},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"boundary\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"string\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"n\\\\\\":[1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16]}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"compact_numbers\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"zero_0\\\\\\":0e1000000000000000000,\\\\\\"zero_1\\\\\\":-0e1000000000000000000,\\\\\\"zero_10\\\\\\":0.0e9223372036854775807,\\\\\\"zero_11\\\\\\":-0.0e-9223372036854775807,\\\\\\"zero_2\\\\\\":0e-1000000000000000000,\\\\\\"zero_3\\\\\\":-0e-1000000000000000000,\\\\\\"zero_4\\\\\\":0e9223372036854775807,\\\\\\"zero_5\\\\\\":-0e9223372036854775807,\\\\\\"zero_6\\\\\\":0e-9223372036854775808,\\\\\\"zero_7\\\\\\":-0e-9223372036854775808,\\\\\\"zero_8\\\\\\":0e+00000000000000000009223372036854775807,\\\\\\"zero_9\\\\\\":-0e-00000000000000000009223372036854775808}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"raw_zeros\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"}],\\\\\\"host\\\\\\":\\\\\\"reference\\\\\\",\\\\\\"host_version\\\\\\":\\\\\\"0.1.0\\\\\\",\\\\\\"schema_version\\\\\\":\\\\\\"rsia.host_reviewed_declarations.v1\\\\\\"}\\"},\\"extracted\\":[\\"enabled\\",\\"disabled\\",\\"count\\",\\"mode\\",\\"reserved\\",\\"numbers\\",\\"boundary\\",\\"compact_numbers\\",\\"raw_zeros\\"],\\"extracted_typed\\":[{\\"name\\":\\"enabled\\",\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":true}},{\\"name\\":\\"disabled\\",\\"value_type\\":\\"bool\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":false}},{\\"name\\":\\"count\\",\\"value_type\\":\\"integer\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":1}},{\\"name\\":\\"mode\\",\\"value_type\\":\\"enum\\",\\"enum_values\\":[\\"a\\",\\"b\\"],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"b\\"}},{\\"name\\":\\"reserved\\",\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":null},\\"kind\\":\\"value\\",\\"value\\":null}}},{\\"name\\":\\"numbers\\",\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"exponent_high\\":1e+16,\\"exponent_low\\":1e-6,\\"fixed_high\\":1000000000000000.0,\\"fixed_low\\":0.00001,\\"flags\\":[true,false,{\\"on\\":true}],\\"fraction\\":0.1,\\"large_int\\":1e+21,\\"negative_zero\\":-0.0,\\"one\\":1.0,\\"zero\\":-0.0}}},{\\"name\\":\\"boundary\\",\\"value_type\\":\\"string\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":\\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\"}},{\\"name\\":\\"compact_numbers\\",\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"n\\":[1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16]}}},{\\"name\\":\\"raw_zeros\\",\\"value_type\\":\\"object\\",\\"enum_values\\":[],\\"default\\":{\\"kind\\":\\"value\\",\\"value\\":{\\"zero_0\\":0.0,\\"zero_1\\":-0.0,\\"zero_10\\":0.0,\\"zero_11\\":-0.0,\\"zero_2\\":0.0,\\"zero_3\\":-0.0,\\"zero_4\\":0.0,\\"zero_5\\":-0.0,\\"zero_6\\":0.0,\\"zero_7\\":-0.0,\\"zero_8\\":0.0,\\"zero_9\\":-0.0}}}],\\"predecessor_surface_id\\":null,\\"upgrade_diff\\":{\\"added\\":[\\"boundary\\",\\"compact_numbers\\",\\"count\\",\\"disabled\\",\\"enabled\\",\\"mode\\",\\"numbers\\",\\"raw_zeros\\",\\"reserved\\"],\\"removed\\":[],\\"renamed\\":[],\\"type_changed\\":[],\\"enum_changed\\":[],\\"default_changed\\":[],\\"mapping_changed\\":[],\\"legacy_untyped\\":[]}}","source_wire":"{\\"schema_version\\":\\"rsia.host_source_envelope.v1\\",\\"source_kind\\":\\"reviewed_fixture\\",\\"source_schema\\":\\"rsia.host_reviewed_declarations.v1\\",\\"extractor_version\\":\\"rsia.host_reviewed_declarations.extractor.v1\\",\\"original_utf8\\":\\"{\\\\\\"declarations\\\\\\":[{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":true},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"enabled\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"bool\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":false},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"disabled\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"bool\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":1},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"count\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"integer\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":\\\\\\"b\\\\\\"},\\\\\\"enum_values\\\\\\":[\\\\\\"a\\\\\\",\\\\\\"b\\\\\\"],\\\\\\"name\\\\\\":\\\\\\"mode\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"enum\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":null},\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":null}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"reserved\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"exponent_high\\\\\\":1e+16,\\\\\\"exponent_low\\\\\\":1e-6,\\\\\\"fixed_high\\\\\\":1000000000000000.0,\\\\\\"fixed_low\\\\\\":0.00001,\\\\\\"flags\\\\\\":[true,false,{\\\\\\"on\\\\\\":true}],\\\\\\"fraction\\\\\\":0.1,\\\\\\"large_int\\\\\\":1000000000000000000000,\\\\\\"negative_zero\\\\\\":-0,\\\\\\"one\\\\\\":1.0,\\\\\\"zero\\\\\\":-0.0}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"numbers\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":\\\\\\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\\\\\"},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"boundary\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"string\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"n\\\\\\":[1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16,1e+16]}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"compact_numbers\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"},{\\\\\\"default\\\\\\":{\\\\\\"kind\\\\\\":\\\\\\"value\\\\\\",\\\\\\"value\\\\\\":{\\\\\\"zero_0\\\\\\":0e1000000000000000000,\\\\\\"zero_1\\\\\\":-0e1000000000000000000,\\\\\\"zero_10\\\\\\":0.0e9223372036854775807,\\\\\\"zero_11\\\\\\":-0.0e-9223372036854775807,\\\\\\"zero_2\\\\\\":0e-1000000000000000000,\\\\\\"zero_3\\\\\\":-0e-1000000000000000000,\\\\\\"zero_4\\\\\\":0e9223372036854775807,\\\\\\"zero_5\\\\\\":-0e9223372036854775807,\\\\\\"zero_6\\\\\\":0e-9223372036854775808,\\\\\\"zero_7\\\\\\":-0e-9223372036854775808,\\\\\\"zero_8\\\\\\":0e+00000000000000000009223372036854775807,\\\\\\"zero_9\\\\\\":-0e-00000000000000000009223372036854775808}},\\\\\\"enum_values\\\\\\":[],\\\\\\"name\\\\\\":\\\\\\"raw_zeros\\\\\\",\\\\\\"value_type\\\\\\":\\\\\\"object\\\\\\"}],\\\\\\"host\\\\\\":\\\\\\"reference\\\\\\",\\\\\\"host_version\\\\\\":\\\\\\"0.1.0\\\\\\",\\\\\\"schema_version\\\\\\":\\\\\\"rsia.host_reviewed_declarations.v1\\\\\\"}\\"}"}'


def _rust_current_host_restore_matrix(payload):
    """Consume this test run's real Rust producer/backup; never mint its digest.

    The Rust integration test owns every supplied path and closes the Store
    first. Stage B will also call this helper from a single Python top-level
    test with independently checked Rust raw constants.
    """
    test=RestoreTests()
    # macOS tempdirs live below the /var -> /private/var symlink. The restore
    # script deliberately rejects symlinked ancestry, so this bridge resolves
    # the Rust-owned paths once and passes only canonical components on.
    backup=Path(payload["backup"]).resolve();anchor=Path(payload["anchor"]).resolve()
    identity=payload["identity"];wire=payload["record_wire"]
    manifest=json.loads((backup/"backup-manifest.json").read_text())
    test.assertTrue(manifest["watermarks"])
    test.assertIn("name-coverage",{mark["namespace"] for mark in manifest["watermarks"]})
    for entry in payload["number_wires"]:
        number=struct.unpack(">d",bytes.fromhex(entry["bits"]))[0]
        test.assertEqual(restore.host_json_wire(number),entry["wire"],entry["bits"])
    current=restore.read_current_host_raw(wire,"name-coverage","artifact",identity)
    if payload["typed_matrix"]:
        actual=json.loads(RUST_CURRENT_HOST_MARKER_BYTES)
        test.assertEqual(wire,actual["record_wire"])
        test.assertEqual(payload["number_wires"],actual["number_wires"])
        test.assertEqual(payload["raw_token_faults"],actual["raw_token_faults"])
        test.assertEqual(restore.host_json_wire(restore.host_ordered(current["source"],restore.HOST_SOURCE_FIELDS)),actual["source_wire"])
        test.assertEqual(restore.host_json_wire(restore.host_ordered(current["manifest"],restore.HOST_MANIFEST_FIELDS)),actual["manifest_wire"])
        for index,token in enumerate(actual["raw_zero_tokens"]):
            test.assertEqual(current["source"]["original_utf8"].count('"zero_'+str(index)+'":'+token),1)
    with _host_anchor_read_observer(test,anchor) as (anchor_image,observer):
        backup_image=_host_private_database_image(backup/"rsia.sqlite3")
        backup_files=_host_backup_image(backup)
        con=restore.readonly(backup/"rsia.sqlite3")
        try:
            test.assertEqual(con.execute("SELECT body FROM objects WHERE namespace='name-coverage' AND kind='artifact' AND id=?",(identity,)).fetchone(),(wire,))
        finally:
            con.close()
        test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
        scenario=Scenario.__new__(Scenario);scenario.base=backup.parent.resolve()
        dest,result=scenario.restore(backup,anchor,"rust-host-restored")
        test.assert_restored(dest,result,0,"none")
        test.assertEqual(_host_private_database_image(dest/"rsia.sqlite3")[0],backup_image[0])
        test.assertEqual(_host_private_database_image(anchor),anchor_image)
        test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
        test.assertEqual(_host_backup_image(backup),backup_files)
        original=json.loads(wire)
        faults=[];equivalents=[]
        if payload["typed_matrix"]:
            def changed(): return json.loads(wire)
            def declarations(body): return {item["name"]:item for item in body["extracted_typed"]}
            for name,replacement in (("enabled",1),("disabled",0)):
                body=changed();declarations(body)[name]["default"]["value"]=replacement
                faults.append((name+"-as-number",restore.host_json_wire(body)))
            for position,replacement in ((0,1),(1,0)):
                body=changed();declarations(body)["numbers"]["default"]["value"]["flags"][position]=replacement
                faults.append(("nested-bool-"+str(position),restore.host_json_wire(body)))
            body=changed();declarations(body)["numbers"]["default"]["value"]["flags"][2]["on"]=1
            faults.append(("object-bool-as-number",restore.host_json_wire(body)))
            for key,replacement in (("one",True),("zero",False)):
                body=changed();declarations(body)["numbers"]["default"]["value"][key]=replacement
                faults.append(("number-as-bool-"+key,restore.host_json_wire(body)))
            body=changed();declarations(body)["count"]["default"]["value"]=1.0
            faults.append(("integer-as-float",restore.host_json_wire(body)))
            body=changed();declarations(body)["enabled"]["default"]["value"]=None
            faults.append(("real-default-null",restore.host_json_wire(body)))
            body=changed();declarations(body)["enabled"]["extra"]=None
            faults.append(("extra-typed-key",restore.host_json_wire(body)))
            body=changed();declarations(body)["enabled"].pop("enum_values")
            faults.append(("missing-typed-key",restore.host_json_wire(body)))
            body=changed();declarations(body)["enabled"]["value_type"]="integer"
            faults.append(("wrong-typed-type",restore.host_json_wire(body)))
            body=changed();declarations(body)["mode"]["enum_values"].append("c")
            faults.append(("wrong-typed-enum",restore.host_json_wire(body)))
            body=changed();declarations(body)["boundary"]["default"]["value"]+="x"
            faults.append(("default-4097",restore.host_json_wire(body)))
            body=changed();declarations(body)["compact_numbers"]["default"]["value"]["n"].append(1e16)
            faults.append(("numeric-default-4097",restore.host_json_wire(body)))
            for name,replacement in (("source-precision",'"fraction":0.100000000000000001'),("source-duplicate",'"fraction":0.1,"\\u0066raction":0.1')):
                body=changed();raw=body["source"]["original_utf8"]
                body["source"]["original_utf8"]=raw.replace('"fraction":0.1',replacement,1)
                test.assertNotEqual(body["source"]["original_utf8"],raw)
                faults.append((name,restore.host_json_wire(body)))
            faults.append(("outer-precision",wire.replace('"fraction":0.1','"fraction":0.100000000000000001',1)))
            for index,token in enumerate(payload.get("raw_token_faults",[])):
                body=changed();raw=body["source"]["original_utf8"]
                body["source"]["original_utf8"]=raw.replace('"zero_0":0e1000000000000000000','"zero_0":'+token,1)
                test.assertNotEqual(body["source"]["original_utf8"],raw)
                with test.assertRaisesRegex(restore.IsolationError,"^invalid current host raw JSON$"):
                    restore.read_host_json_tokens(body["source"]["original_utf8"])
                for field in ("manifest","manifest_digest","extracted","extracted_typed"):
                    test.assertEqual(restore.host_json_wire(body[field]),restore.host_json_wire(original[field]))
                faults.append(("raw-token-"+str(index),restore.host_json_wire(body)))
            body=changed();number_default=declarations(body)["numbers"]["default"]["value"]
            number_default["one"]=1;number_default["zero"]=0.0
            declarations(body)["numbers"]["default"]["value"]={key:number_default[key] for key in reversed(number_default)}
            equivalents.append(("number-value-and-object-order",restore.host_json_wire(body)))
        if payload["resource_fault"] is not None:
            faults.append(("final-record-resource",payload["resource_fault"]))
        equivalent_destinations=[]
        for name,raw in equivalents:
            body=json.loads(raw)
            for field in ("source","manifest","manifest_digest"):
                test.assertEqual(restore.host_json_wire(body[field]),restore.host_json_wire(original[field]))
            copy=backup.parent/("equivalent-"+name);shutil.copytree(backup,copy)
            _host_rewrite_backup(copy,identity,raw)
            before=_host_private_database_image(copy/"rsia.sqlite3")
            before_files=_host_backup_image(copy)
            equivalent,result=scenario.restore(copy,anchor,"restored-"+name)
            test.assert_restored(equivalent,result,0,"none")
            test.assertEqual(_host_private_database_image(equivalent/"rsia.sqlite3")[0],before[0])
            test.assertEqual(_host_private_database_image(copy/"rsia.sqlite3"),before)
            test.assertEqual(_host_backup_image(copy),before_files)
            test.assertEqual(_host_private_database_image(anchor),anchor_image)
            equivalent_destinations.append(str(equivalent))
        for name,raw in faults:
            test.assertNotEqual(raw,wire,name)
            if name not in ("source-precision","source-duplicate","outer-precision","final-record-resource") and not name.startswith("raw-token-"):
                body=json.loads(raw)
                for field in ("source","manifest","manifest_digest"):
                    test.assertEqual(restore.host_json_wire(body[field]),restore.host_json_wire(original[field]),name)
            copy=backup.parent/("damaged-"+name);shutil.copytree(backup,copy)
            _host_rewrite_backup(copy,identity,raw)
            before=_host_private_database_image(copy/"rsia.sqlite3")
            before_files=_host_backup_image(copy)
            refused,result=scenario.restore(copy,anchor,"refused-"+name)
            test.assert_isolated(scenario,refused,result,"invalid current host raw JSON")
            test.assertEqual(_host_private_database_image(copy/"rsia.sqlite3"),before)
            test.assertEqual(_host_backup_image(copy),before_files)
            test.assertEqual(_host_private_database_image(anchor),anchor_image)
            test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
            test.assertEqual(_host_backup_image(backup),backup_files)
    return {"restored":str(dest),"equivalents":equivalent_destinations,"isolated":len(faults),"anchor_observer":observer}


def _rust_current_host_text_restore_matrix(payload):
    """Separate content-only text cases from the original canonical/run matrix.

    Every healthy row and malformed row's derived digests come from the actual
    Rust producer/typed serializer in this test run, never a Python auth factory.
    """
    test=RestoreTests()
    backup=Path(payload["backup"]).resolve();anchor=Path(payload["anchor"]).resolve()
    records=payload["records"];faults=payload["faults"]
    test.assertTrue(records);test.assertTrue(faults)
    test.assertEqual(len(records),30);test.assertEqual(len(faults),162)
    manifest=json.loads((backup/"backup-manifest.json").read_text())
    test.assertIn("name-coverage",{row["namespace"] for row in manifest["watermarks"]})
    with _host_anchor_read_observer(test,anchor) as (anchor_image,observer):
        backup_image=_host_private_database_image(backup/"rsia.sqlite3")
        backup_files=_host_backup_image(backup)
        con=restore.readonly(backup/"rsia.sqlite3")
        try:
            for row in records:
                wire=row["wire"];identity=row["id"]
                restore.read_current_host_raw(wire,"name-coverage","artifact",identity)
                test.assertEqual(con.execute("SELECT body FROM objects WHERE namespace='name-coverage' AND kind='artifact' AND id=?",(identity,)).fetchone(),(wire,))
        finally:
            con.close()
        scenario=Scenario.__new__(Scenario);scenario.base=backup.parent.resolve()
        dest,result=scenario.restore(backup,anchor,"text-content-restored")
        test.assert_restored(dest,result,0,"none")
        test.assertEqual(_host_private_database_image(dest/"rsia.sqlite3")[0],backup_image[0])
        test.assertEqual(_host_private_database_image(anchor),anchor_image)
        test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
        test.assertEqual(_host_backup_image(backup),backup_files)
        originals={row["id"]:json.loads(row["wire"]) for row in records}
        original_wires={row["id"]:row["wire"] for row in records}
        text_count=0;shape_count=0
        for index,fault in enumerate(faults):
            wire=fault["wire"];identity=fault["id"];body=json.loads(wire);original=originals[identity]
            test.assertNotEqual(wire,restore.host_json_wire(original),fault["name"])
            for field in ("id","schema_version","extracted","extracted_typed","predecessor_surface_id","upgrade_diff"):
                test.assertEqual(restore.host_json_wire(body[field]),restore.host_json_wire(original[field]),fault["name"])
            if fault["field"]=="retired_shape":
                shape_count+=1
                test.assertIn(fault["shape"],("object","string"))
                replacement='"retired":{}' if fault["shape"]=="object" else '"retired":""'
                expected={} if fault["shape"]=="object" else ""
                test.assertIs(type(body["manifest"]["retired"]),type(expected))
                test.assertEqual(body["manifest"]["retired"],expected)
                test.assertEqual(original["manifest"]["retired"],[])
                test.assertIsNone(original["predecessor_surface_id"])
                test.assertEqual(original["extracted"],["old-setting"])
                test.assertEqual(original_wires[identity].count('"retired":[]'),1)
                test.assertEqual(wire,original_wires[identity].replace('"retired":[]',replacement,1))
                test.assertEqual(body["manifest_digest"],original["manifest_digest"])
                test.assertEqual(restore.host_digest(restore.host_ordered(original["manifest"],restore.HOST_MANIFEST_FIELDS)),original["manifest_digest"])
                for field in ("source_digest","source_envelope_digest"):
                    test.assertEqual(body["manifest"][field],original["manifest"][field])
                repaired=json.loads(wire);repaired["manifest"]["retired"]=[]
                test.assertEqual(repaired,original)
            else:
                text_count+=1
                # Explicitly prove the target text is reached with consistent hashes;
                # a stale manifest/source digest cannot masquerade as a text refusal.
                source=restore.host_ordered(body["source"],restore.HOST_SOURCE_FIELDS)
                ordered=restore.host_ordered(body["manifest"],restore.HOST_MANIFEST_FIELDS)
                test.assertEqual(body["manifest_digest"],restore.host_digest(ordered),fault["name"])
                test.assertEqual(ordered["source_envelope_digest"],restore.host_digest(source),fault["name"])
                test.assertEqual(ordered["source_digest"],sha256_text(source["original_utf8"]),fault["name"])
                if fault["field"]!="host_version":
                    test.assertEqual(restore.host_json_wire(body["source"]),restore.host_json_wire(original["source"]),fault["name"])
                else:
                    before=json.loads(original["source"]["original_utf8"])
                    after=json.loads(source["original_utf8"])
                    test.assertNotEqual(after["host_version"],before["host_version"])
                    test.assertEqual(after["host_version"],ordered["host_version"])
                    after.pop("host_version");before.pop("host_version")
                    test.assertEqual(after,before)
            with test.assertRaisesRegex(restore.IsolationError,"^invalid current host raw JSON$"):
                restore.read_current_host_raw(wire,"name-coverage","artifact",identity)
            copy=backup.parent/("text-damaged-"+str(index));shutil.copytree(backup,copy)
            _host_rewrite_backup(copy,identity,wire)
            before=_host_private_database_image(copy/"rsia.sqlite3");before_files=_host_backup_image(copy)
            refused,result=scenario.restore(copy,anchor,"text-refused-"+str(index))
            test.assert_isolated(scenario,refused,result,"invalid current host raw JSON")
            test.assertEqual(_host_private_database_image(copy/"rsia.sqlite3"),before)
            test.assertEqual(_host_backup_image(copy),before_files)
            test.assertEqual(_host_private_database_image(anchor),anchor_image)
            test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
            test.assertEqual(_host_backup_image(backup),backup_files)
        test.assertEqual(text_count,160);test.assertEqual(shape_count,2)
    return {"restored":str(dest),"accepted":len(records),"isolated":len(faults),"text_isolated":text_count,"shape_isolated":shape_count,"anchor_observer":observer}


def _rust_current_host_number_admission_matrix(payload):
    """Compare pinned raw admission and restore this run's real number rows."""
    test=RestoreTests()
    raw_accepted=0;raw_refused=0
    for row in payload["raw_cases"]:
        raw='{"schema_version":"rsia.host_surface_record.v2","n":'+row["token"]+'}'
        if row["accepted"]:
            number=restore.read_host_json_tokens(raw)["n"]
            test.assertIs(type(number),float if row["number_kind"]=="float" else int)
            test.assertEqual(restore.host_json_wire(number),row["number_wire"],row["token"])
            raw_accepted+=1
        else:
            with test.assertRaisesRegex(restore.IsolationError,"^invalid current host raw JSON$"):
                restore.read_host_json_tokens(raw)
            raw_refused+=1
    test.assertEqual(raw_accepted,12);test.assertEqual(raw_refused,9)
    records=payload["records"];variants=payload["variants"]
    test.assertEqual(len(records),2)
    test.assertEqual([(row["field"],row["old_token"],row["new_token"],row["accepted"]) for row in variants],
        [("safe","1","1.0",True),("n","8000000000000004","8000000000000004.0",False)])
    backup=Path(payload["backup"]).resolve();anchor=Path(payload["anchor"]).resolve()
    manifest=json.loads((backup/"backup-manifest.json").read_text())
    test.assertIn("name-coverage",{row["namespace"] for row in manifest["watermarks"]})
    with _host_anchor_read_observer(test,anchor) as (anchor_image,observer):
        backup_image=_host_private_database_image(backup/"rsia.sqlite3")
        backup_files=_host_backup_image(backup)
        con=restore.readonly(backup/"rsia.sqlite3")
        try:
            for row in records:
                restore.read_current_host_raw(row["wire"],"name-coverage","artifact",row["id"])
                test.assertEqual(con.execute("SELECT body FROM objects WHERE namespace='name-coverage' AND kind='artifact' AND id=?",(row["id"],)).fetchone(),(row["wire"],))
        finally:
            con.close()
        scenario=Scenario.__new__(Scenario);scenario.base=backup.parent.resolve()
        dest,result=scenario.restore(backup,anchor,"number-content-restored")
        test.assert_restored(dest,result,0,"none")
        test.assertEqual(_host_private_database_image(dest/"rsia.sqlite3")[0],backup_image[0])
        test.assertEqual(_host_private_database_image(anchor),anchor_image)
        test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
        test.assertEqual(_host_backup_image(backup),backup_files)
        original_wire=records[0]["wire"];original=json.loads(original_wire)
        typed_wire=payload["typed_wire"]
        test.assertEqual(json.loads(typed_wire),original["extracted_typed"])
        target='"extracted_typed":'+typed_wire
        test.assertEqual(original_wire.count(target),1)
        test.assertIs(type(original["extracted_typed"][0]["default"]["value"]["n"]),int)
        test.assertEqual(original["extracted_typed"][0]["default"]["value"]["n"],8000000000000004)
        test.assertEqual(original["manifest_digest"],restore.host_digest(restore.host_ordered(original["manifest"],restore.HOST_MANIFEST_FIELDS)))
        test.assertEqual(original["manifest"]["source_digest"],sha256_text(original["source"]["original_utf8"]))
        test.assertEqual(original["manifest"]["source_envelope_digest"],restore.host_digest(restore.host_ordered(original["source"],restore.HOST_SOURCE_FIELDS)))
        equivalent=None;equivalent_count=0;isolated=0
        for index,row in enumerate(variants):
            identity=row["id"];wire=row["wire"]
            test.assertEqual(identity,records[0]["id"])
            old='"'+row["field"]+'":'+row["old_token"]
            new='"'+row["field"]+'":'+row["new_token"]
            test.assertEqual(typed_wire.count(old),1)
            changed=typed_wire.replace(old,new,1)
            test.assertEqual(wire,original_wire.replace(target,'"extracted_typed":'+changed,1))
            body=json.loads(wire)
            for field in ("id","schema_version","source","manifest","manifest_digest","extracted","predecessor_surface_id","upgrade_diff"):
                test.assertEqual(body[field],original[field])
            test.assertIs(type(body["extracted_typed"][0]["default"]["value"][row["field"]]),float)
            if row["accepted"]:
                restore.read_current_host_raw(wire,"name-coverage","artifact",identity)
            else:
                with test.assertRaisesRegex(restore.IsolationError,"^invalid current host raw JSON$"):
                    restore.read_current_host_raw(wire,"name-coverage","artifact",identity)
            copy=backup.parent/("number-variant-"+str(index));shutil.copytree(backup,copy)
            _host_rewrite_backup(copy,identity,wire)
            before=_host_private_database_image(copy/"rsia.sqlite3");before_files=_host_backup_image(copy)
            restored,result=scenario.restore(copy,anchor,"number-result-"+str(index))
            if row["accepted"]:
                test.assert_restored(restored,result,0,"none")
                test.assertEqual(_host_private_database_image(restored/"rsia.sqlite3")[0],before[0])
                equivalent=str(restored)
                equivalent_count+=1
            else:
                test.assert_isolated(scenario,restored,result,"invalid current host raw JSON")
                isolated+=1
            test.assertEqual(_host_private_database_image(copy/"rsia.sqlite3"),before)
            test.assertEqual(_host_backup_image(copy),before_files)
            test.assertEqual(_host_private_database_image(anchor),anchor_image)
            test.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
            test.assertEqual(_host_backup_image(backup),backup_files)
        test.assertIsNotNone(equivalent);test.assertEqual(equivalent_count,1);test.assertEqual(isolated,1)
    return {"restored":str(dest),"accepted":len(records),"equivalent":equivalent,
        "equivalent_count":equivalent_count,"isolated":isolated,"raw_accepted":raw_accepted,"raw_refused":raw_refused,"anchor_observer":observer}


class RustCurrentHostWireTests(unittest.TestCase):
    def test_rust_current_host_wire_defaults_restore_and_typed_faults_isolate(self):
        actual=json.loads(RUST_CURRENT_HOST_MARKER_BYTES)
        self.assertEqual(set(actual),{"record_wire","source_wire","manifest_wire","number_wires","raw_zero_tokens","raw_token_faults"})
        record=json.loads(actual["record_wire"])
        scenario=Scenario(self,CURRENT)
        con=connect(scenario.history)
        try:
            # This fixture watermark binds its local anchor/backup, never a run grant.
            con.execute("INSERT INTO revoke_watermark VALUES(?,?,?)",
                ("name-coverage",1,sha256_text("static-rust-current-host-anchor-1")))
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)",
                ("name-coverage","artifact",record["id"],"trusted-actor",actual["record_wire"]))
        finally:
            con.close()
        anchor=scenario.anchor("static-rust-live")
        backup=scenario.backup("static-rust-backup")
        response=_rust_current_host_restore_matrix({
            "backup":str(backup),"anchor":str(anchor),"identity":record["id"],
            "record_wire":actual["record_wire"],"number_wires":actual["number_wires"],
            "raw_token_faults":actual["raw_token_faults"],"typed_matrix":True,"resource_fault":None,
        })
        self.assertEqual(response["isolated"],30)
        self.assertEqual(len(response["equivalents"]),1)
        self.assertTrue(Path(response["restored"]).is_dir())
        self.assertTrue(Path(response["equivalents"][0]).is_dir())

    def test_root_host_upgrade_metadata_without_predecessor_isolated(self):
        actual=json.loads(RUST_CURRENT_HOST_MARKER_BYTES)
        wire=actual["record_wire"];manifest_wire=actual["manifest_wire"]
        record=json.loads(wire)
        self.assertIsNone(record["predecessor_surface_id"])
        self.assertEqual(record["manifest"]["retired"],[])
        self.assertTrue(all(item["renamed_from"] is None for item in record["manifest"]["items"]))
        self.assertEqual(record["manifest"]["items"][0]["name"],"enabled")
        self.assertEqual(json.loads(manifest_wire),record["manifest"])
        self.assertEqual(wire.count(manifest_wire),1)
        self.assertEqual(manifest_wire.count('"retired":[]'),1)
        self.assertEqual(manifest_wire.count('"renamed_from":null'),9)
        self.assertEqual(record["manifest_digest"],sha256_text(manifest_wire))
        digest_token='"manifest_digest":"'+record["manifest_digest"]+'"'
        self.assertEqual(wire.count(digest_token),1)
        self.assertEqual(wire.count(actual["source_wire"]),1)
        scenario=Scenario(self,CURRENT)
        con=connect(scenario.history)
        try:
            con.execute("INSERT INTO revoke_watermark VALUES(?,?,?)",
                ("name-coverage",1,sha256_text("root-rust-current-host-anchor-1")))
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)",
                ("name-coverage","artifact",record["id"],"trusted-actor",wire))
        finally:
            con.close()
        anchor=scenario.anchor("root-host-live")
        backup=scenario.backup("root-host-backup")
        checks=RestoreTests()
        with _host_anchor_read_observer(self,anchor) as (anchor_image,observer):
            backup_image=_host_private_database_image(backup/"rsia.sqlite3")
            backup_files=_host_backup_image(backup)
            dest,result=scenario.restore(backup,anchor,"root-host-restored")
            checks.assert_restored(dest,result,0,"none")
            self.assertEqual(_host_private_database_image(dest/"rsia.sqlite3")[0],backup_image[0])
            self.assertEqual(_host_private_database_image(anchor),anchor_image)
            self.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
            self.assertEqual(_host_backup_image(backup),backup_files)
            for name,old,new in (
                ("retired",'"retired":[]','"retired":[{"name":"ghost","reason":"retired"}]'),
                ("renamed-from",'"renamed_from":null','"renamed_from":"ghost"'),
            ):
                with self.subTest(fault=name):
                    changed_manifest=manifest_wire.replace(old,new,1)
                    self.assertEqual(changed_manifest.replace(new,old,1),manifest_wire)
                    changed_digest=sha256_text(changed_manifest)
                    changed_token='"manifest_digest":"'+changed_digest+'"'
                    damaged=wire.replace(manifest_wire,changed_manifest,1).replace(digest_token,changed_token,1)
                    self.assertNotEqual(damaged,wire)
                    self.assertEqual(damaged.replace(changed_manifest,manifest_wire,1).replace(changed_token,digest_token,1),wire)
                    body=json.loads(damaged)
                    self.assertEqual(body["manifest_digest"],restore.host_digest(
                        restore.host_ordered(body["manifest"],restore.HOST_MANIFEST_FIELDS)))
                    self.assertEqual(damaged.count(actual["source_wire"]),1)
                    for field in ("id","schema_version","source","extracted","extracted_typed","predecessor_surface_id","upgrade_diff"):
                        self.assertEqual(body[field],record[field],name)
                    repaired=json.loads(changed_manifest)
                    if name=="retired":
                        self.assertEqual(repaired["retired"],[{"name":"ghost","reason":"retired"}])
                        repaired["retired"]=[]
                    else:
                        self.assertEqual(repaired["items"][0]["renamed_from"],"ghost")
                        repaired["items"][0]["renamed_from"]=None
                    self.assertEqual(repaired,record["manifest"])
                    copy=scenario.base/("root-damaged-"+name);shutil.copytree(backup,copy)
                    _host_rewrite_backup(copy,record["id"],damaged)
                    before=_host_private_database_image(copy/"rsia.sqlite3")
                    before_files=_host_backup_image(copy)
                    refused,result=scenario.restore(copy,anchor,"root-refused-"+name)
                    self.assertEqual(_host_private_database_image(copy/"rsia.sqlite3"),before)
                    self.assertEqual(_host_backup_image(copy),before_files)
                    self.assertEqual(_host_private_database_image(anchor),anchor_image)
                    self.assertEqual(_host_private_database_image(backup/"rsia.sqlite3"),backup_image)
                    self.assertEqual(_host_backup_image(backup),backup_files)
                    with self.assertRaisesRegex(restore.IsolationError,"^invalid current host raw JSON$",
                        msg=f"CLI rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"):
                        restore.read_current_host_raw(damaged,"name-coverage","artifact",record["id"])
                    checks.assert_isolated(scenario,refused,result,"invalid current host raw JSON")




class ManagementJobVersionProtectionTests(unittest.TestCase):
    def fixture_running_backup_job(self, scenario):
        """Software row fixture only; physical numbers never authorize publication."""
        identity = {"device": 1, "inode": 2, "uid": os.geteuid(), "mode": 448}
        ident = "management-job-backup-software-fixture"
        job = {
            "id": ident, "schema_version": "rsia.management_job.v2",
            "operation": "backup.create", "request_key": "backup-software-fixture",
            "payload_digest": hashlib.sha256(b"software-only").hexdigest(),
            "owner_actor": "admin", "owner_role": "admin", "state": "running",
            "step": "claimed", "private_input_ref": "management-input-backup-software-fixture",
            "result": None, "error_code": None, "cancel_requested": False,
            "lease_token": "snapshot-claim", "lease_until": 300, "generation": 1,
            "diagnostics": [], "created_at": 123,
            "backup": {
                "phase": "preparing", "durability": "unverified",
                "snapshot_generation": 1, "snapshot_lease_token": "snapshot-claim",
                "source": identity, "database": {**identity, "inode": 3, "mode": 384},
                "parent": {**identity, "inode": 4}, "temporary": {**identity, "inode": 5},
                "temporary_name": ".software-fixture.tmp-owned",
                "manifest_utf8": None, "manifest_sha256": None,
            },
        }
        raw = json.dumps(job, indent=2)
        con = connect(scenario.history)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)",
                    ("legacy-a", "job", ident, "admin", raw))
        con.commit()
        con.close()
        return ident, raw

    def test_running_backup_job_progress_survives_restore_without_rewrite(self):
        """Software restore fixture; Rust owns real Store/job/restore execution."""
        scenario = Scenario(self, CURRENT)
        ident, original = self.fixture_running_backup_job(scenario)
        backup = scenario.backup()
        anchor = scenario.anchor()
        before = database_image(anchor)
        dest, result = scenario.restore(backup, anchor, "running-backup-progress")
        self.assertEqual(result.returncode, 0, result.stderr)
        con = connect(dest / "rsia.sqlite3")
        copied, = con.execute("SELECT body FROM objects WHERE namespace=? AND kind='job' AND id=?",
                              ("legacy-a", ident)).fetchone()
        con.close()
        self.assertEqual(copied, original)
        self.assertEqual(json.loads(copied)["state"], "running")
        self.assertEqual(json.loads(copied)["backup"]["phase"], "preparing")
        self.assertEqual(database_image(anchor), before)
        self.assertFalse((dest / "backups").exists())

    def test_backup_job_manifest_keeps_watermarks_and_amounts(self):
        """Software manifest fixture preserves full amounts and namespace watermarks."""
        scenario = Scenario(self, CURRENT)
        self.fixture_running_backup_job(scenario)
        backup = scenario.backup()
        raw = (backup / "backup-manifest.json").read_bytes()
        manifest = json.loads(raw)
        self.assertEqual(set(manifest), {"schema_version", "complete", "database", "blobs",
                                         "migrations", "watermarks", "created_at"})
        self.assertEqual(manifest["schema_version"], "rsia.backup.v3")
        self.assertEqual({m["namespace"]: (m["seq"], m["digest"]) for m in manifest["watermarks"]}, WATERMARKS)
        image = database_image(backup / "rsia.sqlite3")
        anchor = scenario.anchor()
        dest, result = scenario.restore(backup, anchor, "backup-amounts")
        self.assertEqual(result.returncode, 0, result.stderr)
        restored = database_image(dest / "rsia.sqlite3")
        self.assertEqual(restored, image)
        con = connect(dest / "rsia.sqlite3")
        self.assertEqual(con.execute("SELECT spent_micros,reserved_micros FROM root_budgets WHERE billing_scope='scope'").fetchone(), (11, 7))
        self.assertEqual(con.execute("SELECT state,reserved_micros,lease_epoch FROM root_budget_calls WHERE call_id='call'").fetchone(), ("reserved", 7, 3))
        con.close()
        self.assertEqual((backup / "backup-manifest.json").read_bytes(), raw)

    def test_management_job_v1_v2_protection_matches_rust(self):
        import re
        rust = (ROOT / "crates/evo-storage/src/lifecycle.rs").read_text()
        action = re.search(r"PROTECTED_ACTION_SCHEMA_VERSIONS: \[&str; \d+\] = \[(.*?)\];", rust, re.S).group(1)
        schemas = re.findall(r'"([^"]+)"', action)
        self.assertEqual(schemas[12], "rsia.management_job.v2")
        self.assertIn("rsia.management_job.v1", schemas)
        con = sqlite3.connect(":memory:")
        self.addCleanup(con.close)
        con.execute("CREATE TABLE objects(namespace,kind,id,body)")
        for index, schema in enumerate(schemas):
            con.execute("INSERT INTO objects VALUES(?,?,?,?)", ("n", "job", str(index), json.dumps({"id":str(index),"schema_version":schema,"state":"draining"})))
        facts = restore.protected_facts(con, {"n"})
        self.assertEqual({fact[3]["schema_version"] for fact in facts}, set(schemas))
        self.assertEqual(len(facts), len(schemas))

    def test_management_job_v2_tamper_isolates_restore(self):
        scenario = Scenario(self, CURRENT)
        con = connect(scenario.history)
        for version in (1, 2):
            ident = f"management-job-protected-v{version}"
            job = {"id":ident,"schema_version":f"rsia.management_job.v{version}","operation":"meta.start","request_key":f"restore-v{version}","payload_digest":hashlib.sha256(b"fixture").hexdigest(),"owner_actor":"admin","owner_role":"admin","state":"draining","step":"claimed","private_input_ref":f"management-input-v{version}","result":None,"error_code":None,"cancel_requested":True,"lease_token":"owned-lease","lease_until":10,"generation":1,"diagnostics":[],"created_at":1}
            if version == 2:
                job["cancel_arrival"] = "after_side_effect"
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)", ("legacy-a","job",ident,"admin",json.dumps(job)))
        con.commit()
        con.close()
        backup = scenario.backup()
        anchor = scenario.anchor()
        dest, result = scenario.restore(backup, anchor, "matching-management-facts")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(dest.is_dir())
        con = connect(anchor)
        con.execute("UPDATE objects SET body=json_set(body,'$.cancel_arrival','before_side_effect') WHERE id='management-job-protected-v2'")
        con.commit()
        con.close()
        before = database_image(anchor)
        refused, result = scenario.restore(backup, anchor, "changed-management-facts")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "ISOLATE consumed query/alpha/dispatch/accounting facts changed; make a fresh backup; not mounting\n")
        self.assertFalse(refused.exists())
        self.assertEqual(database_image(anchor), before)

def _permission_image(root):
    result = {}
    def visit(path):
        info = path.lstat()
        link = stat.S_ISLNK(info.st_mode)
        result[path.relative_to(root).as_posix()] = (
            stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), info.st_uid,
            info.st_nlink, info.st_dev, info.st_ino,
            os.readlink(path) if link else None,
            path.read_bytes() if stat.S_ISREG(info.st_mode) else None,
        )
        if stat.S_ISDIR(info.st_mode) and not link:
            for child in path.iterdir():
                visit(child)
    visit(root)
    return result


class LocalPermissionsTests(unittest.TestCase):
    def _healthy(self, versions=CURRENT):
        scenario = Scenario(self, versions)
        backup = scenario.backup()
        anchor = scenario.anchor()
        dest, result = scenario.restore(backup, anchor, "permission-healthy")
        RestoreTests.assert_restored(self, dest, result, 0,
            ",".join(str(v) for v in CURRENT if v not in versions) or "none")
        self.assertEqual(database_image(dest / "rsia.sqlite3"), database_image(anchor))
        return scenario, backup, anchor

    def _refuse(self, scenario, backup, anchor, reason, dest=None):
        dest = dest or scenario.base / "permission-refused"
        delta = scenario.delta(backup)
        argv = [str(SCRIPT), "--backup", str(backup), "--dest", str(dest),
                "--revoke-delta", str(delta), "--trusted-revocations-db", str(anchor),
                "--defer-scrub"]
        before = _permission_image(scenario.base)
        stdout, stderr = io.StringIO(), io.StringIO()
        # A regression reaching any SQLite reader is an actual test failure;
        # this observer supplies no substitute data or successful result.
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(restore, "readonly", side_effect=AssertionError("permission refusal reached SQLite")), \
             mock.patch.object(Path, "mkdir", side_effect=AssertionError("permission refusal created a temporary directory")), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            code = restore.main()
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), f"ISOLATE {reason}; not mounting\n")
        self.assertEqual(_permission_image(scenario.base), before)
        self.assertFalse(dest.exists())
        self.assertEqual(list(dest.parent.glob(f".{dest.name}.restore-*")), [])

    def test_backup_root_ancestor_symlink_refuses_before_temp(self):
        scenario, backup, anchor = self._healthy()
        link = scenario.base / "backup-via-link"
        link.symlink_to(scenario.base, target_is_directory=True)
        self._refuse(scenario, link / backup.name, anchor, "symlink in supplied path ancestry")
        child = backup.parent / "backup-link-child"
        child.mkdir(mode=0o700)
        nested_link = backup.parent / "backup-child-link"
        nested_link.symlink_to(child, target_is_directory=True)
        supplied = nested_link / ".." / backup.name
        self.assertEqual(Path(os.path.abspath(supplied)), backup)
        self.assertEqual(supplied.resolve(strict=True), backup)
        self._refuse(scenario, supplied, anchor, "symlink in supplied path ancestry")

    def test_anchor_ancestor_symlink_refuses_before_temp(self):
        scenario, backup, anchor = self._healthy()
        link = scenario.base / "anchor-via-link"
        link.symlink_to(anchor.parent, target_is_directory=True)
        self._refuse(scenario, backup, link / anchor.name, "symlink in supplied path ancestry")
        child = anchor.parent / "anchor-link-child"
        child.mkdir(mode=0o700)
        nested_link = anchor.parent / "anchor-child-link"
        nested_link.symlink_to(child, target_is_directory=True)
        supplied = nested_link / ".." / anchor.name
        self.assertEqual(Path(os.path.abspath(supplied)), anchor)
        self.assertEqual(supplied.resolve(strict=True), anchor)
        self._refuse(scenario, backup, supplied, "symlink in supplied path ancestry")

    def test_destination_parent_symlink_refuses_before_temp(self):
        scenario, backup, anchor = self._healthy()
        link = scenario.base / "destination-via-link"
        link.symlink_to(scenario.base, target_is_directory=True)
        self._refuse(scenario, backup, anchor, "symlink in supplied path ancestry", link / "refused")
        child = scenario.base / "destination-link-child"
        child.mkdir(mode=0o700)
        nested_link = scenario.base / "destination-child-link"
        nested_link.symlink_to(child, target_is_directory=True)
        supplied = nested_link / ".." / "refused"
        self.assertEqual(Path(os.path.abspath(supplied)), scenario.base / "refused")
        self.assertEqual(supplied.parent.resolve(strict=True), scenario.base)
        self._refuse(scenario, backup, anchor, "symlink in supplied path ancestry", supplied)

    def test_writable_destination_parent_has_no_sticky_exception(self):
        scenario, backup, anchor = self._healthy()
        parent = scenario.base / "writable-publish-parent"
        parent.mkdir(mode=0o700)
        parent.chmod(0o1777)
        self._refuse(scenario, backup, anchor, "data_directory_insecure", parent / "refused")

    def test_group_readable_backup_member_refuses_before_temp(self):
        scenario, backup, anchor = self._healthy()
        (backup / "rsia.sqlite3").chmod(0o640)
        self._refuse(scenario, backup, anchor, "data_directory_insecure")

    def test_restore_outputs_private_directories_and_members_under_loose_umask(self):
        scenario, backup, anchor = self._healthy([1, 2, 4, 5, 6])
        dest = scenario.base / "wide-mask-restored"
        delta = scenario.delta(backup)
        child = r"""
import importlib.util,json,os,sqlite3,sys
script=sys.argv[1]
spec=importlib.util.spec_from_file_location('permission_restore',script)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
sys.argv=[script,*sys.argv[2:]]
os.umask(0)
code=module.main()
mask=os.umask(0)
with sqlite3.connect(':memory:') as con:
    version,source_id=con.execute('SELECT sqlite_version(),sqlite_source_id()').fetchone()
print('AG157_PY_SQLITE_V1 '+json.dumps({'version':version,'source_id':source_id,'umask_after_restore':mask},sort_keys=True))
raise SystemExit(code)
"""
        result = subprocess.run([sys.executable, "-B", "-c", child, str(SCRIPT),
            "--backup", str(backup), "--dest", str(dest), "--revoke-delta", str(delta),
            "--trusted-revocations-db", str(anchor), "--defer-scrub"], capture_output=True, text=True, timeout=120,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], "RESTORE_OK events=0 migrations_applied=7,8,9,10")
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[1].startswith("SCRUB_DEFERRED "))
        self.assertTrue(lines[2].startswith("AG157_PY_SQLITE_V1 "))
        observed = json.loads(lines[2].split(" ", 1)[1])
        self.assertEqual(observed["umask_after_restore"], 0)
        self.assertTrue(observed["version"])
        self.assertTrue(observed["source_id"])
        print(lines[2])  # Actual Python linkage; SQLx linkage has its own Rust evidence.
        self.assertEqual(database_image(dest / "rsia.sqlite3"), database_image(anchor))
        for path in [dest, *dest.rglob("*")]:
            info = path.lstat()
            self.assertFalse(stat.S_ISLNK(info.st_mode))
            self.assertEqual(info.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700 if path.is_dir() else 0o600)
        self.assertTrue((dest / "restore.json").is_file())
        self.assertTrue((dest / "restore.migrations.json").is_file())

    def test_restore_receipt_and_migration_side_record_are_0600(self):
        scenario, backup, anchor = self._healthy([1, 2, 4, 5, 6])
        dest, result = scenario.restore(backup, anchor, "receipts-private")
        RestoreTests.assert_restored(self, dest, result, 0, "7,8,9,10")
        receipt = json.loads((dest / "restore.json").read_text())
        side = json.loads((dest / "restore.migrations.json").read_text())
        self.assertEqual(receipt["schema_version"], "rsia.restore_receipt.v3")
        self.assertEqual(side["schema"], "rsia.restore_migrations.v1")
        self.assertEqual(side["source_versions"], [1, 2, 4, 5, 6])
        self.assertEqual(side["current_versions"], CURRENT)
        self.assertEqual([x["version"] for x in side["applied"]], [7, 8, 9, 10])
        self.assertEqual((dest / "restore.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((dest / "restore.migrations.json").stat().st_mode & 0o777, 0o600)

    def test_permission_refusal_preserves_source_anchor_and_destination_snapshot(self):
        scenario, backup, anchor = self._healthy()
        parent = scenario.base / "destination-parent"
        parent.mkdir(mode=0o700)
        with os.fdopen(os.open(parent / "canary", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as writer:
            writer.write(b"retained destination bytes")
        anchor.chmod(0o640)
        backup_before = _permission_image(backup)
        anchor_before = _permission_image(anchor.parent)
        parent_before = _permission_image(parent)
        self._refuse(scenario, backup, anchor, "data_directory_insecure", parent / "refused")
        self.assertEqual(_permission_image(backup), backup_before)
        self.assertEqual(_permission_image(anchor.parent), anchor_before)
        self.assertEqual(_permission_image(parent), parent_before)


class StagePlanRestoreTests(unittest.TestCase):
    """AG-141 0008 prefix upgrade and root_budget_stage_plan% restore protection."""

    PLAN_DIGEST = "a" * 64
    FACT_CHANGED = "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"

    def _binding_sql(self, seq):
        return f"""
INSERT INTO root_budget_stage_plan_bindings(
 billing_scope,seq,plan_schema,plan_digest,plan_body,payer_id,root_total_micros,
 currency,pricing_version,authorization_receipt_digest,authorizing_namespace,
 bound_by_actor,created_at)
VALUES('scope',{seq},'rsia.root_stage_budget_plan.v1','{self.PLAN_DIGEST}',
 '{{"schema_version":"rsia.root_stage_budget_plan.v1"}}','payer',1000,'USD','price',
 'authorization','legacy-a','admin',{100 + seq});
"""

    def _control_sql(self, seq):
        return f"""
INSERT INTO root_budget_stage_plan_controls(
 billing_scope,namespace,control_kind,control_id,control_digest,binding_seq,plan_digest,created_at)
VALUES('scope','legacy-a','control','control-1','{self.PLAN_DIGEST}',{seq},'{self.PLAN_DIGEST}',123);
"""

    def _call_relation_sql(self, seq):
        return f"""
INSERT INTO root_budget_stage_plan_calls(
 billing_scope,call_id,namespace,stage,binding_seq,plan_digest,course_producer_ref,created_at)
VALUES('scope','call','legacy-a','optimization',{seq},'{self.PLAN_DIGEST}',NULL,123);
"""

    def _apply(self, path, sql):
        con = connect(path)
        con.executescript(sql)
        con.close()

    def test_stage_plan_prefix_upgrade_keeps_old_checksums(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6, 7])
        backup = scenario.backup()
        dest, result = scenario.restore(backup, scenario.anchor())
        RestoreTests.assert_restored(self, dest, result, 0, "8,9,10")
        con = sqlite3.connect(dest / "rsia.sqlite3")
        rows = dict(
            (version, bytes(checksum))
            for version, checksum in con.execute("SELECT version,checksum FROM _sqlx_migrations")
        )
        con.close()
        self.assertEqual(sorted(rows), CURRENT)
        for version in [1, 2, 4, 5, 6, 7, 8, 9, 10]:
            self.assertEqual(rows[version], hashlib.sha384(migration_file(version).read_bytes()).digest())
        side = json.loads((dest / "restore.migrations.json").read_text())
        self.assertEqual(side["source_versions"], [1, 2, 4, 5, 6, 7])
        self.assertEqual(side["current_versions"], CURRENT)
        self.assertEqual([entry["version"] for entry in side["applied"]], [8, 9, 10])

    def test_restore_keeps_binding_sequence_and_full_preimages(self):
        scenario = Scenario(self, CURRENT)
        self._apply(
            scenario.history,
            self._binding_sql(1)
            + self._binding_sql(2)
            + self._control_sql(2)
            + self._call_relation_sql(2),
        )
        backup = scenario.backup()
        dest, result = scenario.restore(backup, scenario.anchor())
        RestoreTests.assert_restored(self, dest, result, 0, "none")
        source = sqlite3.connect(scenario.history)
        restored = sqlite3.connect(dest / "rsia.sqlite3")
        for table in (
            "root_budget_stage_plan_bindings",
            "root_budget_stage_plan_controls",
            "root_budget_stage_plan_calls",
        ):
            query = f"SELECT * FROM {table} ORDER BY rowid"
            self.assertEqual(restored.execute(query).fetchall(), source.execute(query).fetchall(), table)
        source.close()
        restored.close()

    def test_restore_cannot_rewind_active_stage_plan(self):
        scenario = Scenario(self, CURRENT)
        self._apply(scenario.history, self._binding_sql(1))
        backup = scenario.backup()
        anchor = scenario.anchor()
        self._apply(anchor, self._binding_sql(2))
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_restore_preserves_uncertain_stage_usage(self):
        scenario = Scenario(self, CURRENT)
        self._apply(
            scenario.history,
            self._binding_sql(1)
            + self._call_relation_sql(1)
            + "UPDATE root_budget_calls SET state='uncertain' WHERE billing_scope='scope' AND call_id='call';",
        )
        backup = scenario.backup()
        dest, result = scenario.restore(backup, scenario.anchor())
        RestoreTests.assert_restored(self, dest, result, 0, "none")
        con = sqlite3.connect(dest / "rsia.sqlite3")
        state, reserved, actual = con.execute(
            "SELECT state,reserved_micros,actual_cost_micros FROM root_budget_calls WHERE billing_scope='scope' AND call_id='call'"
        ).fetchone()
        self.assertEqual((state, reserved, actual), ("uncertain", 7, None))
        self.assertEqual(
            con.execute("SELECT count(*) FROM root_budget_stage_plan_calls").fetchone(),
            (1,),
        )
        con.close()

    def test_restore_rejects_missing_call_plan_relation(self):
        scenario = Scenario(self, CURRENT)
        self._apply(scenario.history, self._binding_sql(1))
        backup = scenario.backup()
        anchor = scenario.anchor()
        self._apply(anchor, self._call_relation_sql(1))
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_old_backup_without_bindings_stays_unbound(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6, 7])
        backup = scenario.backup()
        dest, result = scenario.restore(backup, scenario.anchor())
        RestoreTests.assert_restored(self, dest, result, 0, "8,9,10")
        con = sqlite3.connect(dest / "rsia.sqlite3")
        self.assertEqual(
            con.execute("SELECT count(*) FROM root_budget_stage_plan_bindings").fetchone(),
            (0,),
        )
        self.assertEqual(
            con.execute("SELECT count(*) FROM root_budget_stage_plan_controls").fetchone(),
            (0,),
        )
        self.assertEqual(
            con.execute("SELECT count(*) FROM root_budget_stage_plan_calls").fetchone(),
            (0,),
        )
        self.assertEqual(
            con.execute("SELECT count(*) FROM _sqlx_migrations WHERE version=8").fetchone(),
            (1,),
        )
        con.close()

class MemoryRecordRevocationTests(unittest.TestCase):
    RECORD = "rec_" + "0" * 32
    UNNAMED = "trusted memory record tombstone names no record"

    def revoked_after_backup(self, namespace="legacy-a", kind="memory_record", record_id=None):
        """A backup, and an anchor that has since revoked `record_id` as `kind`."""
        rid = self.RECORD if record_id is None else record_id
        scenario = Scenario(self, CURRENT)
        if namespace is not None:
            insert_memory_record(scenario.history, rid, namespace)
        backup = scenario.backup()
        anchor = scenario.anchor()
        base_seq, base_digest = WATERMARKS["legacy-a"]
        latest_digest = sha256_text("legacy-a-4")
        body = json.dumps({**tombstone(rid, base_seq + 1, latest_digest, "revoked", 9), "source_kind": kind})
        con = connect(anchor)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone',?,'admin',?)", (rid, body))
        con.execute("UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace='legacy-a'", (base_seq + 1, latest_digest))
        con.close()
        event = {
            "seq": base_seq + 1, "previous_digest": base_digest, "digest": latest_digest,
            "source_kind": kind, "source_id": rid, "tombstone_digest": sha256_text(body),
            "reason": "revoked", "created_at": 9,
        }
        delta = scenario.delta(backup, [event], (base_seq + 1, latest_digest))
        return scenario, scenario.restore(backup, anchor, delta=delta)

    def test_a_memory_record_revocation_is_replayed(self):
        _, (dest, result) = self.revoked_after_backup()
        RestoreTests.assert_restored(self, dest, result, 1, "none")
        con = sqlite3.connect(dest / "rsia.sqlite3")
        self.assertEqual(
            con.execute("SELECT source_kind,source_id,state FROM revoke_cleanup_jobs WHERE source_id=?", (self.RECORD,)).fetchall(),
            [("memory_record", self.RECORD, "pending")],
        )
        con.close()

    def test_a_record_tombstone_without_a_record_of_its_namespace_is_isolated(self):
        for namespace in (None, "legacy-b"):
            scenario, (dest, result) = self.revoked_after_backup(namespace)
            RestoreTests.assert_isolated(self, scenario, dest, result, self.UNNAMED)
        # Non-canonical record IDs must be isolated even if a row was stored under them.
        scenario, (dest, result) = self.revoked_after_backup("legacy-a", record_id="memrec_" + "0" * 32)
        RestoreTests.assert_isolated(self, scenario, dest, result, self.UNNAMED)

    def test_delta_events_accept_only_registered_source_kinds(self):
        event = {
            "seq": 1, "previous_digest": "a" * 64, "digest": "b" * 64, "source_kind": "memory_record",
            "source_id": self.RECORD, "tombstone_digest": "c" * 64, "reason": "revoked", "created_at": 9,
        }
        restore.verify_delta_event(event)
        with self.assertRaisesRegex(restore.IsolationError, "^unsupported delta source kind$"):
            restore.verify_delta_event({**event, "source_kind": "memory_bank"})

    def test_a_tombstone_of_an_unregistered_kind_is_isolated(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        base_seq = WATERMARKS["legacy-a"][0]
        body = json.dumps({**tombstone(self.RECORD, base_seq - 2, "a" * 64), "source_kind": "memory_bank"})
        con = connect(anchor)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone',?,'admin',?)", (self.RECORD, body))
        con.close()
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, "unknown trusted tombstone schema")


class TrustedRevocationSourceTests(unittest.TestCase):
    """A0A-15: a control plane upgraded past this script stays a revocation source only.

    It may carry later migrations after the compiled set, numbered without a gap.
    Versions from 11 up are software stand-ins; those files do not exist yet."""

    CHECKSUMS = "database migration checksums differ from current code"
    FACT_CHANGED = "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"
    LATER = (11, 12, 13)

    def upgraded(self, scenario, name="upgraded", later=LATER):
        anchor = scenario.anchor(name)
        con = connect(anchor)
        for index, version in enumerate(later):
            con.executescript(f"CREATE TABLE later_{index}(id TEXT PRIMARY KEY) STRICT;")
            con.execute(
                "INSERT INTO _sqlx_migrations ( version, description, success, checksum, execution_time ) "
                "VALUES ( ?, 'later', TRUE, ?, 1 )",
                (version, hashlib.sha384(str(version).encode()).digest()),
            )
        con.close()
        return anchor

    def change(self, path, sql, parameters=()):
        con = connect(path)
        con.execute(sql, parameters)
        con.close()

    def test_an_upgraded_source_is_accepted_and_its_revocation_is_replayed(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = self.upgraded(scenario)
        base_seq, base_digest = WATERMARKS["legacy-a"]
        latest_digest = sha256_text("legacy-a-4")
        body = json.dumps(tombstone("run-1", base_seq + 1, latest_digest, "revoked after the upgrade", 9))
        self.change(anchor, "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone','run-1','admin',?)", (body,))
        self.change(anchor, "UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace='legacy-a'", (base_seq + 1, latest_digest))
        event = {
            "seq": base_seq + 1, "previous_digest": base_digest, "digest": latest_digest,
            "source_kind": "run", "source_id": "run-1", "tombstone_digest": sha256_text(body),
            "reason": "revoked after the upgrade", "created_at": 9,
        }
        before = database_image(anchor)
        dest, result = scenario.restore(backup, anchor, delta=scenario.delta(backup, [event], (base_seq + 1, latest_digest)))
        RestoreTests.assert_restored(self, dest, result, 1, "none")
        self.assertEqual(database_image(anchor), before)
        con = sqlite3.connect(dest / "rsia.sqlite3")
        self.assertEqual(con.execute("SELECT version FROM _sqlx_migrations ORDER BY version").fetchall(), [(v,) for v in CURRENT])
        self.assertIsNone(con.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'later%'").fetchone())
        self.assertEqual(con.execute("SELECT source_id,state FROM revoke_cleanup_jobs WHERE source_id='run-1'").fetchall(), [("run-1", "pending")])
        con.close()

    def test_the_same_database_is_refused_as_a_restore_target(self):
        scenario = Scenario(self, CURRENT)
        anchor = self.upgraded(scenario)
        con = restore.readonly(anchor)
        self.addCleanup(con.close)
        with self.assertRaisesRegex(restore.IsolationError, f"^{self.CHECKSUMS}$"):
            restore.verify_db_schema(con, restore.current_migrations())
        # A backup of it is isolated by the manifest's prefix rule, which runs first.
        current = scenario.backup("current")
        shutil.copyfile(anchor, scenario.history)
        backup = scenario.backup("from-upgraded")
        dest, result = scenario.restore(backup, anchor, delta=scenario.delta(current))
        RestoreTests.assert_isolated(self, scenario, dest, result, NOT_A_PREFIX)

    def test_a_changed_checksum_among_the_current_set_is_refused(self):
        self.assertEqual(len(CURRENT), 9)
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        for version in CURRENT:
            with self.subTest(version=version):
                anchor = self.upgraded(scenario, f"anchor-{version}")
                self.change(anchor, "UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=?", (version,))
                dest, result = scenario.restore(backup, anchor, f"restored-{version}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.CHECKSUMS)

    def test_a_missing_or_unsuccessful_migration_is_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        for name, sql in (
            ("missing-1", "DELETE FROM _sqlx_migrations WHERE version=1"),
            ("missing-5", "DELETE FROM _sqlx_migrations WHERE version=5"),
            ("missing", "DELETE FROM _sqlx_migrations WHERE version=10"),
            ("unsuccessful-known", "UPDATE _sqlx_migrations SET success=2 WHERE version=10"),
            ("unsuccessful-later", "UPDATE _sqlx_migrations SET success=0 WHERE version=12"),
            ("success-two", "UPDATE _sqlx_migrations SET success=2 WHERE version=11"),
        ):
            with self.subTest(name=name):
                anchor = self.upgraded(scenario, name)
                self.change(anchor, sql)
                dest, result = scenario.restore(backup, anchor, f"restored-{name}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.CHECKSUMS)

    def test_any_gapless_run_of_later_migrations_is_accepted(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        for index, later in enumerate([(11,), (11, 12), (11, 12, 13), tuple(range(11, 16))]):
            with self.subTest(later=later):
                anchor = self.upgraded(scenario, f"run-{index}", later)
                dest, result = scenario.restore(backup, anchor, f"restored-{index}")
                RestoreTests.assert_restored(self, dest, result, 0, "none")

    def test_a_prefix_backup_is_upgraded_against_an_upgraded_source(self):
        scenario = Scenario(self, [1, 2, 4, 5, 6])
        backup = scenario.backup()
        dest, result = scenario.restore(backup, self.upgraded(scenario))
        RestoreTests.assert_restored(self, dest, result, 0, "7,8,9,10")

    def test_later_migrations_that_are_not_a_gapless_run_are_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        cases = [(0,), (-1,), (3,), (10.5,), ("later",), (12,), (13,), (11, 13), (11, 12, 14)]
        for index, later in enumerate(cases):
            with self.subTest(later=later):
                anchor = self.upgraded(scenario, f"extra-{index}", later)
                dest, result = scenario.restore(backup, anchor, f"restored-{index}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.CHECKSUMS)

    def test_an_upgraded_source_failing_the_integrity_check_is_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = self.upgraded(scenario)
        con = connect(anchor)
        # An index redeclared over another column: its stored entries no longer match the table.
        con.executescript(
            "CREATE TABLE later_bad(a,b); CREATE INDEX later_bad_i ON later_bad(a);"
            "INSERT INTO later_bad VALUES(1,2); PRAGMA writable_schema=ON;"
            "UPDATE sqlite_master SET sql='CREATE INDEX later_bad_i ON later_bad(b)' WHERE name='later_bad_i';"
        )
        con.close()
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, "database integrity failed")

    def test_the_job_that_made_the_backup_closes_the_window_once_it_finishes(self):
        scenario = Scenario(self, CURRENT)
        ident, _ = ManagementJobVersionProtectionTests.fixture_running_backup_job(self, scenario)
        backup = scenario.backup()
        anchor = self.upgraded(scenario)
        self.change(anchor, "UPDATE objects SET body=json_set(body,'$.state','succeeded') WHERE id=?", (ident,))
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_a_repeated_ledger_row_is_refused(self):
        expected = restore.current_migrations()
        for source in (False, True):
            con = sqlite3.connect(":memory:")
            # No primary key: a rewritten ledger can hold the same row twice.
            con.execute("CREATE TABLE _sqlx_migrations(version,checksum,success)")
            rows = [(version, bytes.fromhex(checksum), 1) for version, checksum in expected.items()]
            con.executemany("INSERT INTO _sqlx_migrations VALUES(?,?,?)", rows)
            restore.verify_db_schema(con, expected, revocation_source=source)
            con.execute("INSERT INTO _sqlx_migrations VALUES(?,?,?)", rows[0])
            with self.assertRaisesRegex(restore.IsolationError, self.CHECKSUMS):
                restore.verify_db_schema(con, expected, revocation_source=source)
            con.close()
        newest = max(expected)
        for later in [(newest + 1, newest + 1), (newest + 1, newest + 1, newest + 2)]:
            with self.subTest(later=later):
                con = sqlite3.connect(":memory:")
                con.execute("CREATE TABLE _sqlx_migrations(version,checksum,success)")
                rows = [(version, bytes.fromhex(checksum), 1) for version, checksum in expected.items()]
                rows += [(version, b"later", 1) for version in later]
                con.executemany("INSERT INTO _sqlx_migrations VALUES(?,?,?)", rows)
                with self.assertRaisesRegex(restore.IsolationError, self.CHECKSUMS):
                    restore.verify_db_schema(con, expected, revocation_source=True)
                con.close()

    def test_a_later_version_that_is_not_an_integer_is_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = self.upgraded(scenario, later=(11,))
        con = connect(anchor)
        # Rebuilt without column types, the ledger keeps 9.0 as a REAL.
        con.executescript(
            "CREATE TABLE ledger(version,description,installed_on,success,checksum,execution_time);"
            "INSERT INTO ledger SELECT * FROM _sqlx_migrations; DROP TABLE _sqlx_migrations;"
            "ALTER TABLE ledger RENAME TO _sqlx_migrations;"
            "UPDATE _sqlx_migrations SET version=11.0 WHERE version=11;"
        )
        self.assertEqual(
            con.execute("SELECT typeof(version) FROM _sqlx_migrations WHERE version=11").fetchone(), ("real",)
        )
        con.close()
        dest, result = scenario.restore(backup, anchor)
        RestoreTests.assert_isolated(self, scenario, dest, result, self.CHECKSUMS)

    def test_a_backup_source_failing_the_integrity_check_is_refused(self):
        scenario = Scenario(self, CURRENT)
        # An index redeclared over another column, in the copy the manifest hashes.
        backup = scenario.backup(
            db_sql="CREATE TABLE later_bad(a,b); CREATE INDEX later_bad_i ON later_bad(a);"
            "INSERT INTO later_bad VALUES(1,2); PRAGMA writable_schema=ON;"
            "UPDATE sqlite_master SET sql='CREATE INDEX later_bad_i ON later_bad(b)' WHERE name='later_bad_i';"
        )
        dest, result = scenario.restore(backup, self.upgraded(scenario))
        RestoreTests.assert_isolated(self, scenario, dest, result, "database integrity failed")

    def test_a_changed_root_budget_table_set_is_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        changes = {
            "column": "ALTER TABLE root_budgets ADD COLUMN later TEXT",
            "table": "CREATE TABLE root_budget_later(id TEXT PRIMARY KEY)",
        }
        for name, sql in changes.items():
            with self.subTest(name=name):
                anchor = self.upgraded(scenario, f"budget-{name}")
                self.change(anchor, sql)
                dest, result = scenario.restore(backup, anchor, f"restored-{name}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_one_more_management_job_or_spend_is_refused(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        job = {"id": "management-job-later", "schema_version": "rsia.management_job.v2", "state": "completed"}
        for name, sql, parameters in (
            ("job", "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','job',?,'admin',?)",
             (job["id"], json.dumps(job))),
            ("spend", "INSERT INTO root_budget_calls(billing_scope,call_id,dispatch_group_id,namespace,stage,"
             "actual_input_digest,reserved_micros,state,lease_token,lease_epoch,lease_until,created_at) "
             "VALUES('scope','later','group','legacy-a','optimization','input',1,'reserved','later',1,300,124)", ()),
        ):
            with self.subTest(name=name):
                anchor = self.upgraded(scenario, name)
                dest, result = scenario.restore(backup, anchor, f"same-{name}")
                RestoreTests.assert_restored(self, dest, result, 0, "none")
                self.change(anchor, sql, parameters)
                dest, result = scenario.restore(backup, anchor, f"changed-{name}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)


class NewNamespaceRestoreTests(unittest.TestCase):
    """plan2:D-119, plan2:LC-07: namespaces the trusted database has and the backup does not."""

    FACT_CHANGED = "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"
    NO_WATERMARK = "namespace added after the backup has no revoke watermark"
    NOT_LEVEL_0 = "namespace added after the backup is not at revocation level 0; make a fresh backup"
    LEVEL_0 = (0, "0" * 64)

    def setUp(self):
        self.scenario = Scenario(self, CURRENT)
        self.backup = self.scenario.backup()
        self.anchor = self.scenario.anchor()

    def add(self, path, namespace, mark=LEVEL_0, kind="artifact", body=None, sql=""):
        con = connect(path)
        if mark:
            con.execute("INSERT INTO revoke_watermark VALUES(?,?,?)", (namespace, *mark))
        con.execute(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,'added','admin',?)",
            (namespace, kind, json.dumps({"id": "added", **(body or {})})),
        )
        con.executescript(sql)
        con.close()

    def restore(self):
        return self.scenario.restore(self.backup, self.anchor)

    def assert_accepted(self, new):
        dest, result = self.restore()
        RestoreTests.assert_restored(self, dest, result, 0, "none", new)

    def assert_refused(self, reason):
        dest, result = self.restore()
        RestoreTests.assert_isolated(self, self.scenario, dest, result, reason)

    def test_no_new_namespace_is_an_empty_array(self):
        self.assert_accepted([])

    def test_a_level_0_namespace_with_ordinary_objects_is_accepted_and_named(self):
        self.add(self.anchor, "ns-new", sql="INSERT INTO audit(namespace,payload,previous_hash,digest) VALUES('ns-new','{}','p','d');")
        self.assert_accepted(["ns-new"])

    def test_new_namespaces_are_listed_in_byte_order(self):
        self.add(self.anchor, "ns-b")
        self.add(self.anchor, "ns-Z")
        con = connect(self.anchor)
        con.execute("INSERT INTO revoke_watermark VALUES('ns-a',?,?)", self.LEVEL_0)
        con.close()
        self.assert_accepted(["ns-Z", "ns-a", "ns-b"])

    def test_a_new_namespace_above_level_0_is_refused(self):
        self.add(self.anchor, "ns-new", mark=(1, sha256_text("ns-new-1")))
        self.assert_refused(self.NOT_LEVEL_0)

    def test_a_new_namespace_at_seq_0_with_another_digest_is_refused(self):
        self.add(self.anchor, "ns-new", mark=(0, sha256_text("ns-new-0")))
        self.assert_refused(self.NOT_LEVEL_0)

    def test_a_new_namespace_without_a_watermark_row_is_refused(self):
        self.add(self.anchor, "ns-new", mark=None)
        self.assert_refused(self.NO_WATERMARK)

    def test_a_new_namespace_with_only_audit_rows_needs_a_watermark_row(self):
        audit = "INSERT INTO audit(namespace,payload,previous_hash,digest) VALUES('ns-new','{}','p','d')"
        con = connect(self.anchor)
        con.execute(audit)
        con.close()
        self.assert_refused(self.NO_WATERMARK)
        con = connect(self.anchor)
        con.execute("INSERT INTO revoke_watermark VALUES('ns-new',?,?)", self.LEVEL_0)
        con.close()
        self.assert_accepted(["ns-new"])

    def test_a_tombstone_at_level_0_is_refused(self):
        self.add(self.anchor, "ns-new", kind="tombstone")
        self.assert_refused("namespace added after the backup has a tombstone at revocation level 0")

    def _unwatermarked_backup_reason(self, *namespaces):
        names = ", ".join(namespaces)
        return (
            f"backup has namespace(s) with state and no revoke watermark ({names}); "
            "restore with the older script and program that produced this backup, "
            "start and stop it cleanly once, upgrade with `rsia upgrade-snapshot`, "
            "and make a fresh backup"
        )

    def _upgraded_unwatermarked_backup_reason(self, *namespaces):
        names = ", ".join(namespaces)
        return (
            f"backup has namespace(s) with state and no revoke watermark ({names}); "
            "an older unwatermarked backup cannot be restored on an already-upgraded "
            "instance because the older startup gate rejects extra watermark rows; "
            "restore from the snapshot produced by `rsia upgrade-snapshot` or a fresh post-upgrade backup"
        )

    def test_a_later_revocation_of_a_namespace_the_manifest_does_not_know_is_refused(self):
        self.add(self.scenario.history, "ns-old", mark=None)
        self.backup = self.scenario.backup("with-ns-old")
        self.add(self.anchor, "ns-old")
        # Even at level 0 in the trusted anchor, the backup copy itself still
        # lacks a watermark row for ns-old and cannot boot on Phase 2; because
        # the trusted anchor already carries that extra watermark row, the
        # older startup gate cannot restore this backup either.
        self.assert_refused(self._upgraded_unwatermarked_backup_reason("ns-old"))
        con = connect(self.anchor)
        con.execute("UPDATE revoke_watermark SET seq=1,digest=? WHERE namespace='ns-old'", (sha256_text("1"),))
        con.close()
        self.assert_refused("namespace without a watermark in the backup was revoked later; make a fresh backup")

    def test_a_protected_kind_in_a_new_namespace_is_refused(self):
        self.add(self.anchor, "ns-new", kind="budget")
        self.assert_refused(self.FACT_CHANGED)

    def test_a_protected_schema_in_a_new_namespace_is_refused(self):
        self.add(self.anchor, "ns-new", body={"schema_version": "rsia.budget_call_ref.v1"})
        self.assert_refused(self.FACT_CHANGED)

    def test_a_budget_row_of_a_new_namespace_is_refused(self):
        self.add(self.anchor, "ns-new", sql="INSERT INTO root_budget_namespaces VALUES('scope','ns-new');")
        self.assert_refused(self.FACT_CHANGED)

    def test_a_watermarked_namespace_only_in_the_backup_is_refused(self):
        self.add(self.scenario.history, "ns-old")
        self.backup = self.scenario.backup("with-ns-old")
        self.assert_refused("missing or stale trusted revocation anchor")

    def test_an_unwatermarked_namespace_with_state_in_backup_is_refused_before_writing_dest(self):
        cases = [
            (
                "objects",
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-obj','artifact','a1','admin','{\"id\":\"a1\"}')",
                ["ns-obj"],
            ),
            (
                "audit",
                "INSERT INTO audit(namespace,payload,previous_hash,digest) VALUES('ns-audit','{}','p','d')",
                ["ns-audit"],
            ),
            (
                "root_budget_namespaces",
                "INSERT INTO root_budget_namespaces(billing_scope,namespace) VALUES('scope','ns-budget')",
                ["ns-budget"],
            ),
            (
                "multiple-sorted",
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-z','artifact','a1','admin','{\"id\":\"a1\"}');"
                "INSERT INTO audit(namespace,payload,previous_hash,digest) VALUES('ns-a','{}','p','d');",
                ["ns-a", "ns-z"],
            ),
        ]
        for label, sql_stmt, expected_ns in cases:
            with self.subTest(label=label):
                scenario = Scenario(self, CURRENT)
                con = connect(scenario.history)
                con.executescript(sql_stmt)
                con.close()
                backup = scenario.backup(f"unwatermarked-{label}")
                anchor = scenario.anchor(f"anchor-{label}")
                dest = scenario.base / f"dest-{label}"
                delta = scenario.delta(backup)
                argv = [str(SCRIPT), "--backup", str(backup), "--dest", str(dest),
                        "--revoke-delta", str(delta), "--trusted-revocations-db", str(anchor),
                        "--defer-scrub"]
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(sys, "argv", argv), \
                     mock.patch.object(Path, "mkdir", side_effect=AssertionError("refusal created a temporary directory")), \
                     redirect_stdout(stdout), redirect_stderr(stderr):
                    code = restore.main()
                self.assertEqual(code, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(
                    stderr.getvalue(),
                    f"ISOLATE {self._unwatermarked_backup_reason(*expected_ns)}; not mounting\n",
                )
                self.assertFalse(dest.exists())
                self.assertEqual(list(dest.parent.glob(f".{dest.name}.restore-*")), [])

    def test_an_unwatermarked_namespace_without_state_in_backup_is_accepted(self):
        # A namespace with no rows in objects/audit/root_budget_namespaces
        # (here only an idempotency row) passes both restore and Phase-2 Store::open.
        con = connect(self.scenario.history)
        con.execute(
            "INSERT INTO idempotency VALUES('ns-stateless','actor','op','k','p','s','{}',0)"
        )
        con.close()
        self.backup = self.scenario.backup("with-stateless-ns")
        self.anchor = self.scenario.anchor("anchor-stateless-ns")
        self.assert_accepted([])

    def test_an_unwatermarked_namespace_with_state_in_backup_is_refused_when_anchor_has_level_0(self):
        self.add(self.scenario.history, "ns-old", mark=None)
        self.backup = self.scenario.backup("with-ns-old-anchor-l0")
        self.add(self.anchor, "ns-old", mark=self.LEVEL_0)
        dest = self.scenario.base / "refused-anchor-l0"
        delta = self.scenario.delta(self.backup)
        argv = [str(SCRIPT), "--backup", str(self.backup), "--dest", str(dest),
                "--revoke-delta", str(delta), "--trusted-revocations-db", str(self.anchor),
                "--defer-scrub"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(Path, "mkdir", side_effect=AssertionError("refusal created a temporary directory")), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            code = restore.main()
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            f"ISOLATE {self._upgraded_unwatermarked_backup_reason('ns-old')}; not mounting\n",
        )
        self.assertFalse(dest.exists())
        self.assertEqual(list(dest.parent.glob(f".{dest.name}.restore-*")), [])

    def test_an_unwatermarked_backup_is_refused_as_upgraded_when_anchor_has_another_level_0_namespace(self):
        self.add(self.scenario.history, "ns-old", mark=None)
        self.backup = self.scenario.backup("with-ns-old-other-l0")
        self.add(self.anchor, "ns-old", mark=None)
        self.add(self.anchor, "ns-new", mark=self.LEVEL_0)
        dest = self.scenario.base / "refused-anchor-other-l0"
        delta = self.scenario.delta(self.backup)
        argv = [str(SCRIPT), "--backup", str(self.backup), "--dest", str(dest),
                "--revoke-delta", str(delta), "--trusted-revocations-db", str(self.anchor),
                "--defer-scrub"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(Path, "mkdir", side_effect=AssertionError("refusal created a temporary directory")), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            code = restore.main()
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            f"ISOLATE {self._upgraded_unwatermarked_backup_reason('ns-old')}; not mounting\n",
        )
        self.assertFalse(dest.exists())
        self.assertEqual(list(dest.parent.glob(f".{dest.name}.restore-*")), [])

    def test_an_unwatermarked_namespace_only_in_the_backup_with_a_protected_fact_is_refused(self):
        self.add(self.scenario.history, "ns-old", mark=None, kind="budget")
        self.backup = self.scenario.backup("with-ns-old")
        self.assert_refused(self.FACT_CHANGED)

    def test_a_namespace_that_appears_between_the_two_reads_is_refused(self):
        dest = self.scenario.base / "restored"
        upgrade = restore.apply_missing_migrations

        def add_then_upgrade(*args):
            self.add(self.anchor, "ns-late")
            return upgrade(*args)

        argv = [str(SCRIPT), "--backup", str(self.backup), "--dest", str(dest),
                "--revoke-delta", str(self.scenario.delta(self.backup)),
                "--trusted-revocations-db", str(self.anchor), "--defer-scrub"]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            restore, "apply_missing_migrations", add_then_upgrade
        ), redirect_stdout(out), redirect_stderr(err):
            code = restore.main()
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertEqual(err.getvalue(), "ISOLATE trusted anchor changed during restore; not mounting\n")
        self.assertFalse(dest.exists())


class UncomparedStoredSchemasTests(unittest.TestCase):
    def test_uncompared_stored_schemas_are_disjoint_from_protected_facts(self):
        import re
        uncompared = set(restore.UNCOMPARED_STORED_SCHEMAS)
        self.assertEqual(
            uncompared,
            {
                "rsia.registered_formal_host.v3",
                "rsia.formal_principal_set_observation.v2",
                "rsia.formal_registration_version.v1",
                "rsia.host_certification.v1",
                "rsia.instance_kind.v1",
                "rsia.environment_signature.v1",
            },
        )
        con = sqlite3.connect(":memory:")
        self.addCleanup(con.close)
        con.execute("CREATE TABLE objects(namespace,kind,id,body)")
        for index, schema in enumerate(restore.UNCOMPARED_STORED_SCHEMAS):
            key = "schema" if schema == "rsia.host_certification.v1" else "schema_version"
            con.execute(
                "INSERT INTO objects VALUES('n','artifact',?,?)",
                (f"uncompared-{index}", json.dumps({"id": f"uncompared-{index}", key: schema})),
            )
        self.assertEqual(restore.protected_facts(con, {"n"}), [])
        rust = (ROOT / "crates/evo-storage/src/lifecycle.rs").read_text(encoding="utf-8")
        protected = set()
        for name in (
            "PROTECTED_SCHEMA_VERSIONS",
            "PROTECTED_ACTION_SCHEMA_VERSIONS",
            "PROTECTED_ARCHIVE_SCHEMA_VERSIONS",
        ):
            match = re.search(rf"{name}: \[&str; \d+\] = \[(.*?)\];", rust, re.S)
            self.assertIsNotNone(match, name)
            protected.update(re.findall(r'"([^"]+)"', match.group(1)))
        self.assertTrue(uncompared.isdisjoint(protected), f"overlap: {uncompared & protected}")


class BackupV3AndExemptionsTests(unittest.TestCase):
    """plan2:A1-03, plan2:AM-47, plan2:D-119 #4: rsia.backup.v3, v2 upgrade, projection/routing facts, and job exemptions."""

    FACT_CHANGED = "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"

    def _revoke_job(self, job_id, *, source_kind, source_id, watermark_seq, cleanup_job_id,
                    state="succeeded", step="source_revoked", operation="source.revoke", error_code=None):
        return {
            "id": job_id,
            "schema_version": "rsia.management_job.v2",
            "operation": operation,
            "request_key": f"rk-{job_id}",
            "payload_digest": "a" * 64,
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": state,
            "step": step,
            "private_input_ref": f"priv-{job_id}",
            "result": {
                "result": "source_revoked",
                "source_kind": source_kind,
                "source_id": source_id,
                "cleanup_job_id": cleanup_job_id,
                "watermark_seq": watermark_seq,
                "cleanup_state": "complete",
            },
            "error_code": error_code,
            "cancel_requested": False,
            "lease_token": None,
            "lease_until": 0,
            "generation": 1,
            "diagnostics": [],
            "created_at": 10,
        }

    def _backup_job_preparing(self, job_id, *, phase="preparing", state="running"):
        return {
            "id": job_id,
            "schema_version": "rsia.management_job.v2",
            "operation": "backup.create",
            "request_key": f"rk-{job_id}",
            "payload_digest": "b" * 64,
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": state,
            "step": "claimed",
            "private_input_ref": f"priv-{job_id}",
            "result": None,
            "error_code": None,
            "cancel_requested": False,
            "lease_token": "lease",
            "lease_until": 300,
            "generation": 1,
            "diagnostics": [],
            "created_at": 123,
            "backup": {
                "phase": phase,
                "durability": "unverified",
                "snapshot_generation": 1,
                "snapshot_lease_token": "lease",
            },
        }

    def _backup_job_done(self, job_id, manifest_sha256, *, state="succeeded", durability="verified", error_code=None):
        return {
            "id": job_id,
            "schema_version": "rsia.management_job.v2",
            "operation": "backup.create",
            "request_key": f"rk-{job_id}",
            "payload_digest": "b" * 64,
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": state,
            "step": "backup_published",
            "private_input_ref": f"priv-{job_id}",
            "result": {
                "result": "backup_created",
                "relative_name": "snap",
                "manifest_sha256": manifest_sha256,
                "durability": durability,
            },
            "error_code": error_code,
            "cancel_requested": False,
            "lease_token": None,
            "lease_until": 0,
            "generation": 1,
            "diagnostics": [],
            "created_at": 123,
            "backup": {
                "phase": "published",
                "durability": durability,
                "snapshot_generation": 1,
                "snapshot_lease_token": None,
                "manifest_sha256": manifest_sha256,
            },
        }

    def test_v2_phase1_upgrade_sets_upgraded_from_and_rejects_mismatched_schema_versions(self):
        # v2 on phase-1 (0001..0008) upgrades cleanly and records upgraded_from="rsia.backup.v2".
        scenario = Scenario(self, [1, 2, 4, 5, 6, 7, 8])
        backup = scenario.backup("v2-ok")
        anchor = scenario.anchor("anchor-ok")
        dest, result = scenario.restore(backup, anchor, "restored-v2-ok")
        RestoreTests.assert_restored(self, dest, result, 0, "9,10", upgraded_from="rsia.backup.v2")
        receipt = json.loads((dest / "restore.json").read_text())
        side = json.loads((dest / "restore.migrations.json").read_text())
        self.assertEqual(receipt["upgraded_from"], "rsia.backup.v2")
        self.assertEqual(side["upgraded_from"], "rsia.backup.v2")

        # v3 without 0009 is refused.
        bad_v3 = scenario.backup("v3-old", manifest=lambda m: m.update(schema_version="rsia.backup.v3"))
        dest, result = scenario.restore(bad_v3, anchor, "refused-v3-old")
        RestoreTests.assert_isolated(self, scenario, dest, result, "rsia.backup.v3 backup requires migration 0009 or later")

        # v2 carrying 0009+ is refused; unknown schema version is refused.
        cur = Scenario(self, CURRENT)
        cur_anchor = cur.anchor("cur-anchor")
        bad_v2 = cur.backup("v2-new", manifest=lambda m: m.update(schema_version="rsia.backup.v2"))
        dest, result = cur.restore(bad_v2, cur_anchor, "refused-v2-new")
        RestoreTests.assert_isolated(self, cur, dest, result, "rsia.backup.v2 backup cannot carry migration 0009 or later")
        bad_v4 = cur.backup("v4-unknown", manifest=lambda m: m.update(schema_version="rsia.backup.v4"))
        dest, result = cur.restore(bad_v4, cur_anchor, "refused-v4-unknown")
        RestoreTests.assert_isolated(self, cur, dest, result, "incomplete or unsupported backup")

        # A phase-1 v2-only schema check refuses a v3 backup manifest before producing any target file.
        v3_backup = cur.backup("v3-current")
        v3_manifest = json.loads((v3_backup / "backup-manifest.json").read_text())
        self.assertEqual(v3_manifest["schema_version"], "rsia.backup.v3")
        self.assertNotEqual(v3_manifest["schema_version"], "rsia.backup.v2")
        self.assertIn(9, [entry["version"] for entry in v3_manifest["migrations"]])

    def test_projection_immutable_columns_and_routing_tables_comparison(self):
        scenario = Scenario(self, CURRENT)
        d1, d2, d3, d4, d5 = "1" * 64, "2" * 64, "3" * 64, "4" * 64, "5" * 64
        con = connect(scenario.history)
        con.executescript(f"""
            INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,report_id,report_digest,profile_id,proposer_actor,state,created_at_ms)
            VALUES('legacy-a',1,'cand-1','{d1}','{d2}','{d3}',NULL,NULL,'prof-1','agent','pending',1000);
            INSERT INTO view_report_index(namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,grader_isolation,applicable_config_json,model_unverified,state,created_at_ms)
            VALUES('legacy-a',1,'rep-1','{d4}','formal_evaluation_v2','formal','improved',NULL,'{{}}',0,'active',2000);
            INSERT INTO model_routing_policies(namespace,policy_digest,policy_json,created_by,created_at_ms)
            VALUES('legacy-a','{d1}','{{"version":1}}','admin',3000);
            INSERT INTO model_routing_bindings(namespace,binding_seq,policy_digest,bound_by,bound_at_ms,request_key,request_sha256)
            VALUES('legacy-a',1,'{d1}','admin',3001,'rk-1','{d2}');
            INSERT INTO model_service_registrations(namespace,service_id,revision,state,registration_json,registration_digest,registered_by,registered_at_ms,request_key,request_sha256)
            VALUES('legacy-a','svc-1',1,'active','{{"id":"svc-1"}}','{d3}','admin',3002,'rk-2','{d4}');
        """)
        con.close()
        backup = scenario.backup("v3-proj-route")

        # Mutable `state` change on projection tables is allowed before scrub.
        anchor_state = scenario.anchor("anchor-state")
        con = connect(anchor_state)
        con.executescript("""
            UPDATE view_candidate_index SET state='revoked' WHERE candidate_id='cand-1';
            UPDATE view_report_index SET state='revoked' WHERE report_id='rep-1';
        """)
        con.close()
        dest, result = scenario.restore(backup, anchor_state, "restored-state-only")
        RestoreTests.assert_restored(self, dest, result, 0, "none")

        # Any immutable projection column or any of the three routing tables isolates.
        for label, stmt in (
            ("cand-bundle", f"UPDATE view_candidate_index SET bundle_digest='{d5}' WHERE candidate_id='cand-1'"),
            ("cand-edit", f"UPDATE view_candidate_index SET edit_manifest_digest='{d5}' WHERE candidate_id='cand-1'"),
            ("rep-digest", f"UPDATE view_report_index SET report_digest='{d5}' WHERE report_id='rep-1'"),
            ("rep-time", "UPDATE view_report_index SET created_at_ms=2999 WHERE report_id='rep-1'"),
            ("routing-policy", f"INSERT INTO model_routing_policies VALUES('legacy-a','{d5}','{{\"v\":2}}','admin',3100)"),
            ("routing-binding", f"INSERT INTO model_routing_bindings VALUES('legacy-a',2,'{d1}','admin',3101,'rk-2','{d5}')"),
            ("service-reg", f"INSERT INTO model_service_registrations VALUES('legacy-a','svc-2',1,'active','{{\"id\":\"svc-2\"}}','{d5}','admin',3102,'rk-3','{d5}')"),
        ):
            with self.subTest(label=label):
                anchor = scenario.anchor(f"anchor-{label}")
                con = connect(anchor)
                con.execute(stmt)
                con.commit()
                con.close()
                dest, result = scenario.restore(backup, anchor, f"refused-{label}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

        # Prefix v2 with a routing row added after upgrade isolates via has_0010 empty padding.
        prefix = Scenario(self, [1, 2, 4, 5, 6, 7, 8])
        prefix_backup = prefix.backup("v2-prefix")
        prefix_anchor = prefix.anchor("v2-anchor-routed")
        con = connect(prefix_anchor)
        con.execute(f"INSERT INTO model_routing_policies VALUES('legacy-a','{d1}','{{\"v\":1}}','admin',3000)")
        con.commit()
        con.close()
        dest, result = prefix.restore(prefix_backup, prefix_anchor, "refused-v2-routed")
        RestoreTests.assert_isolated(self, prefix, dest, result, self.FACT_CHANGED)

    def test_source_revoke_exemption_one_to_one_allow_and_refuse(self):
        scenario = Scenario(self, CURRENT)
        con = connect(scenario.history)
        con.executescript(f"""
            INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,state,extraction_enabled,current_seq,record_count,active_count,session_active_count,created_at_ms,updated_at_ms)
            VALUES('bank-1','legacy-a','repo-1','main','development','epoch-1','active',1,1,1,1,0,100,100);
            INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,commit_seq,created_at_ms)
            VALUES('rec_00000000000000000000000000000001','bank-1','lin-1','{"1"*64}','repo:1','working_fact','extracted','active','sum','det',NULL,'{"2"*64}','run-1',1,100);
        """)
        con.close()
        backup = scenario.backup("v3-revoke")

        for source_kind, source_id in (("run", "run-1"), ("memory_record", "rec_00000000000000000000000000000001")):
            with self.subTest(source_kind=source_kind):
                anchor = scenario.anchor(f"anchor-rev-{source_kind}")
                base_seq, base_digest = WATERMARKS["legacy-a"]
                new_seq = base_seq + 1
                new_digest = hashlib.sha256(f"rev-{source_kind}-{source_id}".encode()).hexdigest()
                tomb = {
                    "id": source_id,
                    "schema_version": "rsia.revoke_tombstone.v1",
                    "source_kind": source_kind,
                    "reason": "operator revoke",
                    "watermark_seq": new_seq,
                    "watermark_digest": new_digest,
                    "created_at": 50,
                }
                tomb_raw = json.dumps(tomb)
                cjob = restore.revoke_cleanup_job_id("legacy-a", source_kind, source_id, new_seq, new_digest)
                job = self._revoke_job(
                    f"job-rev-{source_kind}",
                    source_kind=source_kind,
                    source_id=source_id,
                    watermark_seq=new_seq,
                    cleanup_job_id=cjob,
                )
                con = connect(anchor)
                con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone',?,'admin',?)", (source_id, tomb_raw))
                con.execute("UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace='legacy-a'", (new_seq, new_digest))
                con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','job',?,'admin',?)", (job["id"], json.dumps(job)))
                con.commit()
                con.close()
                event = {
                    "seq": new_seq,
                    "previous_digest": base_digest,
                    "digest": new_digest,
                    "source_kind": source_kind,
                    "source_id": source_id,
                    "tombstone_digest": hashlib.sha256(tomb_raw.encode()).hexdigest(),
                    "reason": "operator revoke",
                    "created_at": 50,
                }
                delta = scenario.delta(backup, events=[event], latest=(new_seq, new_digest))
                dest, result = scenario.restore(backup, anchor, f"restored-rev-{source_kind}", delta=delta)
                RestoreTests.assert_restored(self, dest, result, 1, "none")

        base_seq, base_digest = WATERMARKS["legacy-a"]
        new_seq = base_seq + 1
        new_digest = hashlib.sha256(b"rev-refuse").hexdigest()
        tomb = {
            "id": "run-1",
            "schema_version": "rsia.revoke_tombstone.v1",
            "source_kind": "run",
            "reason": "operator revoke",
            "watermark_seq": new_seq,
            "watermark_digest": new_digest,
            "created_at": 50,
        }
        tomb_raw = json.dumps(tomb)
        cjob = restore.revoke_cleanup_job_id("legacy-a", "run", "run-1", new_seq, new_digest)
        event = {
            "seq": new_seq,
            "previous_digest": base_digest,
            "digest": new_digest,
            "source_kind": "run",
            "source_id": "run-1",
            "tombstone_digest": hashlib.sha256(tomb_raw.encode()).hexdigest(),
            "reason": "operator revoke",
            "created_at": 50,
        }
        delta = scenario.delta(backup, events=[event], latest=(new_seq, new_digest))
        pre_cjob = restore.revoke_cleanup_job_id("legacy-a", "run", "run-0", 2, hashlib.sha256(b"legacy-a-2").hexdigest())

        for label, jobs in (
            ("duplicate-job", [
                self._revoke_job("j1", source_kind="run", source_id="run-1", watermark_seq=new_seq, cleanup_job_id=cjob),
                self._revoke_job("j2", source_kind="run", source_id="run-1", watermark_seq=new_seq, cleanup_job_id=cjob),
            ]),
            ("wrong-cleanup-id", [
                self._revoke_job("j3", source_kind="run", source_id="run-1", watermark_seq=new_seq, cleanup_job_id="revoke-0000"),
            ]),
            ("failed-state", [
                self._revoke_job("j4", source_kind="run", source_id="run-1", watermark_seq=new_seq, cleanup_job_id=cjob, state="failed"),
            ]),
            ("pre-backup-tombstone", [
                self._revoke_job("j5", source_kind="run", source_id="run-0", watermark_seq=2, cleanup_job_id=pre_cjob),
            ]),
            ("non-revoke-op", [
                self._revoke_job("j6", source_kind="run", source_id="run-1", watermark_seq=new_seq, cleanup_job_id=cjob, operation="cleanup.continue"),
            ]),
        ):
            with self.subTest(label=label):
                anchor = scenario.anchor(f"anchor-refuse-{label}")
                con = connect(anchor)
                con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','tombstone','run-1','admin',?)", (tomb_raw,))
                con.execute("UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace='legacy-a'", (new_seq, new_digest))
                for job in jobs:
                    con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','job',?,'admin',?)", (job["id"], json.dumps(job)))
                con.commit()
                con.close()
                dest, result = scenario.restore(backup, anchor, f"refused-{label}", delta=delta)
                RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_backup_create_exemption_d119_allow_and_refuse(self):
        scenario = Scenario(self, CURRENT)
        preparing = self._backup_job_preparing("bk-1")
        con = connect(scenario.history)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','job','bk-1','admin',?)", (json.dumps(preparing),))
        con.commit()
        con.close()
        backup = scenario.backup("v3-bk")
        manifest_sha = hashlib.sha256((backup / "backup-manifest.json").read_bytes()).hexdigest()

        anchor_ok = scenario.anchor("anchor-bk-ok")
        done = self._backup_job_done("bk-1", manifest_sha)
        con = connect(anchor_ok)
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(done),))
        con.commit()
        con.close()
        dest, result = scenario.restore(backup, anchor_ok, "restored-bk-ok")
        RestoreTests.assert_restored(self, dest, result, 0, "none")

        wrong_sha = "c" * 64
        bad_anchors = [
            ("blocked-unverified", self._backup_job_done("bk-1", manifest_sha, state="blocked", durability="unverified", error_code="backup_publication_unverified")),
            ("succeeded-unverified", self._backup_job_done("bk-1", manifest_sha, state="succeeded", durability="unverified")),
            ("wrong-manifest-sha", self._backup_job_done("bk-1", wrong_sha)),
        ]
        for field, value in (
            ("request_key", "rk-other"),
            ("payload_digest", "d" * 64),
            ("owner_actor", "other-admin"),
            ("owner_role", "host"),
            ("private_input_ref", "priv-other"),
            ("created_at", 999),
        ):
            mutated = self._backup_job_done("bk-1", manifest_sha)
            mutated[field] = value
            bad_anchors.append((field, mutated))
        for label, bad_job in bad_anchors:
            with self.subTest(label=label):
                anchor = scenario.anchor(f"anchor-bk-{label}")
                con = connect(anchor)
                con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(bad_job),))
                con.commit()
                con.close()
                dest, result = scenario.restore(backup, anchor, f"refused-bk-{label}")
                RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

        con = connect(scenario.history)
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(self._backup_job_preparing("bk-1", phase="prepared")),))
        con.commit()
        con.close()
        backup_prepared = scenario.backup("v3-bk-prepared")
        manifest_sha2 = hashlib.sha256((backup_prepared / "backup-manifest.json").read_bytes()).hexdigest()
        anchor_prepared = scenario.anchor("anchor-bk-prepared")
        con = connect(anchor_prepared)
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(self._backup_job_done("bk-1", manifest_sha2)),))
        con.commit()
        con.close()
        dest, result = scenario.restore(backup_prepared, anchor_prepared, "refused-bk-prepared")
        RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

        con = connect(scenario.history)
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(self._backup_job_preparing("bk-1")),))
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-a','job','bk-2','admin',?)", (json.dumps(self._backup_job_preparing("bk-2")),))
        con.commit()
        con.close()
        backup_two = scenario.backup("v3-bk-two")
        manifest_sha3 = hashlib.sha256((backup_two / "backup-manifest.json").read_bytes()).hexdigest()
        anchor_two = scenario.anchor("anchor-bk-two")
        con = connect(anchor_two)
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-1'", (json.dumps(self._backup_job_done("bk-1", manifest_sha3)),))
        con.execute("UPDATE objects SET body=? WHERE namespace='legacy-a' AND kind='job' AND id='bk-2'", (json.dumps(self._backup_job_done("bk-2", manifest_sha3)),))
        con.commit()
        con.close()
        dest, result = scenario.restore(backup_two, anchor_two, "refused-bk-two")
        RestoreTests.assert_isolated(self, scenario, dest, result, self.FACT_CHANGED)

    def test_projection_and_routing_table_selectors_match_rust(self):
        import re
        rust = (ROOT / "crates/evo-storage/src/lifecycle.rs").read_text(encoding="utf-8")
        routing_block = re.search(r"pub const ROUTING_TABLES: \[&str; \d+\] = \[(.*?)\];", rust, re.S).group(1)
        self.assertEqual(tuple(re.findall(r'"([^"]+)"', routing_block)), restore.ROUTING_TABLES)
        proj_block = re.search(r"pub const PROJECTION_IMMUTABLE_TABLES:.*?= \[(.*?)\];", rust, re.S).group(1)
        for table, columns in restore.PROJECTION_IMMUTABLE_TABLES:
            self.assertNotIn("state", columns)
            table_match = re.search(rf'"{table}",\s*&\[(.*?)\]', proj_block, re.S)
            self.assertIsNotNone(table_match, table)
            self.assertEqual(tuple(re.findall(r'"([^"]+)"', table_match.group(1))), columns)

    def test_valid_backup_schema_decision_table(self):
        cases = [
            ("rsia.backup.v2", [], False),
            ("rsia.backup.v2", [1, 2, 4], False),
            ("rsia.backup.v2", [1, 2, 4, 5], True),
            ("rsia.backup.v2", [1, 2, 4, 5, 6], True),
            ("rsia.backup.v2", [1, 2, 4, 5, 6, 7], True),
            ("rsia.backup.v2", [1, 2, 4, 5, 6, 7, 8], True),
            ("rsia.backup.v2", [1, 2, 4, 5, 6, 7, 8, 9], False),
            ("rsia.backup.v2", [1, 2, 4, 5, 6, 7, 8, 9, 10], False),
            ("rsia.backup.v2", [1, 2, 4, 5, 7, 8], False),
            ("rsia.backup.v2", [1, 2, 5, 6, 7, 8], False),
            ("rsia.backup.v2", [1, 2, 3, 4, 5], False),
            ("rsia.backup.v3", [], False),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 8], False),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 8, 9], True),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 8, 9, 10], True),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 9], False),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 8, 9, 11], False),
            ("rsia.backup.v3", [1, 2, 4, 5, 6, 7, 8, 9, 10, 11], False),
            ("rsia.backup.v3", [9, 10], False),
            ("rsia.backup.v1", [1, 2, 4, 5, 6, 7, 8], False),
            ("rsia.backup.v4", [1, 2, 4, 5, 6, 7, 8, 9, 10], False),
        ]
        for schema, versions, expected in cases:
            with self.subTest(schema=schema, versions=versions):
                self.assertEqual(restore.valid_backup_schema_for_versions(schema, versions), expected)

    def test_backup_create_exemption_negates_each_of_five_conditions_individually(self):
        # Explicitly negate condition (1) operation, (2) every identity field,
        # (3) backup side Running/Preparing, (4) trusted side Succeeded/Verified,
        # and (5) result.manifest_sha256.
        sha = "a" * 64
        base_old = self._backup_job_preparing("bk-1")
        base_trusted = self._backup_job_done("bk-1", sha)
        self.assertTrue(restore.is_exempt_backup_create_job("bk-1", base_old, base_trusted, sha))

        def clone(doc):
            return json.loads(json.dumps(doc))

        # (1) operation != backup.create
        for side in ("old", "trusted", "both"):
            o, t = clone(base_old), clone(base_trusted)
            if side in ("old", "both"):
                o["operation"] = "source.revoke"
            if side in ("trusted", "both"):
                t["operation"] = "source.revoke"
            self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), f"op-{side}")

        # (2) each identity field (id, schema_version, request_key, payload_digest,
        #     owner_actor, owner_role, private_input_ref, created_at)
        for field, bad_val in (
            ("id", "bk-other"),
            ("schema_version", "rsia.management_job.v1"),
            ("request_key", "rk-other"),
            ("payload_digest", "f" * 64),
            ("owner_actor", "other-admin"),
            ("owner_role", "host"),
            ("private_input_ref", "priv-other"),
            ("created_at", 456),
        ):
            o, t = clone(base_old), clone(base_trusted)
            t[field] = bad_val
            self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), f"id-{field}")

        # (3) backup side Running with backup.phase == Preparing (no result / error_code)
        for label, mutate_old in (
            ("state-queued", lambda d: d.update(state="queued")),
            ("phase-prepared", lambda d: d["backup"].update(phase="prepared")),
            ("phase-missing", lambda d: d.pop("backup")),
            ("result-nonnull", lambda d: d.update(result={"result": "backup_created"})),
            ("error-nonnull", lambda d: d.update(error_code="failed")),
        ):
            o, t = clone(base_old), clone(base_trusted)
            mutate_old(o)
            self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), f"old-{label}")

        # (4) trusted side Succeeded with durability == Verified (no error_code)
        for label, mutate_trusted in (
            ("state-blocked", lambda d: d.update(state="blocked")),
            ("durability-unverified", lambda d: d["result"].update(durability="unverified")),
            ("backup-durability-unverified", lambda d: d["backup"].update(durability="unverified")),
            ("error-nonnull", lambda d: d.update(error_code="err")),
            ("result-tag", lambda d: d["result"].update(result="other")),
        ):
            o, t = clone(base_old), clone(base_trusted)
            mutate_trusted(t)
            self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), f"trusted-{label}")

        # (5) manifest_sha256 mismatch
        o, t = clone(base_old), clone(base_trusted)
        t["result"]["manifest_sha256"] = "b" * 64
        self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), "sha-result")
        o, t = clone(base_old), clone(base_trusted)
        t["backup"]["manifest_sha256"] = "b" * 64
        self.assertFalse(restore.is_exempt_backup_create_job("bk-1", o, t, sha), "sha-backup")

    def test_v2_manifest_level0_and_out_of_manifest_namespaces(self):
        # v2 backup without level-0 watermark row for empty/unwritten namespace,
        # while live DB has backfilled level-0 watermark -> accepted (not falsely rejected).
        scenario = Scenario(self, [1, 2, 4, 5, 6, 7, 8])
        backup = scenario.backup("v2-l0")
        anchor_ok = scenario.anchor("anchor-l0-ok")
        con = connect(anchor_ok)
        con.execute("INSERT INTO revoke_watermark VALUES('ns-zero', 0, ?)", ("0" * 64,))
        con.commit()
        con.close()
        dest, result = scenario.restore(backup, anchor_ok, "restored-v2-l0")
        RestoreTests.assert_restored(
            self, dest, result, 0, "9,10", new=("ns-zero",), upgraded_from="rsia.backup.v2"
        )

        # Out-of-manifest namespaces on live DB violating level-0 (revoked seq>0,
        # missing watermark, tombstone, or protected object) are refused.
        for label, stmt, expected in (
            (
                "revoked-seq",
                "INSERT INTO revoke_watermark VALUES('ns-extra', 1, '" + ("1" * 64) + "');",
                "namespace added after the backup is not at revocation level 0; make a fresh backup",
            ),
            (
                "no-watermark",
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-extra','artifact','a1','admin','{\"id\":\"a1\"}');",
                "namespace added after the backup has no revoke watermark",
            ),
            (
                "tombstone-at-l0",
                "INSERT INTO revoke_watermark VALUES('ns-extra', 0, '" + ("0" * 64) + "');"
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-extra','tombstone','r1','admin','{\"id\":\"r1\"}');",
                "namespace added after the backup has a tombstone at revocation level 0",
            ),
            (
                "protected-fact",
                "INSERT INTO revoke_watermark VALUES('ns-extra', 0, '" + ("0" * 64) + "');"
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-extra','budget','b1','admin','{\"id\":\"b1\"}');",
                self.FACT_CHANGED,
            ),
        ):
            with self.subTest(label=label):
                anchor = scenario.anchor(f"anchor-v2-{label}")
                con = connect(anchor)
                con.executescript(stmt)
                con.close()
                dest, result = scenario.restore(backup, anchor, f"refused-v2-{label}")
                RestoreTests.assert_isolated(self, scenario, dest, result, expected)

        # Stateful unwatermarked namespace in a v2 backup with level-0 on live DB
        # remains strictly refused before creating dest (plan2:D-119, plan2:A1-21).
        stateful = Scenario(self, [1, 2, 4, 5, 6, 7, 8])
        con = connect(stateful.history)
        con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-old','artifact','a1','admin','{\"id\":\"a1\"}')")
        con.commit()
        con.close()
        v2_unwatermarked = stateful.backup("v2-unwatermarked")
        anchor_backfilled = stateful.anchor("anchor-unwatermarked-backfilled")
        con = connect(anchor_backfilled)
        con.execute("INSERT INTO revoke_watermark VALUES('ns-old', 0, ?)", ("0" * 64,))
        con.commit()
        con.close()
        dest, result = stateful.restore(v2_unwatermarked, anchor_backfilled, "refused-v2-unwatermarked")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(dest.exists())
        self.assertIn("backup has namespace(s) with state and no revoke watermark (ns-old)", result.stderr)


class CleanupExportRestoreTests(unittest.TestCase):
    def test_restore_backup_rejects_cleanup_export_in_backup_and_omits_it_from_clean_restore(self):
        scenario = Scenario(self, CURRENT)
        anchor = scenario.anchor("live", upgrade=False)

        # 1. Clean backup restores cleanly and has no `exports/` directory.
        clean_backup = scenario.backup("clean")
        clean_dest = scenario.base / "restored-clean"
        out, err = io.StringIO(), io.StringIO()
        argv = [
            str(SCRIPT),
            "--backup", str(clean_backup),
            "--dest", str(clean_dest),
            "--revoke-delta", str(scenario.delta(clean_backup)),
            "--trusted-revocations-db", str(anchor),
            "--defer-scrub",
        ]
        with mock.patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            code = restore.main()
        self.assertEqual((code, err.getvalue()), (0, ""))
        self.assertFalse((clean_dest / "exports").exists())

        # 2. A backup directory carrying an unlisted `exports/cleanup-<job_id>.jsonl` is refused
        #    before creating the target directory.
        exports_backup = scenario.backup("with-cleanup-export")
        exports_dir = exports_backup / "exports"
        exports_dir.mkdir(mode=0o700)
        export_file = exports_dir / "cleanup-management-job-0123456789abcdef01234567.jsonl"
        export_file.write_bytes(b'{"receipt_id":"rcpt-1"}\n')
        os.chmod(export_file, 0o600)

        bad_dest = scenario.base / "restored-with-exports"
        out, err = io.StringIO(), io.StringIO()
        argv = [
            str(SCRIPT),
            "--backup", str(exports_backup),
            "--dest", str(bad_dest),
            "--revoke-delta", str(scenario.delta(exports_backup)),
            "--trusted-revocations-db", str(anchor),
            "--defer-scrub",
        ]
        with mock.patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            code = restore.main()
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn("linked or unlisted backup directory", err.getvalue())
        self.assertFalse(bad_dest.exists())

        # 3. Listing `exports/cleanup-<job_id>.jsonl` inside manifest `blobs` is also refused.
        data = export_file.read_bytes()
        listed_backup = scenario.backup(
            "with-cleanup-listed",
            manifest=lambda doc: doc["blobs"].append(
                {
                    "path": "exports/cleanup-management-job-0123456789abcdef01234567.jsonl",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data),
                }
            ),
        )
        (listed_backup / "exports").mkdir(mode=0o700)
        listed_file = listed_backup / "exports/cleanup-management-job-0123456789abcdef01234567.jsonl"
        listed_file.write_bytes(data)
        os.chmod(listed_file, 0o600)

        bad_dest2 = scenario.base / "restored-with-listed-exports"
        out, err = io.StringIO(), io.StringIO()
        argv = [
            str(SCRIPT),
            "--backup", str(listed_backup),
            "--dest", str(bad_dest2),
            "--revoke-delta", str(scenario.delta(listed_backup)),
            "--trusted-revocations-db", str(anchor),
            "--defer-scrub",
        ]
        with mock.patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            code = restore.main()
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn("duplicate or invalid backup member", err.getvalue())
        self.assertFalse(bad_dest2.exists())


class RestoreScrubInvocationTests(unittest.TestCase):
    """scripts/restore_backup.py requires --rsia-bin / RSIA_BIN (or explicit --defer-scrub) and enforces in-DB pending-scrub marker clearing."""

    def write_stub(self, base, name, body):
        path = base / name
        path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        path.chmod(0o700)
        return path

    def run_restore(
        self,
        scenario,
        backup,
        anchor,
        dest_name,
        *,
        rsia_bin=None,
        env_rsia_bin=None,
        defer_scrub=False,
        scrub_timeout=None,
    ):
        dest = scenario.base / dest_name
        argv = [
            sys.executable,
            str(SCRIPT),
            "--backup", str(backup),
            "--dest", str(dest),
            "--revoke-delta", str(scenario.delta(backup)),
            "--trusted-revocations-db", str(anchor),
        ]
        if rsia_bin is not None:
            argv.extend(["--rsia-bin", str(rsia_bin)])
        if defer_scrub:
            argv.append("--defer-scrub")
        if scrub_timeout is not None:
            argv.extend(["--scrub-timeout", str(scrub_timeout)])
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        env.pop("RSIA_BIN", None)
        if env_rsia_bin is not None:
            env["RSIA_BIN"] = str(env_rsia_bin)
        result = subprocess.run(argv, capture_output=True, text=True, timeout=120, env=env)
        return dest, result

    def test_missing_rsia_bin_without_defer_scrub_refuses_upfront_with_zero_writes(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        dest = scenario.base / "refused-no-rsia"
        delta = scenario.delta(backup)
        argv = [
            str(SCRIPT),
            "--backup", str(backup),
            "--dest", str(dest),
            "--revoke-delta", str(delta),
            "--trusted-revocations-db", str(anchor),
        ]
        before = _permission_image(scenario.base)
        stdout, stderr = io.StringIO(), io.StringIO()
        env = {k: v for k, v in os.environ.items() if k != "RSIA_BIN"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(sys, "argv", argv), \
             mock.patch.object(restore, "readonly", side_effect=AssertionError("upfront refusal reached SQLite")), \
             mock.patch.object(Path, "mkdir", side_effect=AssertionError("upfront refusal created staging directory")), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            code = restore.main()
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("restore-scrub requires --rsia-bin or RSIA_BIN", stderr.getvalue())
        self.assertIn("--defer-scrub", stderr.getvalue())
        self.assertEqual(_permission_image(scenario.base), before)
        self.assertFalse(dest.exists())

    def test_defer_scrub_conflicts_with_rsia_bin_and_prints_guidance_when_used_alone(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        stub = self.write_stub(scenario.base, "noop-rsia-conflict", "print('{}')\n")
        dest, result = self.run_restore(
            scenario, backup, anchor, "conflict-dest", rsia_bin=stub, defer_scrub=True
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(dest.exists())
        self.assertIn("--defer-scrub cannot be combined with --rsia-bin", result.stderr)

        dest2, result2 = self.run_restore(
            scenario, backup, anchor, "deferred-dest", defer_scrub=True
        )
        RestoreTests.assert_restored(self, dest2, result2, 0, "none", deferred=True)
        self.assertFalse((dest2 / "restore.scrub.json").exists())

    def test_rsia_bin_flag_and_env_invoke_restore_scrub_before_publish(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        log_file = scenario.base / "scrub-calls.json"
        stub = self.write_stub(
            scenario.base,
            "stub-rsia",
            f"""
import hashlib, json, os, sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "restore-scrub", args
data_dir = Path(args[args.index("--data-dir") + 1])
anchor = Path(args[args.index("--trusted-revocations-db") + 1])
assert (data_dir / "rsia.sqlite3").is_file()
assert (data_dir / "restore.json").is_file()
con = sqlite3.connect(data_dir / "rsia.sqlite3")
assert con.execute("PRAGMA user_version").fetchone()[0] == 1
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
(data_dir / ".rsia.lock").write_bytes(b"")
receipt_sha = hashlib.sha256((data_dir / "restore.json").read_bytes()).hexdigest()
scrub = data_dir / "restore.scrub.json"
with os.fdopen(os.open(scrub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
    h.write(json.dumps({{"format": "restore_scrub_v1", "receipt_sha256": receipt_sha, "scrubbed_at": 1, "scope": "local_only_not_for_export"}}) + "\\n")
Path({str(log_file)!r}).write_text(json.dumps({{"args": args, "anchor": str(anchor)}}))
print(json.dumps({{"epochs_rotated": 0}}))
""",
        )
        for mode, kwargs in (
            ("flag", {"rsia_bin": stub}),
            ("env", {"env_rsia_bin": stub}),
        ):
            with self.subTest(mode=mode):
                log_file.unlink(missing_ok=True)
                dest, result = self.run_restore(scenario, backup, anchor, f"dest-{mode}", **kwargs)
                RestoreTests.assert_restored(self, dest, result, 0, "none", deferred=False)
                self.assertTrue((dest / "restore.scrub.json").is_file())
                self.assertFalse((dest / ".rsia.lock").exists())
                self.assertFalse((dest / "rsia.sqlite3-wal").exists())
                self.assertFalse((dest / "rsia.sqlite3-shm").exists())
                with open(dest / "rsia.sqlite3", "rb") as db_h:
                    hdr = db_h.read(100)
                self.assertEqual(int.from_bytes(hdr[60:64], "big", signed=True), 0)
                recorded = json.loads(log_file.read_text())
                self.assertEqual(recorded["args"][0], "restore-scrub")
                self.assertIn("--data-dir", recorded["args"])
                self.assertEqual(recorded["anchor"], str(anchor.resolve()))

    def test_failed_or_incomplete_or_missing_rsia_bin_isolates_restore(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        failing = self.write_stub(scenario.base, "fail-rsia", "import sys; sys.stderr.write('boom\\n'); raise SystemExit(1)\n")
        no_receipt = self.write_stub(
            scenario.base,
            "noop-rsia",
            """
import sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
data_dir = Path(args[args.index("--data-dir") + 1])
con = sqlite3.connect(data_dir / "rsia.sqlite3")
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
print('{}')
""",
        )
        keeps_marker = self.write_stub(
            scenario.base,
            "keeps-marker-rsia",
            """
import hashlib, json, os, sys
from pathlib import Path
args = sys.argv[1:]
data_dir = Path(args[args.index("--data-dir") + 1])
receipt_sha = hashlib.sha256((data_dir / "restore.json").read_bytes()).hexdigest()
scrub = data_dir / "restore.scrub.json"
with os.fdopen(os.open(scrub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
    h.write(json.dumps({"format": "restore_scrub_v1", "receipt_sha256": receipt_sha, "scrubbed_at": 1, "scope": "local_only_not_for_export"}) + "\\n")
print("{}")
""",
        )
        leaves_wal = self.write_stub(
            scenario.base,
            "leaves-wal-rsia",
            """
import hashlib, json, os, sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
data_dir = Path(args[args.index("--data-dir") + 1])
con = sqlite3.connect(data_dir / "rsia.sqlite3")
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
(data_dir / "rsia.sqlite3-wal").write_bytes(b"uncheckpointed-wal-bytes")
receipt_sha = hashlib.sha256((data_dir / "restore.json").read_bytes()).hexdigest()
scrub = data_dir / "restore.scrub.json"
with os.fdopen(os.open(scrub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
    h.write(json.dumps({"format": "restore_scrub_v1", "receipt_sha256": receipt_sha, "scrubbed_at": 1, "scope": "local_only_not_for_export"}) + "\\n")
print("{}")
""",
        )
        bad_receipt = self.write_stub(
            scenario.base,
            "bad-receipt-rsia",
            """
import json, os, sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
data_dir = Path(args[args.index("--data-dir") + 1])
con = sqlite3.connect(data_dir / "rsia.sqlite3")
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
scrub = data_dir / "restore.scrub.json"
with os.fdopen(os.open(scrub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
    h.write(json.dumps({"format": "restore_scrub_v1", "receipt_sha256": "0" * 64, "scrubbed_at": 1, "scope": "local_only_not_for_export"}) + "\\n")
print("{}")
""",
        )
        non_exec = scenario.base / "non-exec-rsia"
        non_exec.write_text("#!/bin/sh\nexit 0\n")
        non_exec.chmod(0o600)
        for label, binary, expected in (
            ("failing", failing, "restore-scrub failed"),
            ("keeps-marker", keeps_marker, "did not clear in-database pending-scrub marker"),
            ("leaves-wal", leaves_wal, "uncheckpointed WAL"),
            ("no-receipt", no_receipt, "restore.scrub.json"),
            ("bad-receipt", bad_receipt, "malformed or mismatched restore.scrub.json"),
            ("empty", "", "rsia binary path is empty"),
            ("missing", scenario.base / "absent-rsia", "rsia binary"),
            ("non-exec", non_exec, "not executable"),
        ):
            with self.subTest(label=label):
                dest, result = self.run_restore(scenario, backup, anchor, f"iso-{label}", rsia_bin=binary)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertFalse(dest.exists())
                self.assertIn("ISOLATE", result.stderr)
                self.assertIn(expected, result.stderr)

    def test_scrub_timeout_validation_and_timeout_cleanup(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        slow = self.write_stub(scenario.base, "slow-rsia", "import time; time.sleep(5)\n")
        for bad in ("0", "-1", "nan", "inf", "not-a-number"):
            with self.subTest(bad=bad):
                dest, result = self.run_restore(
                    scenario, backup, anchor, f"bad-timeout-{bad}", rsia_bin=slow, scrub_timeout=bad
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(dest.exists())
                self.assertIn("invalid --scrub-timeout", result.stderr)
        dest, result = self.run_restore(
            scenario, backup, anchor, "timed-out-dest", rsia_bin=slow, scrub_timeout="0.2"
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(dest.exists())
        self.assertIn("restore-scrub timed out after 0.2s", result.stderr)
        self.assertEqual(list(scenario.base.glob(".timed-out-dest.restore-*")), [])

    def test_leftover_interrupted_staging_directory_emits_warning_on_next_run(self):
        scenario = Scenario(self, CURRENT)
        backup = scenario.backup()
        anchor = scenario.anchor()
        leftover = scenario.base / ".warn-dest.restore-deadbeef"
        leftover.mkdir(mode=0o700)
        dest, result = self.run_restore(scenario, backup, anchor, "warn-dest", defer_scrub=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("WARNING leftover interrupted restore staging directories", result.stderr)
        self.assertIn(".warn-dest.restore-deadbeef", result.stderr)
        self.assertIn("revoked text", result.stderr)
        self.assertTrue(dest.is_dir())


if __name__ == "__main__":
    unittest.main()
