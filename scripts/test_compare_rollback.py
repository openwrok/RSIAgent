"""scripts/compare_rollback.py: counts what a rollback leaves behind and never writes (plan2:D-82).

The fixtures are the ones of test_restore_backup.py: a phase-1 database with its
snapshot, and the same database after the later migrations.
"""

from contextlib import redirect_stderr, redirect_stdout
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest import mock

from scripts import compare_rollback as compare
from scripts.test_restore_backup import Scenario, connect, insert_memory_record

OLD_VERSIONS = [1, 2, 4, 5, 6, 7, 8]
SCRIPT = Path(__file__).resolve().parent / "compare_rollback.py"


def image(directory):
    """Every path below `directory` with its mode, size, mtime and content digest."""
    found = {}
    for path in sorted(directory.rglob("*")):
        info = path.lstat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        found[str(path.relative_to(directory))] = (info.st_mode, info.st_size, info.st_mtime_ns, digest)
    return found


def insert_object(kind, identity, body=None, namespace="legacy-a", schema=None):
    value = {"id": identity}
    if schema:
        value["schema_version"] = schema
    text = body or json.dumps(value)
    return (
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES"
        f"('{namespace}','{kind}','{identity}','host','{text}')"
    )


def write_and_die(database, statements):
    """Commit into the WAL and exit without closing, as a killed server would."""
    code = (
        "import json, os, sqlite3, sys\n"
        "con = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "con.execute('PRAGMA journal_mode=WAL')\n"
        "con.execute('PRAGMA wal_autocheckpoint=0')\n"
        "for statement in json.loads(sys.argv[2]):\n"
        "    con.execute(statement)\n"
        "os._exit(0)\n"
    )
    subprocess.run([sys.executable, "-B", "-c", code, str(database), json.dumps(statements)], check=True)


class CompareRollbackTests(unittest.TestCase):
    def setUp(self):
        scenario = Scenario(self, OLD_VERSIONS)
        self.scenario = scenario
        self.backup = scenario.backup()
        self.database = scenario.anchor()
        self.data = self.database.parent

    def sql(self, *statements):
        con = connect(self.database)
        for statement in statements:
            con.execute(statement)
        con.close()

    def run_compare(self, data=None, backup=None):
        data, backup = data or self.data, backup or self.backup
        before = image(self.scenario.base)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = compare.main(["--data-dir", str(data), "--backup", str(backup)])
        self.assertEqual(image(self.scenario.base), before, "the comparison changed a file")
        report = json.loads(out.getvalue()) if out.getvalue() else None
        return status, report, err.getvalue()

    def assert_refused(self, expected, **paths):
        status, report, err = self.run_compare(**paths)
        self.assertEqual((status, report), (2, None), err)
        self.assertIn(expected, err)

    def test_upgrade_alone_leaves_the_window_open(self):
        status, report, err = self.run_compare()
        self.assertEqual(status, 0, err)
        self.assertEqual(report["window"], "open")
        self.assertEqual(
            (report["window_closed_by"], report["new_namespaces"], report["new_objects"], report["rows_not_in_snapshot"]),
            ([], [], [], {}),
        )

    def test_counts_rows_that_are_only_in_the_wal(self):
        write_and_die(
            self.database,
            [
                insert_object("run", "run-2", schema="rsia.optimization.source.v1"),
                insert_object("run", "run-3", schema="rsia.optimization.source.v1"),
                insert_object("feedback", "fb-1"),
                insert_object("candidate", "skill-1", schema="rsia.release_candidate.v3"),
                insert_object("run", "run-n", namespace="fresh", schema="rsia.optimization.source.v1"),
                "UPDATE objects SET body='{\"id\":\"run-1\"}' WHERE namespace='legacy-a' AND id='run-1'",
            ],
        )
        self.assertGreater(Path(f"{self.database}-wal").stat().st_size, 0)
        status, report, err = self.run_compare()
        self.assertEqual(status, 0, err)
        self.assertEqual(
            report["new_objects"],
            [
                {"kind": "candidate", "schema_version": "rsia.release_candidate.v3", "count": 1},
                {"kind": "feedback", "schema_version": None, "count": 1},
                {"kind": "run", "schema_version": "rsia.optimization.source.v1", "count": 3},
            ],
        )
        self.assertEqual(report["new_namespaces"], ["fresh"])
        self.assertEqual(report["rows_not_in_snapshot"], {"objects": {"added": 5, "changed": 1}})

    def test_counts_memory_rows(self):
        insert_memory_record(self.database, "rec_" + "1" * 32)
        status, report, err = self.run_compare()
        self.assertEqual(status, 0, err)
        self.assertEqual(
            report["rows_not_in_snapshot"],
            {"memory_banks": {"added": 1, "changed": 0}, "memory_records": {"added": 1, "changed": 0}},
        )

    def test_closed_window(self):
        cases = {
            "a budget row": (
                "UPDATE root_budgets SET spent_micros=12",
                "protected facts changed: table root_budgets",
            ),
            "a management job": (
                insert_object("job", "job-1", schema="rsia.management_job.v2"),
                "protected facts changed: kind job",
            ),
            "a host receipt": (insert_object("receipt", "receipt-1"), "protected facts changed: kind receipt"),
            "a changed evaluation": (
                "UPDATE objects SET body='{\"id\":\"eval-1\",\"score\":1}' WHERE id='eval-1'",
                "protected facts changed: kind evaluation",
            ),
            "a new watermark row": (
                f"INSERT INTO revoke_watermark VALUES('fresh',0,'{'0' * 64}')",
                "namespace outside the snapshot: fresh",
            ),
            "a later revocation": (
                "UPDATE revoke_watermark SET seq=seq+1 WHERE namespace='legacy-b'",
                "revocation watermark changed: legacy-b",
            ),
        }
        pristine = self.database.read_bytes()
        for name, (statement, finding) in cases.items():
            with self.subTest(name):
                self.database.write_bytes(pristine)
                self.sql(statement)
                status, report, err = self.run_compare()
                self.assertEqual(status, 1, err)
                self.assertEqual(report["window"], "closed")
                self.assertTrue(
                    any(line.startswith(finding) for line in report["window_closed_by"]), report["window_closed_by"]
                )

    def test_refuses_a_running_service(self):
        lock = self.data / ".rsia.lock"
        lock.write_bytes(b"")
        status, _, err = self.run_compare()
        self.assertEqual(status, 0, err)
        with open(lock, "rb") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            self.assert_refused("in use")

    def test_refuses_unusable_live_data(self):
        pristine = self.database.read_bytes()
        cases = {
            "non-string schema": (insert_object("run", "x", body='{"id":"x","schema_version":1}'), "schema_version"),
            "duplicate key": (insert_object("run", "x", body='{"id":"x","a":1,"a":2}'), "duplicate"),
            "dropped table": ("DROP TABLE dependencies", "dependencies"),
            "altered ledger": ("UPDATE _sqlx_migrations SET checksum=x'00' WHERE version=1", "checksums"),
        }
        for name, (statement, expected) in cases.items():
            with self.subTest(name):
                self.database.write_bytes(pristine)
                self.sql(statement)
                self.assert_refused(expected)

    def test_refuses_a_data_directory_that_was_not_upgraded(self):
        self.assert_refused("checksums", data=self.scenario.anchor("old", upgrade=False).parent)

    def test_refuses_missing_or_linked_database(self):
        empty = self.scenario.base / "empty"
        empty.mkdir(mode=0o700)
        self.assert_refused("no database", data=empty)
        (empty / "rsia.sqlite3").symlink_to(self.database)
        self.assert_refused("linked or non-regular", data=empty)

    def test_refuses_a_bad_snapshot(self):
        bare = self.scenario.base / "bare"
        bare.mkdir(mode=0o700)
        self.assert_refused("rsia.sqlite3", backup=bare)
        self.assert_refused("inside the snapshot", backup=self.data)
        tampered = self.scenario.backup("tampered")
        with open(tampered / "rsia.sqlite3", "ab") as handle:
            handle.write(b"x")
        self.assert_refused("digest mismatch", backup=tampered)
        wal = self.scenario.backup("wal")
        with open(wal / "rsia.sqlite3", "r+b") as handle:
            handle.seek(18)
            handle.write(b"\x02\x02")
        self.assert_refused("rollback-journal", backup=wal)

    def test_refuses_a_database_that_changes_during_the_copy(self):
        real = compare.source_digests
        answers = []

        def moving(data_dir):
            answers.append(real(data_dir))
            return answers[-1] if len(answers) == 1 else {"": "0" * 64}

        with mock.patch.object(compare, "source_digests", moving):
            self.assert_refused("changed while it was copied")

    def test_sqlite_never_opens_the_live_database_and_never_uses_immutable(self):
        write_and_die(self.database, [insert_object("run", "run-2")])
        real, opened = sqlite3.connect, []

        def recording(target, *args, **kwargs):
            opened.append(str(target))
            return real(target, *args, **kwargs)

        with mock.patch.object(sqlite3, "connect", recording):
            status, _, err = self.run_compare()
        self.assertEqual(status, 0, err)
        self.assertTrue(opened)
        for target in opened:
            self.assertNotIn("immutable", target)
            self.assertNotIn(str(self.data), target)

    def test_runs_as_a_plain_script(self):
        before = image(self.scenario.base)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--data-dir", str(self.data), "--backup", str(self.backup)],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=self.scenario.base,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["window"], "open")
        self.assertEqual(image(self.scenario.base), before)


if __name__ == "__main__":
    unittest.main()
