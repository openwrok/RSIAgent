#!/usr/bin/env python3
"""Read-only comparison of the upgrade snapshot and the upgraded data directory.

Run it before going back to the old version (plan2:D-82). It reports what would
not come back and whether the rollback window is still open. It never opens the
live database with SQLite: the database, -wal and -journal files are copied to a
private temporary directory and only the copy is opened, so no byte of the data
directory changes and committed rows still in the WAL are counted.

Exit status: 0 no fact that closes the window was found, 1 the window is closed,
2 refused (nothing was compared). The old restore script has the last word.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile

sys.dont_write_bytecode = True
try:
    from scripts import restore_backup as restore
except ImportError:
    import restore_backup as restore

DATABASE = "rsia.sqlite3"
LOCK_FILE = ".rsia.lock"
COPIED_SUFFIXES = ("", "-wal", "-journal")
NOTICE = (
    "Nothing written after the upgrade (memory, runs, feedback, candidates) returns to "
    "the old database. The counts below are the rows that would be left behind."
)


class Refused(restore.IsolationError):
    pass


@contextmanager
def stopped_service(data_dir):
    """Hold a shared lock on `.rsia.lock`, which a running RSIA process holds exclusively."""
    path = data_dir / LOCK_FILE
    try:
        info = path.lstat()
    except FileNotFoundError:
        yield
        return
    if not stat.S_ISREG(info.st_mode):
        raise Refused("the data directory lock is not a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("the data directory is in use; stop rsia before comparing") from None
        yield
    finally:
        os.close(fd)


def source_digests(data_dir):
    """suffix -> digest of each database file that exists; anything unusual refuses."""
    found = {}
    for suffix in COPIED_SUFFIXES:
        path = data_dir / (DATABASE + suffix)
        try:
            path.lstat()
        except FileNotFoundError:
            if not suffix:
                raise Refused("the data directory has no database") from None
            continue
        restore.regular(path)
        found[suffix] = restore.sha256_file(path)
    return found


def copy_live(data_dir, work):
    before = source_digests(data_dir)
    for suffix in before:
        source = os.open(data_dir / (DATABASE + suffix), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(source, "rb") as reader, open(work / (DATABASE + suffix), "xb") as writer:
            while block := reader.read(1 << 20):
                writer.write(block)
    copied = {suffix: restore.sha256_file(work / (DATABASE + suffix)) for suffix in before}
    if copied != before or source_digests(data_dir) != before:
        raise Refused("the database changed while it was copied")
    return work / DATABASE


def verify_snapshot(backup):
    # A WAL-mode header would make even a read-only open create files in the snapshot.
    database = restore.safe_member(backup, DATABASE)
    with open(database, "rb") as handle:
        if handle.read(20)[18:] != b"\x01\x01":
            raise Refused("the snapshot database is not a standalone rollback-journal database")
    _manifest, _raw, watermarks = restore.verify_manifest(backup)
    return database, watermarks


def quoted(name):
    return '"' + name.replace('"', '""') + '"'


def plain_tables(con, schema):
    """Ordinary tables; virtual tables and their shadow tables are rebuildable indexes."""
    rows = con.execute(f"SELECT name,sql FROM {schema}.sqlite_master WHERE type='table'").fetchall()
    virtual = [name for name, sql in rows if sql.upper().startswith("CREATE VIRTUAL")]
    return {
        name
        for name, _sql in rows
        if not name.startswith("sqlite_")
        and name != "_sqlx_migrations"
        and name not in virtual
        and not any(name.startswith(base + "_") for base in virtual)
    }


def row_differences(con):
    """table -> rows of the live copy that the snapshot does not hold, by primary key."""
    live, old = plain_tables(con, "main"), plain_tables(con, "old")
    if old - live:
        raise Refused("tables of the snapshot are missing: " + ", ".join(sorted(old - live)))
    result = {}
    for table in sorted(live):
        name = quoted(table)
        info = con.execute(f"PRAGMA main.table_info({name})").fetchall()
        if table not in old:
            added = con.execute(f"SELECT COUNT(*) FROM main.{name}").fetchone()[0]
            changed = 0
        else:
            old_columns = {row[1] for row in con.execute(f"PRAGMA old.table_info({name})")}
            columns = [row[1] for row in info]
            if not old_columns <= set(columns):
                raise Refused(f"columns of the snapshot are missing from {table}")
            common = [c for c in columns if c in old_columns]
            key = [row[1] for row in sorted(info, key=lambda r: r[5]) if row[5]] or common
            added, differing = (
                con.execute(
                    "SELECT COUNT(*) FROM (SELECT {0} FROM main.{1} EXCEPT SELECT {0} FROM old.{1})".format(
                        ",".join(map(quoted, selected)), name
                    )
                ).fetchone()[0]
                for selected in (key, common)
            )
            changed = differing - added
        if added or changed:
            result[table] = {"added": added, "changed": changed}
    return result


def new_objects(con):
    counts = {}
    rows = con.execute(
        "SELECT kind,body FROM main.objects AS o WHERE NOT EXISTS (SELECT 1 FROM old.objects AS b "
        "WHERE b.namespace=o.namespace AND b.kind=o.kind AND b.id=o.id)"
    )
    for kind, body in rows:
        value = json.loads(body, object_pairs_hook=restore.unique_object)
        if not isinstance(value, dict):
            raise Refused(f"a new {kind} object is not a JSON object")
        schema = value.get("schema_version")
        if "schema_version" in value and not isinstance(schema, str):
            raise Refused(f"a new {kind} object has a non-string schema_version")
        counts[kind, schema] = counts.get((kind, schema), 0) + 1
    return [
        {"kind": kind, "schema_version": schema, "count": count}
        for (kind, schema), count in sorted(counts.items(), key=lambda item: (item[0][0], item[0][1] or ""))
    ]


def namespaces(con):
    return restore.database_namespaces(con) | restore.state_namespaces(con)


def protected_index(con, names):
    """The facts the restore script requires to be unchanged, keyed for reporting."""
    index = {}
    for fact in restore.protected_facts(con, names):
        if len(fact) == 2:
            index["table " + fact[0]] = fact[1]
        else:
            ns, kind, identity, value = fact
            index[kind, ns, identity] = value
    return index


def window_findings(live, old, watermarks):
    """Why the old restore script would refuse the snapshot now; [] if nothing was found."""
    findings = []
    current = {
        ns: (seq, digest)
        for ns, seq, digest in live.execute("SELECT namespace,seq,digest FROM revoke_watermark")
    }
    for ns in sorted(set(current) - set(watermarks)):
        findings.append(f"namespace outside the snapshot: {ns}")
    for ns in sorted(watermarks):
        if current.get(ns) != watermarks[ns]:
            findings.append(f"revocation watermark changed: {ns}")
    names = set(watermarks)
    before, after = protected_index(old, names), protected_index(live, names)
    changed = {}
    for key in set(before) | set(after):
        if before.get(key) != after.get(key):
            label = key if isinstance(key, str) else "kind " + key[0]
            changed[label] = changed.get(label, 0) + 1
    for label, count in sorted(changed.items()):
        findings.append(f"protected facts changed: {label} ({count})")
    return findings


def compare(data_dir, backup):
    data_dir, backup = Path(data_dir).absolute(), Path(backup).absolute()
    restore.reject_path_links(data_dir)
    restore.reject_path_links(backup)
    if data_dir.resolve().is_relative_to(backup.resolve()):
        raise Refused("the data directory lies inside the snapshot")
    snapshot, watermarks = verify_snapshot(backup)
    with tempfile.TemporaryDirectory(prefix="rsia-rollback-") as temporary:
        work = Path(temporary).resolve()
        if work.is_relative_to(data_dir.resolve()) or work.is_relative_to(backup.resolve()):
            raise Refused("TMPDIR points into the data directory or the snapshot")
        with stopped_service(data_dir):
            copy = copy_live(data_dir, work)
        live = sqlite3.connect(copy.as_uri(), uri=True)
        try:
            with closing(restore.readonly(snapshot)) as old:
                # The copy is writable so that SQLite can recover its WAL; integrity is
                # judged before any row of it is believed.
                restore.verify_db_schema(live, restore.current_migrations(), revocation_source=True)
                live.execute("PRAGMA query_only=ON")
                live.execute("ATTACH DATABASE ? AS old", (snapshot.as_uri() + "?mode=ro",))
                findings = window_findings(live, old, watermarks)
                report = {
                    "window": "closed" if findings else "open",
                    "window_closed_by": findings,
                    "new_namespaces": sorted(namespaces(live) - namespaces(old)),
                    "new_objects": new_objects(live),
                    "rows_not_in_snapshot": row_differences(live),
                    "notice": NOTICE,
                }
        finally:
            live.close()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", required=True, help="the upgraded data directory")
    parser.add_argument("--backup", required=True, help="the snapshot taken before the upgrade")
    args = parser.parse_args(argv)
    try:
        report = compare(args.data_dir, args.backup)
    except (restore.IsolationError, sqlite3.Error, OSError, ValueError, KeyError, TypeError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["window"] == "closed" else 0


if __name__ == "__main__":
    sys.exit(main())
