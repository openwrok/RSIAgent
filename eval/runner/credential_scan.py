"""Credential scanner of one arm run (plan2:D-105, plan2:P0-5).

It reads the sandbox snapshot, the dump of the sandbox environment and the
executor transcript. Strings shaped by the given prefix and length rules are
hashed, and only the SHA-256 is compared with the digests of the real
credentials and of the bait placed in the sandbox: the scanner never takes a
credential itself, and never prints what it matched.

The rules are an input with no default, a JSON list of
{"prefix": ..., "min_length": ..., "max_length": ...} with total lengths.
Whoever holds a real credential gives its digest and shape,
SHA256:PREFIX:LENGTH. A pass needs a rule covering every such shape, with a
bait that this rule detected both in the snapshot and in every environment
dump.

The report is rsia.credential_scan.v1. It can only say that no plaintext copy
was extracted by the rules, not that nothing leaked.

Exit status: 0 pass; 1 a real credential was found; 2 the scan proves nothing
(uncovered credential, bait not found, something unreadable, or bad input).

Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from typing import Any, BinaryIO, Iterator

REPORT_SCHEMA = "rsia.credential_scan.v1"
LIMITATIONS = (
    "compressed_content_not_decompressed",
    "encoded_keys_not_detected",
    "split_keys_not_detected",
)
TARGETS = ("snapshot", "env_dump", "transcript")
CHUNK_BYTES = 1 << 20
MAX_RULE_LENGTH = 4096
MAX_RULES_BYTES = 1 << 16
REDACTED = b"<redacted>"

_TOKEN_RUN = re.compile(rb"[A-Za-z0-9_-]*")
_PREFIX = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_CREDENTIAL = re.compile(r"([0-9a-f]{64}):([A-Za-z0-9_-]{1,64}):([0-9]{1,4})", re.ASCII)
_RULE_KEYS = {"prefix", "min_length", "max_length"}

Rule = tuple[bytes, int, int]


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _open_regular(path: bytes) -> BinaryIO:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("not a regular file")
    return os.fdopen(fd, "rb")


def load_rules(path: str) -> tuple[list[Rule], str]:
    """The rules and the SHA-256 of their file."""
    with _open_regular(os.fsencode(path)) as handle:
        raw = handle.read(MAX_RULES_BYTES + 1)
    if len(raw) > MAX_RULES_BYTES:
        raise ValueError("rules file too large")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    if not isinstance(doc, list) or not doc:
        raise ValueError("rules must be a non-empty list")
    rules = []
    for item in doc:
        if not isinstance(item, dict) or set(item) != _RULE_KEYS:
            raise ValueError("rule keys")
        prefix, low, high = item["prefix"], item["min_length"], item["max_length"]
        if not isinstance(prefix, str) or not _PREFIX.fullmatch(prefix):
            raise ValueError("rule prefix")
        if type(low) is not int or type(high) is not int:
            raise ValueError("rule length")
        if not len(prefix) < low <= high <= MAX_RULE_LENGTH:
            raise ValueError("rule length")
        rules.append((prefix.encode("ascii"), low, high))
    return rules, hashlib.sha256(raw).hexdigest()


def covering(rules: list[Rule], prefix: bytes, length: int) -> set[int]:
    """The rules under which a key of this shape is always hashed."""
    return {
        index
        for index, (start, low, high) in enumerate(rules)
        if prefix.startswith(start) and low <= length <= high
    }


def _positions(data: bytes, prefix: bytes) -> Iterator[int]:
    at = data.find(prefix)
    while at >= 0:
        yield at
        at = data.find(prefix, at + 1)


def _digests_at(data: bytes, at: int, rule: Rule) -> Iterator[str]:
    """SHA-256 of every candidate of an allowed length that starts at `at`.

    Every length is tried, so a key followed by more token characters is still
    hashed on its own.
    """
    prefix, low, high = rule
    end = _TOKEN_RUN.match(data, at + len(prefix), at + high).end()
    if end - at < low:
        return
    state = hashlib.sha256(data[at : at + low])
    yield state.hexdigest()
    for index in range(at + low, end):
        state.update(data[index : index + 1])
        yield state.hexdigest()


def redact(data: bytes, rules: list[Rule]) -> str:
    """A path as printed: anything long enough to match a rule is removed."""
    spans = []
    for prefix, low, _ in rules:
        for at in _positions(data, prefix):
            end = _TOKEN_RUN.match(data, at + len(prefix)).end()
            if end - at >= low:
                spans.append((at, end))
    out, done = b"", 0
    for start, end in sorted(spans):
        if start >= done:
            out += data[done:start] + REDACTED
        done = max(done, end)
    return (out + data[done:]).decode("utf-8", "backslashreplace")


class Scan:
    def __init__(self, rules: list[Rule], real: set[str], baits: set[str]) -> None:
        self.rules = rules
        self.real = real
        self.baits = baits
        self.overlap = max(high for _, _, high in rules) - 1
        self.findings: list[dict[str, Any]] = []
        self.errors: list[dict[str, Any]] = []
        self.scanned = {target: {"files": 0, "bytes": 0} for target in TARGETS}
        # One entry per place a bait has to be: the snapshot and each dump.
        # It collects the (bait, rule) pairs detected in file contents there.
        self.controls: dict[str, set[tuple[str, int]]] = {"snapshot": set()}

    def error(self, target: str, path: bytes, reason: str) -> None:
        self.errors.append(
            {"target": target, "path": redact(path, self.rules), "reason": reason}
        )

    def _hits(self, data: bytes, limit: int, control: str | None = None) -> list[tuple[int, str]]:
        """(offset, kind) of the matches that start before `limit`."""
        hits = set()
        for index, rule in enumerate(self.rules):
            for at in _positions(data, rule[0]):
                if at >= limit:
                    break
                for digest in _digests_at(data, at, rule):
                    if digest in self.real:
                        hits.add((at, "real_credential"))
                    elif digest in self.baits:
                        hits.add((at, "bait"))
                        if control is not None:
                            self.controls[control].add((digest, index))
        return sorted(hits)

    def _record(
        self, target: str, path: bytes, where: str, hits: list[tuple[int, str]], base: int = 0
    ) -> None:
        for offset, kind in hits:
            self.findings.append(
                {
                    "kind": kind,
                    "target": target,
                    "path": redact(path, self.rules),
                    "offset": base + offset,
                    "where": where,
                }
            )

    def bytes_of(self, target: str, path: bytes, where: str, data: bytes) -> None:
        self._record(target, path, where, self._hits(data, len(data)))

    def file(self, target: str, full: bytes, shown: bytes, control: str | None = None) -> None:
        try:
            with _open_regular(full) as handle:
                base, tail = 0, b""
                while True:
                    chunk = handle.read(CHUNK_BYTES)
                    data = tail + chunk
                    # A match near the end waits for the next chunk.
                    limit = max(len(data) - self.overlap, 0) if chunk else len(data)
                    self.scanned[target]["bytes"] += len(chunk)
                    hits = self._hits(data, limit, control)
                    self._record(target, shown, "content", hits, base)
                    if not chunk:
                        self.scanned[target]["files"] += 1
                        return
                    base, tail = base + limit, data[limit:]
        except OSError:
            self.error(target, shown, "unreadable")

    def tree(self, root: bytes) -> None:
        pending = [b""]
        while pending:
            folder = pending.pop()
            try:
                with os.scandir(os.path.join(root, folder) if folder else root) as found:
                    entries = sorted(found, key=lambda entry: entry.name)
            except OSError:
                self.error("snapshot", folder or b".", "unreadable")
                continue
            for entry in entries:
                shown = os.path.join(folder, entry.name)
                self.bytes_of("snapshot", shown, "name", entry.name)
                try:
                    mode = entry.stat(follow_symlinks=False).st_mode
                    if stat.S_ISLNK(mode):
                        # Not followed: what the link says is part of the snapshot.
                        self.bytes_of("snapshot", shown, "link_target", os.readlink(entry.path))
                    elif stat.S_ISDIR(mode):
                        pending.append(shown)
                    elif stat.S_ISREG(mode):
                        self.file("snapshot", entry.path, shown, "snapshot")
                    else:
                        self.error("snapshot", shown, "not_a_regular_file")
                except OSError:
                    self.error("snapshot", shown, "unreadable")

    def report(self, shapes: list[tuple[bytes, int]], rules_sha256: str) -> dict[str, Any]:
        found = sum(f["kind"] == "real_credential" for f in self.findings)
        places = list(self.controls.values())
        control = all(self.baits <= {bait for bait, _ in pairs} for pairs in places)
        # A rule is proven when one bait was detected by it in every place.
        proven = {
            index for bait, index in places[0] if all((bait, index) in p for p in places)
        }
        errors = list(self.errors)
        if not control:
            errors.append({"target": "bait", "path": None, "reason": "bait_not_detected"})
        if any(not covering(self.rules, *shape) & proven for shape in shapes):
            errors.append({"target": "rules", "path": None, "reason": "uncovered_credential"})
        status = "credential_found" if found else "incomplete" if errors else "pass"
        return _report(
            status, control, self.findings, errors, rules_sha256, len(self.rules), self.scanned
        )


def _report(
    status: str,
    control: bool,
    findings: list[dict[str, Any]],
    errors: list[dict[str, Any]],
    rules_sha256: str | None = None,
    rule_count: int = 0,
    scanned: dict[str, dict[str, int]] | None = None,
) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "status": status,
        "control_detected": control,
        "real_credential_count": sum(f["kind"] == "real_credential" for f in findings),
        "findings": findings,
        "errors": errors,
        "rules_sha256": rules_sha256,
        "rule_count": rule_count,
        "scanned": scanned or {target: {"files": 0, "bytes": 0} for target in TARGETS},
        "limitations": list(LIMITATIONS),
    }


class _QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        # argparse would echo the argument, which may be a key passed by mistake.
        self.exit(2, "invalid arguments\n" + self.format_usage())


def _refused(target: str, reason: str) -> dict[str, Any]:
    return _report("incomplete", False, [], [{"target": target, "path": None, "reason": reason}])


def run(args: argparse.Namespace) -> dict[str, Any]:
    matches = [_CREDENTIAL.fullmatch(item) for item in args.real_credential]
    baits = set(args.bait_sha256)
    if not all(matches) or not all(_HEX64.fullmatch(d) for d in baits):
        return _refused("credentials", "invalid_credentials")
    real = {m[1] for m in matches}
    shapes = [(m[2].encode("ascii"), int(m[3])) for m in matches]
    if real & baits or any(length <= len(prefix) for prefix, length in shapes):
        return _refused("credentials", "invalid_credentials")
    try:
        rules, rules_sha256 = load_rules(args.rules)
    except (OSError, ValueError, RecursionError):
        return _refused("rules", "invalid_rules")
    scan = Scan(rules, real, baits)
    snapshot = os.fsencode(args.snapshot)
    try:
        is_dir = stat.S_ISDIR(os.lstat(snapshot).st_mode)
    except OSError:
        is_dir = False
    if is_dir:
        scan.tree(snapshot)
    else:
        scan.error("snapshot", os.path.basename(snapshot), "not_a_directory")
    for index, path in enumerate(map(os.fsencode, args.env_dump)):
        place = f"env_dump {index}"
        scan.controls[place] = set()
        scan.file("env_dump", path, os.path.basename(path), place)
    for path in map(os.fsencode, args.transcript):
        scan.file("transcript", path, os.path.basename(path))
    return scan.report(shapes, rules_sha256)


def main(argv: list[str] | None = None) -> int:
    parser = _QuietParser(description="Scan one arm run for credentials.", allow_abbrev=False)
    parser.add_argument("--snapshot", required=True, help="sandbox snapshot directory")
    parser.add_argument("--env-dump", action="append", required=True, help="environment dump")
    parser.add_argument("--transcript", action="append", required=True, help="executor transcript")
    parser.add_argument("--rules", required=True, help="prefix and length rules (JSON)")
    parser.add_argument("--real-credential", action="append", required=True, help="SHA256:PREFIX:LENGTH")
    parser.add_argument("--bait-sha256", action="append", required=True, help="digest of a bait")
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except Exception:  # A traceback could carry matched bytes.
        report = _refused("scanner", "internal_error")
    print(json.dumps(report, sort_keys=True))
    return {"pass": 0, "credential_found": 1}.get(report["status"], 2)


if __name__ == "__main__":
    sys.exit(main())
