#!/usr/bin/env python3
"""Signer registry (`governance/signers.toml`) and the only signature verification path (A0A-13, D-108).

Trust starts at ROOT_FINGERPRINT in the running copy of this file. From there the registry may only grow
through changes signed by a key that the previous version had not revoked, followed along the first-parent
line of a trusted tip that the caller names, which must itself hold a registry. A revoked key is good only
for commits that every signed commit revoking it descends from; only revocations of a registry version
on the trusted tip's or the object's path count. Registries are read from commits, never from the working tree.
Verification uses a temporary allowed_signers file, and neither the machine's global/system git config nor
its GPG keyring takes part. Everything fails closed.

Acceptance runs the copy of this file on canonical main, never the copy in the branch under test.

`check-history --commit X --trusted-tip T` checks registry histories alone; X need not be signed.
This file imports only the standard library, so that CI can run a single committed copy of it.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass, field, replace
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

SIGNERS_PATH = "governance/signers.toml"
# SHA256 fingerprint of the first registry's only key. Set once by `scripts/signer_root.py write`.
ROOT_FINGERPRINT = ""
REQUIRED_KEYS = frozenset({"name", "role", "key_type", "public_key", "fingerprint_sha256", "valid_from_utc"})
OPTIONAL_KEYS = frozenset({"revoked_at_utc"})
ROLE = "owner"
KEY_TYPE = "ed25519"
SSH_KEY_TYPE = "ssh-ed25519"
UTC_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
OBJECT_ID_RE = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class SignerRegistryError(Exception):
    """A refusal with a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Signer:
    name: str
    public_key: str  # "ssh-ed25519 <base64>", without a comment
    valid_from_utc: str
    revoked_at_utc: str | None
    fingerprint: str = ""
    record: tuple[tuple[str, str], ...] = field(default=())  # every field as written, except revoked_at_utc


def _invalid(message: str) -> SignerRegistryError:
    return SignerRegistryError("signer_registry_invalid", message)


def _public_key(value: str, what: str) -> tuple[str, str]:
    """Return (normalized key, fingerprint) of one OpenSSH ed25519 public key line."""
    fields = value.split(" ", 2)
    if not value.isprintable() or len(fields) < 2 or fields[0] != SSH_KEY_TYPE:
        raise _invalid(f"{what}: public_key must be one '{SSH_KEY_TYPE} <base64> [comment]' line")
    try:
        blob = base64.b64decode(fields[1].encode("ascii"), validate=True)
    except (UnicodeError, binascii.Error) as exc:
        raise _invalid(f"{what}: public_key is not valid base64") from exc
    prefix = len(SSH_KEY_TYPE).to_bytes(4, "big") + SSH_KEY_TYPE.encode() + (32).to_bytes(4, "big")
    if len(blob) != len(prefix) + 32 or not blob.startswith(prefix) or base64.b64encode(blob).decode() != fields[1]:
        raise _invalid(f"{what}: public_key is not an ed25519 key")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"{SSH_KEY_TYPE} {fields[1]}", fingerprint


def _utc(value: object, what: str) -> datetime:
    if isinstance(value, str) and UTC_RE.fullmatch(value):
        try:
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
        else:
            if parsed.year >= 1970:
                return parsed
    raise _invalid(f"{what} must be a UTC timestamp string 'YYYY-MM-DDTHH:MM:SSZ'")


def parse_signer_registry(raw: bytes) -> list[Signer]:
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise _invalid(f"{SIGNERS_PATH} is not valid UTF-8 TOML: {exc}") from exc
    entries = data.get("signers")
    if set(data) != {"signers"} or not isinstance(entries, list) or not entries:
        raise _invalid(f"{SIGNERS_PATH} must hold only a non-empty [[signers]] array")
    signers: list[Signer] = []
    fingerprints: set[str] = set()
    for index, entry in enumerate(entries):
        what = f"signers[{index}]"
        if not isinstance(entry, dict):
            raise _invalid(f"{what} must be a table")
        missing = sorted(REQUIRED_KEYS - set(entry))
        unknown = sorted(set(entry) - REQUIRED_KEYS - OPTIONAL_KEYS)
        if missing or unknown:
            raise _invalid(f"{what}: missing key(s) {missing}, unknown key(s) {unknown}")
        if any(not isinstance(value, str) or not value for value in entry.values()):
            raise _invalid(f"{what}: every value must be a non-empty string")
        name = entry["name"]
        if not name.strip() or not name.isprintable():
            raise _invalid(f"{what}: name must be printable text")
        if entry["role"] != ROLE:
            raise _invalid(f"{what}: role must be {ROLE!r}")
        if entry["key_type"] != KEY_TYPE:
            raise _invalid(f"{what}: key_type must be {KEY_TYPE!r}")
        key, fingerprint = _public_key(entry["public_key"], what)
        if entry["fingerprint_sha256"] != fingerprint:
            raise SignerRegistryError(
                "signer_fingerprint_mismatch",
                f"{what}: fingerprint_sha256 differs from the fingerprint of public_key ({fingerprint})",
            )
        valid_from = _utc(entry["valid_from_utc"], f"{what} valid_from_utc")
        revoked = entry.get("revoked_at_utc")
        if revoked is not None and _utc(revoked, f"{what} revoked_at_utc") <= valid_from:
            raise _invalid(f"{what}: revoked_at_utc must be later than valid_from_utc")
        # A name may repeat (the same person rotating keys); a key may not.
        if fingerprint in fingerprints:
            raise _invalid(f"{what}: duplicate fingerprint")
        fingerprints.add(fingerprint)
        record = tuple(sorted((k, v) for k, v in entry.items() if k != "revoked_at_utc"))
        signers.append(Signer(name, key, entry["valid_from_utc"], revoked, fingerprint, record))
    if sum(signer.revoked_at_utc is None for signer in signers) > 1:
        raise _invalid("more than one entry without revoked_at_utc; there is one key in use at a time (D-108)")
    return signers


def allowed_signers_text(signers: list[Signer]) -> str:
    def stamp(value: str) -> str:
        # No 'Z' suffix (it needs OpenSSH 9.1): the times are read as local time, and verification runs with TZ=UTC.
        return value.translate(str.maketrans("", "", "-:TZ"))

    lines = []
    for index, signer in enumerate(signers):
        options = ['namespaces="git"', f'valid-after="{stamp(signer.valid_from_utc)}"']
        if signer.revoked_at_utc is not None:
            options.append(f'valid-before="{stamp(signer.revoked_at_utc)}"')
        lines.append(f"signer-{index} {','.join(options)} {signer.public_key}\n")
    return "".join(lines)


def _isolated_env(scratch: str | None = None) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_GRAFT_FILE=os.devnull,
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        # git hands ssh-keygen the signing time in local time, and ssh-keygen reads the validity window in it.
        TZ="UTC",
    )
    if scratch is not None:
        env.update(HOME=scratch, GNUPGHOME=scratch, XDG_CONFIG_HOME=scratch)
    return env


def _git(
    repo_root: Path, args: list[str], env: dict[str, str], stdin: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [
            "git", "-C", str(repo_root), "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false",
            "-c", "core.commitGraph=false", *args,
        ],
        env=env,
        **({"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}),
        capture_output=True,
        check=False,
    )


def _read_failure(message: str, result: subprocess.CompletedProcess[bytes]) -> SignerRegistryError:
    # git's own words, so that e.g. a "dubious ownership" refusal is not mistaken for an absent registry.
    detail = result.stderr.decode("utf-8", errors="replace").strip() or f"git exit {result.returncode}"
    return SignerRegistryError("signer_registry_missing", f"{message}: {detail}")


def load_signer_registry(repo_root: Path, commit: str) -> list[Signer]:
    """Read and validate the registry held by `commit`."""
    if not OBJECT_ID_RE.fullmatch(commit):
        raise _invalid(f"registry commit must be a full object id, got {commit!r}")
    env = _isolated_env()
    listing = _git(repo_root, ["ls-tree", "--full-tree", commit, "--", SIGNERS_PATH], env)
    if listing.returncode != 0:
        raise _read_failure(f"cannot read the tree of commit {commit}", listing)
    header, tab, path = listing.stdout.rstrip(b"\n").partition(b"\t")
    if not tab or path != SIGNERS_PATH.encode():
        raise SignerRegistryError("signer_registry_missing", f"{SIGNERS_PATH} does not exist at commit {commit}")
    parts = header.decode("ascii", errors="replace").split()
    if len(parts) != 3 or parts[0] not in ("100644", "100755") or parts[1] != "blob":
        raise _invalid(f"{SIGNERS_PATH} at commit {commit} is not a regular file")
    blob = _git(repo_root, ["cat-file", "blob", parts[2]], env)
    if blob.returncode != 0:
        raise _read_failure(f"cannot read {SIGNERS_PATH} at commit {commit}", blob)
    return parse_signer_registry(blob.stdout)


def _run_verification(
    repo_root: Path, command: list[str], signers: list[Signer]
) -> subprocess.CompletedProcess[bytes]:
    """Run `git verify-commit <oid>` or `git verify-tag <oid>` accepting only the keys in `signers`."""
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise SignerRegistryError("signature_tool_missing", "ssh-keygen is not on PATH")
    with tempfile.TemporaryDirectory(prefix="rsia-signers-") as scratch:
        allowed = Path(scratch) / "allowed_signers"
        allowed.write_text(allowed_signers_text(signers), encoding="utf-8")
        # Command-line -c outranks the repository's own config. Only SSH signatures can pass:
        # the OpenPGP and X.509 verifiers are pointed at a program that cannot run.
        overrides = (
            "gpg.format=ssh",
            f"gpg.ssh.allowedSignersFile={allowed}",
            f"gpg.ssh.program={ssh_keygen}",
            "gpg.ssh.revocationFile=",
            f"gpg.program={os.devnull}",
            f"gpg.openpgp.program={os.devnull}",
            f"gpg.x509.program={os.devnull}",
            "gpg.minTrustLevel=undefined",
        )
        args = [item for override in overrides for item in ("-c", override)]
        return _git(repo_root, [*args, *command], _isolated_env(scratch))


# --- Trust anchor ---------------------------------------------------------------------------------
# A registry "state" below is the blob id of SIGNERS_PATH at a commit, None when the file is absent,
# or "!<id>" when the path is not a regular file.


def _legal_change(old: list[Signer] | None, new: list[Signer]) -> str | None:
    """Why `new` may not follow `old` (None: it is the first registry), or None when it may."""
    if old is None:
        if len(new) != 1 or new[0].revoked_at_utc is not None:
            return "the first registry must hold exactly one unrevoked entry"
        if new[0].fingerprint != ROOT_FINGERPRINT:
            return "the first entry is not the pinned root key"
        return None
    if len(new) < len(old):
        return "an existing entry was removed"
    for before, after in zip(old, new):
        if replace(after, revoked_at_utc=before.revoked_at_utc) != before:
            return "an existing entry was altered or moved"
        if before.revoked_at_utc is not None and (
            after.revoked_at_utc is None or after.revoked_at_utc > before.revoked_at_utc
        ):
            return "a revocation was removed or moved later"
    return None


def _reachable(start: str | None, edges: dict[str | None, set[str | None]]) -> set[str | None]:
    seen = {start}
    pending = [start]
    while pending:
        for following in edges.get(pending.pop(), ()):
            if following not in seen:
                seen.add(following)
                pending.append(following)
    return seen


class _History:
    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root
        self.env = _isolated_env()
        self._trees: dict[str, str | None] = {}
        self._approved: dict[str, bool] = {}

    def git(self, *args: str, stdin: bytes | None = None) -> str:
        result = _git(self.repo_root, list(args), self.env, stdin)
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", errors="replace").strip() or f"git exit {result.returncode}"
            raise SignerRegistryError("signer_history_unreadable", f"git {args[0]} failed: {detail}")
        return result.stdout.decode("utf-8", errors="replace")

    def states(self, commits: list[str]) -> dict[str, str | None]:
        if not commits:
            return {}
        request = "".join(f"{commit}:{os.path.dirname(SIGNERS_PATH)}\n" for commit in commits)
        answers = self.git("cat-file", "--batch-check", stdin=request.encode()).splitlines()
        if len(answers) != len(commits):
            raise SignerRegistryError("signer_history_unreadable", "git cat-file answered a different number of objects")
        states: dict[str, str | None] = {}
        for commit, answer in zip(commits, answers):
            parts = answer.split()
            if len(parts) != 3 or parts[1] != "tree":
                states[commit] = None
                continue
            tree = parts[0]
            if tree not in self._trees:
                listing = self.git("ls-tree", "--full-tree", tree, "--", os.path.basename(SIGNERS_PATH))
                state = None
                if listing:
                    mode, kind, oid = listing.partition("\t")[0].split()
                    state = oid if kind == "blob" and mode in ("100644", "100755") else f"!{oid}"
                self._trees[tree] = state
            states[commit] = self._trees[tree]
        return states

    def signers(self, state: str) -> list[Signer]:
        if state.startswith("!"):
            raise _invalid(f"{SIGNERS_PATH} is not a regular file")
        blob = _git(self.repo_root, ["cat-file", "blob", state], self.env)
        if blob.returncode != 0:
            raise _read_failure(f"cannot read {SIGNERS_PATH} blob {state}", blob)
        return parse_signer_registry(blob.stdout)

    def approved(self, commit: str, before: str | None, after: str) -> bool:
        """Is `commit`, which takes the registry from `before` (its first parent's) to `after`, approved?"""
        if commit not in self._approved:
            try:
                new = self.signers(after)
                old = None if before is None else self.signers(before)
            except SignerRegistryError:
                self._approved[commit] = False
            else:
                accepted = False
                if _legal_change(old, new) is None:
                    # Who may sign is read off the previous registry: a key it shows as revoked may not,
                    # whatever time the commit claims.
                    keys = new if old is None else [s for s in old if s.revoked_at_utc is None]
                    accepted = bool(keys) and _run_verification(
                        self.repo_root, ["verify-commit", commit], keys
                    ).returncode == 0
                self._approved[commit] = accepted
        return self._approved[commit]

    def step(self, commit: str, previous_commit: str | None, previous: str | None, current: str) -> list[str]:
        """The approved versions leading from `previous` to `current` among the commits this step brings in."""
        span = [
            line.split()
            for line in self.git(
                "rev-list", "--parents", commit, *([f"^{previous_commit}"] if previous_commit else [])
            ).splitlines()
        ]
        states = self.states(sorted({oid for row in span for oid in row[:2]}))
        edges: dict[str | None, set[str]] = {}
        for row in span:
            before = states[row[1]] if len(row) > 1 else None
            after = states[row[0]]
            if after is not None and after != before and self.approved(row[0], before, after):
                edges.setdefault(before, set()).add(after)
        forward: dict[str | None, set[str | None]] = {}
        backward: dict[str | None, set[str | None]] = {}
        for before, afters in edges.items():
            for after in afters:
                # A way from `previous` to `current` never returns to the one or goes on past the other.
                if after != previous and before != current:
                    forward.setdefault(before, set()).add(after)
                    backward.setdefault(after, set()).add(before)
        between = _reachable(previous, forward) & _reachable(current, backward)
        if current not in between:
            try:
                new = self.signers(current)
                why = _legal_change(None if previous is None else self.signers(previous), new)
            except SignerRegistryError as exc:
                why = str(exc)
            raise SignerRegistryError(
                "signer_registry_unsigned_change",
                f"{commit}: no approved path from the previous registry to this one" + (f" ({why})" if why else ""),
            )
        # The versions between the two must have exactly one order. It then holds every one of them, and
        # every other way through them (an owner-signed merge jumps over versions) is part of it.
        waiting = {version: len(backward.get(version, set()) & between) for version in between}
        ready = [version for version, count in waiting.items() if count == 0]
        order: list[str | None] = []
        while len(ready) == 1:
            order.append(ready.pop())
            for following in forward.get(order[-1], set()) & between:
                waiting[following] -= 1
                if waiting[following] == 0:
                    ready.append(following)
        if len(order) != len(between):
            raise SignerRegistryError(
                "signer_registry_fork",
                f"{commit}: approved changes lead to this registry through conflicting or circular sequences",
            )
        return order[1:]

    def path(self, tip: str) -> tuple[str, ...]:
        """The approved registry states along the first-parent line of `tip`, oldest first."""
        line = self.git("rev-list", "--first-parent", "--reverse", tip).split()
        states = self.states(line)
        versions: list[str] = []
        previous: str | None = None
        previous_commit: str | None = None
        for commit in line:
            current = states[commit]
            if current != previous:
                if current is None:
                    raise SignerRegistryError("signer_registry_removed", f"{commit} removes {SIGNERS_PATH}")
                if current.startswith("!"):
                    raise _invalid(f"{SIGNERS_PATH} at commit {commit} is not a regular file")
                versions.extend(self.step(commit, previous_commit, previous, current))
                previous = current
            previous_commit = commit
        return tuple(versions)

    def revocations(self, tip: str, versions: set[str]) -> dict[str, set[str]]:
        """Fingerprint -> every approved commit in the history of `tip` whose change revokes that key.

        All parents are followed, so no arrangement of merges can leave such a commit out. Only a change
        made to one of `versions`, the registry versions of real paths, counts: a registry made up on a
        side branch lists whatever keys its author likes, so "approved" says nothing there.
        """
        rows = [line.split() for line in self.git("rev-list", "--parents", tip).splitlines()]
        states = self.states(sorted({oid for row in rows for oid in row[:2]}))
        witnesses: dict[str, set[str]] = {}
        for row in rows:
            before = states[row[1]] if len(row) > 1 else None
            after = states[row[0]]
            # The first registry revokes nothing, so a commit without a version before it never counts.
            if before not in versions or after is None or after == before or not self.approved(row[0], before, after):
                continue
            already = {s.fingerprint for s in self.signers(before) if s.revoked_at_utc is not None}
            for signer in self.signers(after):
                if signer.revoked_at_utc is not None and signer.fingerprint not in already:
                    witnesses.setdefault(signer.fingerprint, set()).add(row[0])
        return witnesses

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        result = _git(self.repo_root, ["merge-base", "--is-ancestor", ancestor, descendant], self.env)
        if result.returncode not in (0, 1):
            raise _read_failure(f"cannot compare {ancestor} with {descendant}", result)
        return result.returncode == 0

    def object_type(self, oid: str) -> str:
        result = _git(self.repo_root, ["cat-file", "-t", oid], self.env)
        return result.stdout.decode("ascii", errors="replace").strip() if result.returncode == 0 else ""


def _open_history(repo_root: Path, trusted_tip: str | None) -> _History:
    if not trusted_tip:
        raise SignerRegistryError(
            "trusted_tip_required",
            "signature verification needs the full commit id of canonical main (--trusted-tip)",
        )
    if not isinstance(trusted_tip, str) or not OBJECT_ID_RE.fullmatch(trusted_tip):
        raise SignerRegistryError("trusted_tip_invalid", f"the trusted tip must be a full commit id, got {trusted_tip!r}")
    if not ROOT_FINGERPRINT:
        raise SignerRegistryError("signer_root_not_pinned", "no root fingerprint is pinned in this verifier")
    history = _History(repo_root)
    if history.git("rev-parse", "--is-shallow-repository").strip() != "false":
        raise SignerRegistryError("shallow_clone_not_supported", "the registry history needs a full clone")
    if history.object_type(trusted_tip) != "commit":
        raise SignerRegistryError("trusted_tip_invalid", f"the trusted tip {trusted_tip} is not a commit of this clone")
    return history


def _paths(history: _History, commit: str, trusted_tip: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The registry paths of the trusted tip and of `commit`; both must hold a registry."""
    trusted = history.path(trusted_tip)
    if not trusted:
        raise SignerRegistryError(
            "signer_registry_missing", f"the trusted tip {trusted_tip} holds no {SIGNERS_PATH}"
        )
    own = history.path(commit)
    if not own:
        raise SignerRegistryError("signer_registry_missing", f"{SIGNERS_PATH} does not exist at commit {commit}")
    common = min(len(own), len(trusted))
    if own[:common] != trusted[:common]:
        raise SignerRegistryError(
            "signer_registry_fork", f"the registry history of {commit} departs from the trusted tip's"
        )
    return trusted, own


def _verify_object(history: _History, command: list[str], commit: str, trusted_tip: str) -> str:
    """Check the signature that `command` verifies on `commit` (or a tag of it); return the signing fingerprint."""
    trusted, own = _paths(history, commit, trusted_tip)
    effective = history.signers((own if len(own) > len(trusted) else trusted)[-1])
    listed = {signer.fingerprint for signer in history.signers(own[-1])}
    for signer in effective:
        if signer.fingerprint not in listed:
            continue
        if _run_verification(history.repo_root, command, [signer]).returncode != 0:
            continue
        if signer.revoked_at_utc is not None:
            witnesses: set[str] = set()
            for tip in (trusted_tip, commit):
                witnesses |= history.revocations(tip, set(trusted) | set(own)).get(signer.fingerprint, set())
            missed = next((w for w in sorted(witnesses) if not history.is_ancestor(commit, w)), None)
            if missed is not None or not witnesses:
                raise SignerRegistryError(
                    "signer_key_revoked",
                    f"signed with a revoked key, and {commit} was not in history when {missed} revoked it",
                )
        return signer.fingerprint
    raise SignerRegistryError(
        "signature_not_by_registered_key",
        f"no signature on {commit} (or its tag) by a registered key inside that key's validity window",
    )


def check_history(repo_root: Path, commit: str, trusted_tip: str | None) -> None:
    """Raise unless the registry history of `commit` is approved and extends the trusted tip's.

    `commit` itself need not be signed.
    """
    history = _open_history(repo_root, trusted_tip)
    if not OBJECT_ID_RE.fullmatch(commit) or history.object_type(commit) != "commit":
        raise SignerRegistryError("signed_object_invalid", f"not a full commit id of this clone: {commit!r}")
    trusted, own = _paths(history, commit, trusted_tip)
    if len(own) < len(trusted):
        raise SignerRegistryError(
            "signer_registry_behind",
            f"{commit} does not hold the trusted tip's latest registry; merge the trusted branch into it",
        )


def verify_commit(repo_root: Path, commit: str, trusted_tip: str | None) -> str:
    """Raise SignerRegistryError unless commit `commit` is signed by the owner; return the key's fingerprint."""
    history = _open_history(repo_root, trusted_tip)
    if not OBJECT_ID_RE.fullmatch(commit) or history.object_type(commit) != "commit":
        raise SignerRegistryError("signed_object_invalid", f"not a full commit id of this clone: {commit!r}")
    return _verify_object(history, ["verify-commit", commit], commit, trusted_tip)


def verify_tag(repo_root: Path, tag: str, trusted_tip: str | None) -> str:
    """Raise SignerRegistryError unless tag `tag` is signed by the owner; return the key's fingerprint.

    The signed tag object must name itself `tag`: a ref can be pointed at another tag's object by anyone.
    """
    history = _open_history(repo_root, trusted_tip)
    ref = f"refs/tags/{tag}"
    if _git(repo_root, ["check-ref-format", ref], history.env).returncode != 0:
        raise SignerRegistryError("signed_object_invalid", f"not a tag name: {tag!r}")
    resolved = _git(repo_root, ["rev-parse", "--verify", "--quiet", ref], history.env)
    oid = resolved.stdout.decode("ascii", errors="replace").strip()
    if resolved.returncode != 0 or history.object_type(oid) != "tag":
        raise SignerRegistryError("signed_object_invalid", f"{ref} is not an annotated tag")
    raw = _git(repo_root, ["cat-file", "tag", oid], history.env)
    if raw.returncode != 0:
        raise _read_failure(f"cannot read tag object {oid}", raw)
    header = raw.stdout.split(b"\n", 3)
    target = header[0].removeprefix(b"object ").decode("ascii", errors="replace")
    if (
        len(header) < 4
        or not header[0].startswith(b"object ")
        or header[1] != b"type commit"
        or not OBJECT_ID_RE.fullmatch(target)
    ):
        raise SignerRegistryError("signed_object_invalid", f"tag {tag!r} does not target a commit")
    if header[2] != b"tag " + os.fsencode(tag):
        raise SignerRegistryError(
            "signed_tag_name_mismatch", f"the signed object of {ref} carries another tag name"
        )
    return _verify_object(history, ["verify-tag", oid], target, trusted_tip)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Signer registry checks (A0A-13).")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check-history", help="check that a commit's registry history is approved")
    check.add_argument("--commit", required=True, help="full commit id to check; it need not be signed")
    check.add_argument("--trusted-tip", required=True, help="full commit id of canonical main")
    check.add_argument("--repo-root", type=Path, default=Path("."))
    args = parser.parse_args(argv)
    try:
        check_history(args.repo_root.resolve(), args.commit, args.trusted_tip)
    except (SignerRegistryError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"signer registry history of {args.commit} is approved and extends {args.trusted_tip}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
