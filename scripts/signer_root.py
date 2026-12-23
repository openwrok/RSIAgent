#!/usr/bin/env python3
"""Owner helper for the signer root (A0A-13, D-108). Standard library only; macOS and Linux.

`write` turns a public key into governance/signers.toml and pins its fingerprint in signer_registry.py.
`self-check` checks the signed commit made from that. Neither ever opens, asks for or handles a private key.
Commands for the owner: docs/operations.md, "Signing".
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True  # keep the checkout clean for the commit that follows
import signer_registry as registry  # noqa: E402

PIN_SOURCE_PATH = "scripts/signer_registry.py"
AUTHORIZATION_PATH = "governance/phase2-authorization.md"
ROOT_COMMIT_PATHS = sorted([registry.SIGNERS_PATH, AUTHORIZATION_PATH, PIN_SOURCE_PATH])
PIN_LINE_RE = re.compile(r'^ROOT_FINGERPRINT = "([^"\n]*)"$', re.MULTILINE)
AUTHORIZATION_FIELDS = ("Authorizing party", "Authorized party (GitHub account)", "Date", "Form", "Evidence SHA-256")
SCOPE_HEADING = "## Scope (excerpt from the original)"
# The example texts of docs/operations.md, and what to put in their place.
EXAMPLE_TEXTS = {"YOUR NAME OR HANDLE": "your name or handle", "YOUR EMAIL": "your email address"}
ANGLE_PLACEHOLDER_RE = re.compile(r"<[^<>\n]*>")

Refusal = registry.SignerRegistryError


def _read_public_key(path: Path) -> tuple[str, str]:
    refused = Refusal("private_key_refused", f"give the public key file (*.pub), not {path.name!r}")
    if path.suffix != ".pub":
        raise refused  # not even opened
    try:
        with path.open("rb") as handle:
            head = handle.read(8)
            if head.startswith(b"-----"):
                raise refused  # nothing past the first bytes is read
            raw = head + handle.read(4096)
    except OSError as exc:
        raise Refusal("public_key_unreadable", f"cannot read {path}: {exc}") from exc
    lines = raw.decode("utf-8", errors="replace").strip().splitlines()
    if len(lines) != 1:
        raise Refusal("signer_key_not_ed25519", f"{path.name} must hold exactly one public key line")
    if lines[0].split(" ", 1)[0] != registry.SSH_KEY_TYPE:
        raise Refusal("signer_key_not_ed25519", f"{path.name} is not an {registry.SSH_KEY_TYPE} public key")
    try:
        return registry._public_key(lines[0], path.name)
    except Refusal as exc:
        raise Refusal("signer_key_not_ed25519", exc.message) from exc


def _pin_of(source: str) -> str:
    pins = PIN_LINE_RE.findall(source)
    if len(pins) != 1:
        raise Refusal("root_pin_line_missing", f'{PIN_SOURCE_PATH} must hold one line ROOT_FINGERPRINT = "..."')
    return pins[0]


def _refuse_placeholder(text: str, where: str, then: str) -> None:
    """Refuse a documented example text, or any `<...>`, left in `text`."""
    for example, wanted in EXAMPLE_TEXTS.items():
        if example.casefold() in text.casefold():
            raise Refusal("placeholder_left", f'{where} still says "{example}"; put {wanted} there, {then}')
    left = ANGLE_PLACEHOLDER_RE.search(text)
    if left:
        raise Refusal("placeholder_left", f'{where} still holds "{left[0]}"; replace it, angle brackets included, {then}')


def write(repo_root: Path, public_key: Path, name: str, valid_from: str | None) -> str:
    """Write the first registry and set the pin; return the fingerprint. Nothing is written on refusal."""
    _refuse_placeholder(name, "--name", "and run write again")
    key, fingerprint = _read_public_key(public_key)  # the comment is dropped: the repository is public
    env = registry._isolated_env()
    in_head = registry._git(repo_root, ["cat-file", "-e", f"HEAD:{registry.SIGNERS_PATH}"], env).returncode == 0
    target = repo_root / registry.SIGNERS_PATH
    if in_head or target.exists() or target.is_symlink():
        raise Refusal("signer_registry_exists", f"{registry.SIGNERS_PATH} already exists; this writes only the first one")
    source_path = repo_root / PIN_SOURCE_PATH
    source = source_path.read_bytes().decode("utf-8")
    if _pin_of(source):
        raise Refusal("root_already_pinned", f"{PIN_SOURCE_PATH} already pins a root key")
    values = {
        "name": name,
        "role": registry.ROLE,
        "key_type": registry.KEY_TYPE,
        "public_key": key,
        "fingerprint_sha256": fingerprint,
        "valid_from_utc": valid_from or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    # A JSON string is also a TOML basic string for the printable text the parser accepts.
    text = "[[signers]]\n" + "".join(f"{k} = {json.dumps(v, ensure_ascii=False)}\n" for k, v in values.items())
    registry.parse_signer_registry(text.encode("utf-8"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text.encode("utf-8"))
    source_path.write_bytes(PIN_LINE_RE.sub(f'ROOT_FINGERPRINT = "{fingerprint}"', source).encode("utf-8"))
    return fingerprint


def _filled(value: str) -> bool:
    value = value.strip()
    return bool(value) and not (value.startswith("<") and value.endswith(">"))


def authorization_problems(text: str) -> list[str]:
    """Names of the six fields that are absent, repeated, left as placeholders or malformed."""
    values: dict[str, list[str]] = {}
    scope: list[str] = []
    in_scope = False
    for line in text.splitlines():
        if line.startswith("#"):
            in_scope = line.strip() == SCOPE_HEADING
        elif in_scope:
            scope.append(line.strip().lstrip(">").strip())
        elif line.startswith("- "):
            label, colon, value = line[2:].partition(":")
            if colon:
                values.setdefault(label.strip(), []).append(value.strip())
    problems = [f for f in AUTHORIZATION_FIELDS if len(values.get(f, [])) != 1 or not _filled(values[f][0])]
    if "Date" not in problems:
        try:
            if date.fromisoformat(values["Date"][0]).isoformat() != values["Date"][0]:
                problems.append("Date")
        except ValueError:
            problems.append("Date")
    if "Evidence SHA-256" not in problems and not re.fullmatch(r"[0-9a-f]{64}", values["Evidence SHA-256"][0]):
        problems.append("Evidence SHA-256")
    if not any(_filled(line) for line in scope):
        problems.append("Scope")
    return problems


def self_check(repo_root: Path) -> str:
    """Check the root commit at HEAD; return the pinned fingerprint."""
    env = registry._isolated_env()

    def git(*args: str) -> str:
        result = registry._git(repo_root, list(args), env)
        if result.returncode != 0:
            raise Refusal("signer_history_unreadable", result.stderr.decode("utf-8", errors="replace").strip())
        return result.stdout.decode("utf-8", errors="replace")

    head = git("rev-parse", "--verify", "HEAD^{commit}").strip()
    pin = _pin_of(git("cat-file", "blob", f"{head}:{PIN_SOURCE_PATH}"))
    if not pin:
        raise Refusal("signer_root_not_pinned", f"{PIN_SOURCE_PATH} at HEAD pins no key")
    if pin != registry.ROOT_FINGERPRINT:
        raise Refusal("root_pin_not_committed", "the running signer_registry.py pins a different key than HEAD does")

    signers = registry.load_signer_registry(repo_root, head)
    pinned = [signer for signer in signers if signer.fingerprint == pin]
    if not pinned or registry._run_verification(repo_root, ["verify-commit", head], pinned).returncode != 0:
        raise Refusal(
            "head_not_signed_by_pinned_key",
            "HEAD is not signed by the pinned key at a time inside its validity window",
        )

    if len(git("rev-list", "--parents", "-n", "1", head).split()) != 2:
        raise Refusal("root_commit_wrong_files", "HEAD must be an ordinary commit with one parent")
    changed = sorted(filter(None, git("diff-tree", "-r", "--no-renames", "--no-commit-id", "--name-only", "-z", head).split("\0")))
    if changed != ROOT_COMMIT_PATHS:
        raise Refusal("root_commit_wrong_files", f"HEAD must change exactly {ROOT_COMMIT_PATHS}, it changes {changed}")

    listing = git("ls-tree", "--full-tree", head, "--", AUTHORIZATION_PATH)
    if not listing.startswith("100"):
        raise Refusal("authorization_incomplete", f"{AUTHORIZATION_PATH} is not a regular file at HEAD")
    problems = authorization_problems(git("cat-file", "blob", f"{head}:{AUTHORIZATION_PATH}"))
    if problems:
        raise Refusal("authorization_incomplete", f"{AUTHORIZATION_PATH}: not filled in: {', '.join(problems)}")

    redo = "then repeat the commit of step 6 with --amend"
    _refuse_placeholder(git("cat-file", "blob", f"{head}:{AUTHORIZATION_PATH}"), AUTHORIZATION_PATH, f"git add it, {redo}")
    for signer in signers:
        _refuse_placeholder(signer.name, f"the name in {registry.SIGNERS_PATH}", "starting again from step 4")
    identity = git("log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce", head).rstrip("\n").split("\0")
    for where, value in zip(("author name", "author email", "committer name", "committer email"), identity):
        _refuse_placeholder(value, f"the commit's {where}", f"{redo} --reset-author")

    registry.verify_commit(repo_root, head, head)
    return pin


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write and check the signer root (public key only).")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    commands = parser.add_subparsers(dest="command", required=True)
    writer = commands.add_parser("write", help="write governance/signers.toml and set ROOT_FINGERPRINT")
    writer.add_argument("--public-key", type=Path, required=True, help="the .pub file; never the private key")
    writer.add_argument("--name", required=True, help="the signer's name as recorded in the registry")
    writer.add_argument("--valid-from", help="UTC 'YYYY-MM-DDTHH:MM:SSZ' (default: now)")
    commands.add_parser("self-check", help="check the signed root commit at HEAD")
    args = parser.parse_args(argv)
    try:
        if args.command == "write":
            fingerprint = write(args.repo_root.resolve(), args.public_key, args.name, args.valid_from)
            print(f"wrote {registry.SIGNERS_PATH} and pinned {fingerprint}")
        else:
            fingerprint = self_check(args.repo_root.resolve())
            print(f"self-check passed; pinned key fingerprint: {fingerprint}")
    except (Refusal, OSError, UnicodeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
