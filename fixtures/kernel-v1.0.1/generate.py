#!/usr/bin/env python3
"""Make the phase-one release fixture from the pinned kernel tag (plan2:A1-16, plan2:MT-22, plan2:D-124).

Run as root: generate.py --out NEW_DIR [--candidates N]. See README.md beside this file.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

TAG = "rsia-v1.0.1-kernel"
TAG_OBJECT = "f6f46229e2067334383351199476c664627c2589"
COMMIT = "e96a11bf66333f7a8c9c839571ef38033e375813"
APPROVAL_URL = "https://github.com/openwrok/RSIAgent/pull/27#issuecomment-8111638903"

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
GENERATOR = HERE / "release_fixture_gen.rs"
TARGET_NAME = "release_fixture_gen"
# The authority sockets live under the output directory; a socket path is limited to about 107 bytes.
MAX_OUTPUT_PATH = 80
DIGEST_METHOD = (
    "SHA-256 over one line '<file SHA-256>  <relative path>\\n' for each file under data/, "
    "sorted by relative path"
)
NOTES = [
    "Measured limit of the tagged kernel: in one profile, a first release evaluated with a v1 provider "
    "followed by a second with a v3 provider is refused at the second activation. "
    "Both releases here use v3.",
    "Measured limit of the tagged kernel: with the first release as parent, the ticket for the second "
    "candidate is refused. Every candidate here takes the empty root as parent.",
    "The host surface is the one `rsia serve` registers at start; the generator registers none.",
]


class Refused(Exception):
    pass


def require_root(euid: int) -> None:
    if euid != 0:
        raise Refused("must run as root: the authority processes need distinct real uids")


def check_pins(tag_object: str, commit: str) -> None:
    if (tag_object, commit) != (TAG_OBJECT, COMMIT):
        raise Refused(
            f"tag {TAG} is object {tag_object}, commit {commit}; "
            f"pinned are object {TAG_OBJECT}, commit {COMMIT}"
        )


def check_output(out: Path) -> Path:
    out = out.resolve()
    if out.exists():
        raise Refused(f"{out} already exists; give a new directory")
    if out.is_relative_to(REPOSITORY):
        raise Refused(f"{out} is inside the checkout; give a directory outside it")
    if len(str(out)) > MAX_OUTPUT_PATH:
        raise Refused(f"{out} is longer than {MAX_OUTPUT_PATH} characters")
    for parent in out.parents:
        if not parent.stat().st_mode & 0o001:
            raise Refused(f"the fixture's uids cannot traverse {parent}")
    return out


def data_digest(data: Path) -> str:
    files = sorted((p.relative_to(data).as_posix(), p) for p in data.rglob("*") if p.is_file())
    listing = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {name}\n" for name, p in files)
    return hashlib.sha256(listing.encode()).hexdigest()


def build_manifest(facts: dict, generator_sha256: str, digest: dict, generated_at: str, seconds: int) -> dict:
    return {
        "tag": TAG,
        "tag_object": TAG_OBJECT,
        "commit": COMMIT,
        "approval_reference": APPROVAL_URL,
        "generator_sha256": generator_sha256,
        "data_directory_digest": digest,
        "generated_at": generated_at,
        "duration_seconds": seconds,
        "notes": NOTES,
        **facts,
    }


def run(command: list[str], **options: object) -> None:
    """A child in its own process group, so that whatever it leaves running is ended with it."""
    child = subprocess.Popen(command, start_new_session=True, **options)
    try:
        code = child.wait()
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()
    if code != 0:
        raise Refused(f"{' '.join(command[:2])} failed with exit code {code}")


def git(*args: str) -> str:
    done = subprocess.run(["git", "-C", str(REPOSITORY), *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def generate(out: Path, candidates: int) -> None:
    started = time.monotonic()
    check_pins(git("rev-parse", f"refs/tags/{TAG}"), git("rev-parse", f"refs/tags/{TAG}^{{commit}}"))
    with tempfile.TemporaryDirectory(prefix="rsia-fixture-") as temp:
        tree = Path(temp) / "tree"
        target = Path(os.environ.get("CARGO_TARGET_DIR") or Path(temp) / "target").resolve()
        environment = {**os.environ, "CARGO_TARGET_DIR": str(target)}
        git("worktree", "add", "--detach", str(tree), COMMIT)
        try:
            source = GENERATOR.read_bytes()
            (tree / "crates/evo-engine/tests" / f"{TARGET_NAME}.rs").write_bytes(source)
            run(["cargo", "build", "--locked", "--release", "-p", "rsia"], cwd=tree, env=environment)
            run(
                ["cargo", "test", "--locked", "--release", "-p", "evo-engine", "--test", TARGET_NAME,
                 "--", "--nocapture", "--test-threads=1"],
                cwd=tree,
                env={
                    **environment,
                    "GEN_DIR": str(out),
                    "GEN_CANDIDATES": str(candidates),
                    "RSIA_BIN": str(target / "release/rsia"),
                },
            )
        finally:
            git("worktree", "remove", "--force", str(tree))
    facts = json.loads((out / "facts.json").read_text())
    (out / "facts.json").unlink()
    for name in ("bin", "ws", "sock"):
        shutil.rmtree(out / name)
    manifest = build_manifest(
        facts,
        hashlib.sha256(source).hexdigest(),
        {"sha256": data_digest(out / "data"), "method": DIGEST_METHOD},
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        round(time.monotonic() - started),
    )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {out / 'manifest.json'} and {out / 'data'}")


def main(argv: list[str], euid: int) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="new directory for data/ and manifest.json")
    parser.add_argument("--candidates", type=int, default=20, help="candidates with a report (at least 2)")
    args = parser.parse_args(argv)
    try:
        require_root(euid)
        if args.candidates < 2:
            raise Refused("--candidates must be at least 2: two of them become releases")
        generate(check_output(args.out), args.candidates)
    except Refused as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main(sys.argv[1:], os.geteuid()))
