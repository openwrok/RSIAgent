#!/usr/bin/env python3
"""Make the phase-one release fixture from the pinned kernel tag (plan2:A1-16, plan2:MT-22, plan2:D-124).

Run as root: generate.py --out NEW_DIR [--candidates N]. See README.md beside this file.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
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

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
GENERATOR = HERE / "release_fixture_gen.rs"
APPROVALS = HERE.parents[1] / "scripts" / "owner_approval.py"
TARGET_NAME = "release_fixture_gen"
# Cargo reads .cargo/config.toml of every directory above the build, and it runs as root.
BUILD_PARENT = Path("/var/lib")
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
# The authority sockets live under the output directory; a socket path is limited to about 107 bytes.
MAX_OUTPUT_PATH = 80
DIGEST_METHOD = (
    "SHA-256 over one line '<file SHA-256>  <relative path>\\n' for each file under data/, "
    "sorted by relative path"
)
NOTES = [
    "Measured limit of the tagged kernel: in one profile, a first release evaluated with a v1 provider "
    "followed by a second with a v3 provider is refused at the second activation. "
    "Every release here uses v3.",
    "Measured limit of the tagged kernel: with the first release as parent, the ticket for the second "
    "candidate is refused. Every candidate here takes the empty root as parent.",
    "The host surface is the one `rsia serve` registers at start; the generator registers none.",
]


class Refused(Exception):
    pass


stopped = 0  # the first stop signal received
holding = 0


def on_stop_signal(number: int, _frame: object) -> None:
    global stopped
    if stopped:
        return  # a second one must not break the clean-up the first started
    stopped = number
    if not holding:
        sys.exit(128 + number)


@contextlib.contextmanager
def held():
    """Steps a stop signal must not interrupt; one that arrives meanwhile is acted on after."""
    global holding
    before = stopped
    holding += 1
    try:
        yield
    finally:
        holding -= 1
        if not holding and stopped and not before:
            sys.exit(128 + stopped)


def handle_stop_signals() -> None:
    for number in STOP_SIGNALS:
        if signal.getsignal(number) != signal.SIG_IGN:  # nohup stays nohup
            signal.signal(number, on_stop_signal)


def require_root(euid: int) -> None:
    if euid != 0:
        raise Refused("must run as root: the authority processes need distinct real uids")


def check_pins(tag_object: str, commit: str) -> None:
    if (tag_object, commit) != (TAG_OBJECT, COMMIT):
        raise Refused(
            f"tag {TAG} is object {tag_object}, commit {commit}; "
            f"pinned are object {TAG_OBJECT}, commit {COMMIT}"
        )


def checkouts() -> list[Path]:
    """This checkout and every registered worktree of the repository, the main one included."""
    listed = git("worktree", "list", "--porcelain", "-z").split("\0")
    return [REPOSITORY] + [
        Path(line.removeprefix("worktree ")).resolve() for line in listed if line.startswith("worktree ")
    ]


def check_new_directory(path: Path) -> Path:
    path = path.resolve()
    if path.exists():
        raise Refused(f"{path} already exists; give a new directory")
    if not path.parent.is_dir():
        raise Refused(f"{path.parent} does not exist")
    if path.is_relative_to(REPOSITORY):
        raise Refused(f"{path} is inside the checkout; give a directory outside it")
    return path


def check_outside_worktrees(path: Path) -> None:
    for tree in checkouts():
        if path.is_relative_to(tree):
            raise Refused(f"{path} is inside the checkout {tree}; give a directory outside it")


def check_output(out: Path) -> Path:
    out = check_new_directory(out)
    if any(mark in str(out) for mark in "#?%"):
        raise Refused(f"{out} must not contain '#', '?' or '%': it is used in a database URI")
    if len(str(out)) > MAX_OUTPUT_PATH:
        raise Refused(f"{out} is longer than {MAX_OUTPUT_PATH} characters")
    for parent in out.parents:
        if not parent.stat().st_mode & 0o001:
            raise Refused(f"the fixture's uids cannot traverse {parent}")
    check_outside_worktrees(out)
    return out


def lineage(path: Path) -> list[Path]:
    return [path, *path.parents]


def writable_by_others(info: os.stat_result, euid: int) -> bool:
    return info.st_uid not in (0, euid) or bool(info.st_mode & 0o022)


def check_target(target: Path) -> None:
    """What is in the target directory is run as root."""
    for directory in lineage(target.resolve()):
        if directory.exists() and writable_by_others(directory.stat(), os.geteuid()):
            raise Refused(f"another user can write to {directory}, of CARGO_TARGET_DIR; unset it or give another")


def check_build_parent(parent: Path) -> None:
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").resolve()
    for directory in lineage(parent.resolve()):
        if writable_by_others(directory.stat(), os.geteuid()):
            raise Refused(
                f"another user can write to {directory}, above the build tree; "
                "give --build-dir on a path only root can write to"
            )
        config = directory / ".cargo"
        if config.resolve() == cargo_home:
            continue
        for name in ("config", "config.toml"):
            if os.path.lexists(config / name):
                raise Refused(f"{config / name} is a cargo configuration above the build tree")


@contextlib.contextmanager
def build_place(requested: Path | None):
    """A new directory of mode 0700 for the worktree and the build, removed at the end."""
    check_build_parent(requested.parent if requested else BUILD_PARENT)
    place = None
    try:
        with held():
            if requested:
                requested.mkdir(mode=0o700)
                place = requested
            else:
                place = Path(tempfile.mkdtemp(prefix="rsia-fixture-build-", dir=BUILD_PARENT))
        yield place
    finally:
        if place:
            with held():
                shutil.rmtree(place)


def approved_tag() -> dict:
    """The owner's approval of the pinned tag, read now from GitHub; anything else refuses."""
    spec = importlib.util.spec_from_file_location("owner_approval", APPROVALS)
    approvals = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = approvals
    sys.dont_write_bytecode = True  # leave the checkout as it was
    spec.loader.exec_module(approvals)
    try:
        approval = approvals.verify_tag(REPOSITORY, TAG)
    except approvals.ApprovalError as error:
        raise Refused(f"owner approval of {TAG}: {' '.join(str(error).split())}") from error
    check_pins(approval.object_id, approval.commit)
    return {
        "comment_url": approval.url,
        "comment_id": approval.comment_id,
        "object_id": approval.object_id,
        "commit": approval.commit,
        "approved_at": approval.effective_at,
        "checked_at": utc_now(),
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def data_digest(data: Path) -> str:
    files = sorted((p.relative_to(data).as_posix(), p) for p in data.rglob("*") if p.is_file())
    listing = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {name}\n" for name, p in files)
    return hashlib.sha256(listing.encode()).hexdigest()


def build_manifest(
    facts: dict, approval: dict, generator_sha256: str, digest: dict, generated_at: str, seconds: int
) -> dict:
    return {
        "tag": TAG,
        "tag_object": TAG_OBJECT,
        "commit": COMMIT,
        "approval": approval,
        "generator_sha256": generator_sha256,
        "data_directory_digest": digest,
        "generated_at": generated_at,
        "duration_seconds": seconds,
        "notes": NOTES,
        **facts,
    }


def run(command: list[str], **options: object) -> None:
    """A child in its own process group, so that whatever it leaves running is ended with it."""
    child = None
    try:
        with held():
            child = subprocess.Popen(command, start_new_session=True, **options)
        code = child.wait()
    finally:
        if child:
            with held():
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait()
    if code != 0:
        raise Refused(f"{' '.join(command[:2])} failed with exit code {code}")


def git_environment() -> dict:
    return {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}


def git(*args: str) -> str:
    # Its own session: a signal to the terminal's group does not reach it during clean-up.
    done = subprocess.run(
        ["git", "-C", str(REPOSITORY), *args],
        capture_output=True, text=True, env=git_environment(), start_new_session=True,
    )
    if done.returncode != 0:
        raise Refused(f"git {args[0]} failed: {' '.join(done.stderr.split())}")
    return done.stdout.strip()


def generate(out: Path, candidates: int, build_dir: Path | None = None) -> None:
    started = time.monotonic()
    if os.environ.get("CARGO_TARGET_DIR"):
        check_target(Path(os.environ["CARGO_TARGET_DIR"]))
    approval = approved_tag()
    with build_place(build_dir) as place:
        tree = place / "tree"
        target = Path(os.environ.get("CARGO_TARGET_DIR") or place / "target").resolve()
        environment = {**git_environment(), "CARGO_TARGET_DIR": str(target)}
        try:
            with held():
                git("worktree", "add", "--detach", str(tree), COMMIT)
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
            with held():
                if tree in checkouts():
                    git("worktree", "remove", "--force", str(tree))
    facts = json.loads((out / "facts.json").read_text())
    (out / "facts.json").unlink()
    for name in ("bin", "ws", "sock"):
        shutil.rmtree(out / name)
    manifest = build_manifest(
        facts,
        approval,
        hashlib.sha256(source).hexdigest(),
        {"sha256": data_digest(out / "data"), "method": DIGEST_METHOD},
        utc_now(),
        round(time.monotonic() - started),
    )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {out / 'manifest.json'} and {out / 'data'}")


def main(argv: list[str], euid: int) -> int:
    handle_stop_signals()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="new directory for data/ and manifest.json")
    parser.add_argument("--candidates", type=int, default=20, help="candidates with a report (at least 3)")
    parser.add_argument("--build-dir", type=Path, help="new directory to build in (default: under /var/lib)")
    args = parser.parse_args(argv)
    try:
        require_root(euid)
        if args.candidates < 3:
            raise Refused("--candidates must be at least 3: three of them become releases")
        out = check_output(args.out)
        build_dir = None
        if args.build_dir:
            build_dir = check_new_directory(args.build_dir)
            check_outside_worktrees(build_dir)
            if build_dir == out:
                raise Refused("--build-dir must not be the --out directory")
        generate(out, args.candidates, build_dir)
    except Refused as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.geteuid()))
