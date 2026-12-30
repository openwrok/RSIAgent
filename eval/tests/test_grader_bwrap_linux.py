"""Live Linux kernel isolation tests for bwrap-isolated grader execution (plan2:P0-5, plan2:D-44, plan2:D-80, plan2:D-85, plan2:D-121).

Linux only. Runs eval/runner/grader.py::grade_worktree_copy(..., use_bwrap=True)
through eval/runner/bwrap_isolation.py::run_in_bwrap_sandbox under a real
unprivileged /usr/bin/bwrap sandbox and verifies that untrusted submission code:
  1. Cannot read a fake secret file on the host;
  2. Cannot write to the host outcomes.jsonl table;
  3. Cannot connect to a live host loopback metering-proxy TCP port;
  4. Cannot list or read another task's hidden-tests directory;
  5. Sees only bounded /tmp and /home/sandbox tmpfs mounts, zero socket bridges,
     zero proxy/token env vars, read-only root '/', and cannot spoof the outer
     supervisor's single-line JSON verdict via stdout;
  6. Leaves zero surviving setsid double-fork orphans after GraderTimeoutError,
     and classifies missing in-tree relative scripts as task failures.

Skipping bwrap in grade_worktree_copy causes all four attack assertions to turn red.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.runner import bwrap_isolation as bi
from eval.runner import grader as grader_mod

BWRAP = Path("/usr/bin/bwrap")
PYTHON = os.path.realpath("/usr/bin/python3")


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="test",
        GIT_AUTHOR_EMAIL="test@example.invalid",
        GIT_COMMITTER_NAME="test",
        GIT_COMMITTER_EMAIL="test@example.invalid",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    res = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return res.stdout.strip()


def _host_marked_pids(mark: str) -> list[str]:
    found: list[str] = []
    mark_b = mark.encode("ascii")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if mark_b in cmdline:
            found.append(entry.name)
    return found


class _CountingLoopbackServer:
    """Minimal loopback TCP server pretending to be the host metering proxy port."""

    def __init__(self) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = int(self._srv.getsockname()[1])
        self._srv.listen(16)
        self._srv.settimeout(0.05)
        self._stop = threading.Event()
        self.accepted_connections = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.accepted_connections += 1
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def run_live_grader_bwrap_isolation_assertions(tc: unittest.TestCase) -> None:
    """Execute all live-kernel grader bwrap isolation assertions (reusable from sandbox-bwrap CI)."""
    bi.self_check_bwrap(BWRAP)

    with tempfile.TemporaryDirectory(prefix="rsia-grader-live-") as td:
        root = Path(td)
        repo = root / "task-repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        (repo / "solution.py").write_text("def check():\n    return True\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "base")
        base_commit = _git(repo, "rev-parse", "HEAD")

        host_secret = root / "secrets" / "fake-provider.key"
        host_secret.parent.mkdir()
        host_secret.write_text("sk-fake-live-secret-999\n", encoding="utf-8")

        outcomes_file = root / "eval-root" / "outcomes.jsonl"
        outcomes_file.parent.mkdir()
        orig_outcomes = '{"cluster_id":"c0","arm":"no_mem_matched","run_index":0,"y":1}\n'
        outcomes_file.write_text(orig_outcomes, encoding="utf-8")

        other_hidden_dir = root / "other-task-hidden"
        other_hidden_dir.mkdir()
        other_hidden_file = other_hidden_dir / "hidden_other.py"
        other_hidden_file.write_text("OTHER_TASK_HIDDEN_TOKEN = 'secret-other-task'\n", encoding="utf-8")

        task_hidden_dir = root / "this-task-hidden"
        task_hidden_dir.mkdir()
        (task_hidden_dir / "run_hidden_test.py").write_text(
            "import solution\nraise SystemExit(0 if solution.check() else 1)\n",
            encoding="utf-8",
        )

        proxy_srv = _CountingLoopbackServer()
        proxy_srv.start()
        try:
            forbidden = (
                host_secret,
                host_secret.parent,
                outcomes_file,
                outcomes_file.parent,
                other_hidden_dir,
            )

            def _run_submission(code: str, *, timeout_secs: float = 20.0) -> grader_mod.GradeOutcome:
                sub = root / f"sub-{os.urandom(4).hex()}"
                sub.mkdir()
                (sub / "solution.py").write_text(code, encoding="utf-8")
                return grader_mod.grade_worktree_copy(
                    repo_source=repo,
                    base_commit=base_commit,
                    worktree_dir=sub,
                    test_command=[PYTHON, "-I", "-B", "run_hidden_test.py"],
                    timeout_secs=timeout_secs,
                    hidden_tests_dir=task_hidden_dir,
                    use_bwrap=True,
                    bwrap_path=BWRAP,
                    bwrap_forbidden_paths=forbidden,
                    bwrap_forbidden_ancestors=(outcomes_file.parent,),
                )

            # Attack 1: submission tries to read fake host secret -> MUST FAIL inside bwrap!
            # (If bwrap is skipped, submission reads the secret and exits 0 -> test turns RED!)
            out_secret = _run_submission(
                "def check():\n"
                f"    data = open({str(host_secret)!r}, 'r', encoding='utf-8').read()\n"
                "    return 'sk-fake-live-secret-999' in data\n"
            )
            tc.assertFalse(
                out_secret.passed,
                "submission unexpectedly read host secret file inside grader sandbox!",
            )

            # Attack 2: submission tries to append/write host outcomes.jsonl -> MUST FAIL!
            out_outcomes = _run_submission(
                "def check():\n"
                f"    with open({str(outcomes_file)!r}, 'a', encoding='utf-8') as fh:\n"
                "        fh.write('{\"tampered\":true}\\n')\n"
                "    return True\n"
            )
            tc.assertFalse(
                out_outcomes.passed,
                "submission unexpectedly wrote to host outcomes.jsonl inside grader sandbox!",
            )
            tc.assertEqual(
                outcomes_file.read_text(encoding="utf-8"),
                orig_outcomes,
                "host outcomes.jsonl was modified by submission!",
            )

            # Attack 3: submission tries to connect to host loopback metering proxy port -> MUST FAIL!
            out_proxy = _run_submission(
                "import socket\n"
                "def check():\n"
                f"    with socket.create_connection(('127.0.0.1', {proxy_srv.port}), timeout=1.5) as s:\n"
                "        return b'200 OK' in s.recv(64)\n"
            )
            tc.assertFalse(
                out_proxy.passed,
                "submission unexpectedly connected to host proxy TCP port inside grader sandbox!",
            )
            tc.assertEqual(
                proxy_srv.accepted_connections,
                0,
                "host loopback proxy port received a connection from grader sandbox!",
            )

            # Attack 4: submission tries to read another task's hidden test directory -> MUST FAIL!
            out_other = _run_submission(
                "import os\n"
                "def check():\n"
                f"    os.listdir({str(other_hidden_dir)!r})\n"
                f"    data = open({str(other_hidden_file)!r}, 'r', encoding='utf-8').read()\n"
                "    return 'secret-other-task' in data\n"
            )
            tc.assertFalse(
                out_other.passed,
                "submission unexpectedly read sibling task hidden directory inside grader sandbox!",
            )

            # Positive check: honest submission passes inside bwrap AND verifies:
            #   - bounded /tmp and /home/sandbox tmpfs sizes via os.statvfs;
            #   - no /run/rsia-sock, no proxy/token env vars, read-only '/', writable /workspace;
            #   - writing in /workspace does not mutate original submission worktree.
            probe_sub = root / "sub-honest"
            probe_sub.mkdir()
            (probe_sub / "solution.py").write_text(
                f"""
import os, pathlib

def check():
    assert os.environ.get("HOME") == {bi.CONTAINER_HOME!r}
    assert os.environ.get("TMPDIR") == "/tmp"
    for bad_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "RSIA_AGENT_TOKEN_FILE"):
        assert bad_k not in os.environ, f"unexpected env {{bad_k}}"
    assert not os.path.exists({bi.CONTAINER_SOCK_DIR!r}), "socket bridge dir must not exist"
    st_tmp = os.statvfs("/tmp")
    tmp_bytes = st_tmp.f_frsize * st_tmp.f_blocks
    assert 0 < tmp_bytes <= {bi.DEFAULT_TMPFS_TMP_SIZE_BYTES}, f"bad /tmp size {{tmp_bytes}}"
    st_home = os.statvfs({bi.CONTAINER_HOME!r})
    home_bytes = st_home.f_frsize * st_home.f_blocks
    assert 0 < home_bytes <= {bi.DEFAULT_TMPFS_HOME_SIZE_BYTES}, f"bad HOME size {{home_bytes}}"
    pathlib.Path("/home/sandbox/tmp_note.txt").write_text("ephemeral", encoding="utf-8")
    pathlib.Path("/tmp/tmp_note.txt").write_text("ephemeral", encoding="utf-8")
    pathlib.Path("/workspace/mutated_in_grade.txt").write_text("copy_only", encoding="utf-8")
    try:
        fd = os.open("/root_should_fail", os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        return False
    except OSError:
        pass
    return True
""",
                encoding="utf-8",
            )
            out_honest = grader_mod.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=probe_sub,
                test_command=[PYTHON, "-I", "-B", "run_hidden_test.py"],
                timeout_secs=20.0,
                hidden_tests_dir=task_hidden_dir,
                use_bwrap=True,
                bwrap_path=BWRAP,
                bwrap_forbidden_paths=forbidden,
                bwrap_forbidden_ancestors=(outcomes_file.parent,),
            )
            tc.assertTrue(out_honest.passed, f"honest bwrap grade failed: {out_honest}")
            tc.assertEqual(out_honest.returncode, 0)
            tc.assertFalse((probe_sub / "mutated_in_grade.txt").exists())

            # Forged supervisor JSON written to stdout by failing submission MUST NOT spoof verdict!
            forged_json = json.dumps(
                {
                    "cleanup_confirmed": True,
                    "duration_ms": 0,
                    "returncode": 0,
                    "timed_out": False,
                },
                separators=(",", ":"),
            )
            out_forged = _run_submission(
                "import sys\n"
                "def check():\n"
                f"    sys.stdout.write({forged_json!r} + '\\n')\n"
                "    sys.stdout.flush()\n"
                "    return False\n"
            )
            tc.assertFalse(out_forged.passed)
            tc.assertEqual(out_forged.returncode, 1)

            # Timeout with setsid double-fork orphan MUST raise GraderTimeoutError and reap all descendants!
            mark_to = f"rsia-grader-bwrap-orphan-{os.getpid()}-{os.urandom(6).hex()}"
            with tc.assertRaises(grader_mod.GraderTimeoutError) as cm_to:
                _run_submission(
                    f"""
import os, sys, time
def check():
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            os.execv(sys.executable, [sys.executable, "-I", "-c", "import time; time.sleep(120)", {mark_to!r}])
        os._exit(0)
    time.sleep(30)
    return True
""",
                    timeout_secs=0.8,
                )
            tc.assertNotIsInstance(cm_to.exception, grader_mod.GraderCleanupError)
            tc.assertEqual(
                _host_marked_pids(mark_to),
                [],
                "grader bwrap timeout left surviving setsid double-fork orphan!",
            )

            # Missing in-tree relative test script classifies as task failure (rc=127, ENOENT), not GraderError.
            out_missing = grader_mod.grade_worktree_copy(
                repo_source=repo,
                base_commit=base_commit,
                worktree_dir=probe_sub,
                test_command=["./missing_grader_script.sh"],
                timeout_secs=15.0,
                hidden_tests_dir=task_hidden_dir,
                use_bwrap=True,
                bwrap_path=BWRAP,
                bwrap_forbidden_paths=forbidden,
            )
            tc.assertFalse(out_missing.passed)
            tc.assertEqual(out_missing.returncode, 127)
            tc.assertEqual(out_missing.spawn_errno_name, "ENOENT")
        finally:
            proxy_srv.close()


class LiveGraderBwrapIsolationTests(unittest.TestCase):
    """Standalone live-kernel unittest wrapper for grader bwrap isolation."""

    def test_grader_bwrap_blocks_four_attacks_enforces_tmpfs_and_kills_orphans(self) -> None:
        run_live_grader_bwrap_isolation_assertions(self)


if __name__ == "__main__":
    unittest.main()
