"""Cross-platform offline unit tests for eval/runner/bwrap_isolation.py.

Verifies binary validation (absolute path, symlink/setuid/writable refusal,
SHA-256 + version recording), symlink-resolved forbidden-mount rejection,
empty-root bwrap argv construction, single canonical self-check command,
actionable Ubuntu 24.04 AppArmor error messages, empty-start env allowlist,
fail-closed non-Linux refusal, and live two-socket Unix-to-TCP bridge forwarding
(hardcoded targets, zero client-chosen destination).

Live Linux inside-sandbox negative tests live in eval/tests/test_sandbox_bwrap.py.
Covers plan2:P0-5, plan2:D-44, plan2:D-85, plan2:D-96, plan2:D-121,
plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import os
from pathlib import Path
import socket
import socketserver
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "eval" / "runner" / "bwrap_isolation.py"


def _load_bwrap() -> Any:
    spec = importlib.util.spec_from_file_location("rsia_bwrap_isolation", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules["rsia_bwrap_isolation"] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    label: str = "srv"

    def do_GET(self) -> None:  # noqa: N802
        payload = f"{self.label}:{self.path}\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return


def _start_echo_http(label: str) -> tuple[socketserver.TCPServer, int, threading.Thread]:
    handler = type(f"Echo_{label}", (_EchoHandler,), {"label": label})

    class _Srv(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _Srv(("127.0.0.1", 0), handler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, port, t


class BwrapBinaryAndSelfCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bi = _load_bwrap()

    def test_validate_bwrap_binary_accepts_clean_regular_and_refuses_setuid_symlink_writable_relative(
        self,
    ) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        fake = root / "bwrap"
        fake.write_text("#!/bin/sh\necho 'bubblewrap 0.9.0'\n", encoding="utf-8")
        os.chmod(fake, 0o755)
        expected_sha = hashlib.sha256(fake.read_bytes()).hexdigest()

        path, ver, sha = self.bi.validate_bwrap_binary(fake)
        self.assertEqual(path, fake)
        self.assertEqual(ver, "bubblewrap 0.9.0")
        self.assertEqual(sha, expected_sha)

        # Relative path refused.
        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "absolute"):
            self.bi.validate_bwrap_binary(Path("bwrap"))

        # Symlink refused.
        link = root / "bwrap-link"
        link.symlink_to(fake)
        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "symlink"):
            self.bi.validate_bwrap_binary(link)

        # Group-writable refused.
        writable = root / "bwrap-w"
        writable.write_bytes(fake.read_bytes())
        os.chmod(writable, 0o775)
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.validate_bwrap_binary(writable)

        # Setuid and setgid bits refused (simulated via lstat/fstat so test needs no root).
        real_st = os.lstat(fake)
        for bit, label in ((stat.S_ISUID, "setuid"), (stat.S_ISGID, "setgid")):
            bad_st = os.stat_result((real_st.st_mode | bit,) + tuple(real_st[1:]))
            with mock.patch.object(self.bi.os, "lstat", return_value=bad_st):
                with self.assertRaisesRegex(self.bi.BwrapIsolationError, label):
                    self.bi.validate_bwrap_binary(fake)

        # Missing binary refused with install hint.
        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "bubblewrap"):
            self.bi.validate_bwrap_binary(root / "missing-bwrap")

    def test_self_check_apparmor_error_includes_actionable_profile_and_never_downgrades(
        self,
    ) -> None:
        msg = self.bi.format_self_check_failure(
            bwrap_path=Path("/usr/bin/bwrap"),
            returncode=1,
            stderr_text="bwrap: setting up uid map: Permission denied\n",
            apparmor_restrict_flag="1",
        )
        self.assertIn("/etc/apparmor.d/bwrap", msg)
        self.assertIn("apparmor_parser -r /etc/apparmor.d/bwrap", msg)
        self.assertIn("userns,", msg)
        self.assertIn("eval/runner/README.md", msg)

        # Single canonical self-check argv includes every required namespace/cap/env/mask flag.
        sc_argv = self.bi.build_self_check_argv(Path("/usr/bin/bwrap"))
        for flag in (
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--hostname",
            "--disable-userns",
            "--new-session",
            "--die-with-parent",
            "--cap-drop",
            "--clearenv",
            "--proc",
            "/proc/keys",
            "/proc/key-users",
            "--dev",
            "--tmpfs",
        ):
            self.assertIn(flag, sc_argv)
        self.assertEqual(sc_argv[sc_argv.index("--hostname") + 1], self.bi.SANDBOX_HOSTNAME)
        # /proc/keys and /proc/key-users masks MUST come after --proc /proc.
        proc_idx = sc_argv.index("--proc")
        self.assertGreater(sc_argv.index("/proc/keys"), proc_idx)
        self.assertGreater(sc_argv.index("/proc/key-users"), proc_idx)
        # Never bind-mounts root '/'.
        for i in range(len(sc_argv) - 2):
            if sc_argv[i] in ("--ro-bind", "--bind"):
                self.assertNotEqual(sc_argv[i + 1], "/")

        # Non-Linux fails closed (never downgrades).
        with mock.patch.object(self.bi.sys, "platform", "darwin"):
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "offline unit tests only"):
                self.bi.self_check_bwrap(Path("/usr/bin/bwrap"))

        # Base bwrap args expose ONLY minimal empty-root mounts (no /etc, no /).
        base_argv = self.bi.build_base_bwrap_args(Path("/usr/bin/bwrap"))
        self.assertNotIn("/etc/ld.so.cache", base_argv)
        self.assertEqual(sc_argv[: len(base_argv)], base_argv)

        # Seccomp BPF filter builds exact 13-instruction program for x86_64 & aarch64:
        #   - foreign arch -> SECCOMP_RET_KILL_PROCESS (0x80000000)
        #   - x32 (>= 0x40000000), add_key, request_key, keyctl, io_uring_setup (425) -> EPERM (0x00050001)
        #   - clone3 (435) -> ENOSYS (0x00050026) so modern glibc pthread_create falls back to clone
        #   - normal syscalls (read, write, getpid, clone) -> ALLOW (0x7FFF0000)
        # and refuses unsupported architectures fail-closed.
        import struct as _struct

        def _eval_bpf(program_bytes: bytes, *, arch_val: int, nr_val: int) -> int:
            insns = [
                _struct.unpack_from("=HBBI", program_bytes, i * 8)
                for i in range(len(program_bytes) // 8)
            ]
            pc = 0
            acc = 0
            while True:
                code, jt, jf, k = insns[pc]
                if code == 0x20:  # LD W [k]
                    if k == 4:
                        acc = arch_val
                    elif k == 0:
                        acc = nr_val
                    else:
                        raise AssertionError(f"unexpected seccomp_data offset {k}")
                    pc += 1
                elif code == 0x15:  # JEQ
                    pc += 1 + (jt if acc == k else jf)
                elif code == 0x35:  # JGE
                    pc += 1 + (jt if acc >= k else jf)
                elif code == 0x06:  # RET K
                    return k
                else:
                    raise AssertionError(f"unexpected BPF opcode {code:#x}")

        for arch_name, (arch_id, add_nr, req_nr, ctl_nr) in (
            ("x86_64", (0xC000003E, 248, 249, 250)),
            ("aarch64", (0xC00000B7, 217, 218, 219)),
        ):
            self.assertEqual(self.bi.key_syscalls(arch_name), (arch_id, add_nr, req_nr, ctl_nr))
            bpf = self.bi.key_filter(arch_name)
            self.assertEqual(len(bpf), 13 * _struct.calcsize("=HBBI"))
            # Foreign architecture (e.g., i386 0x40000003) killed.
            self.assertEqual(_eval_bpf(bpf, arch_val=0x40000003, nr_val=20), 0x80000000)
            # x32 syscall, keyring syscalls, and io_uring_setup (425) -> EPERM (0x00050001).
            for blocked_nr in (0x40000000 + 39, add_nr, req_nr, ctl_nr, 425):
                self.assertEqual(
                    _eval_bpf(bpf, arch_val=arch_id, nr_val=blocked_nr),
                    0x00050001,
                    f"expected EPERM for syscall {blocked_nr} on {arch_name}",
                )
            # clone3 (435) -> ENOSYS (0x00050026, Linux ENOSYS=38), NOT EPERM!
            self.assertEqual(
                _eval_bpf(bpf, arch_val=arch_id, nr_val=435),
                0x00050026,
                f"expected ENOSYS for clone3 (435) on {arch_name}",
            )
            # Normal syscalls (read, write, getpid, clone) -> ALLOW (0x7FFF0000).
            for allowed_nr in (0, 1, 39, 56, 220):
                self.assertEqual(
                    _eval_bpf(bpf, arch_val=arch_id, nr_val=allowed_nr),
                    0x7FFF0000,
                    f"expected ALLOW for syscall {allowed_nr} on {arch_name}",
                )
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.key_filter("riscv64")

    def test_resolve_sandbox_executable_and_supervisor_cleanup_error_protocol(self) -> None:
        import json as _json

        # 1) Host symlink routed through an /etc-like dir resolves to the real target under real dir,
        #    while container-local paths (/workspace/...) and bare names stay unchanged.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        real_usr = root / "usr_bin"
        fake_etc = root / "etc_alt"
        real_usr.mkdir()
        fake_etc.mkdir()
        real_py = real_usr / "python3.12"
        real_py.write_text("#!/bin/sh\n", encoding="utf-8")
        etc_link = fake_etc / "python3"
        etc_link.symlink_to(real_py)
        usr_link = real_usr / "python3"
        usr_link.symlink_to(etc_link)

        self.assertEqual(
            self.bi.resolve_sandbox_executable(usr_link),
            os.path.realpath(real_py),
        )
        self.assertEqual(
            self.bi.resolve_sandbox_executable("/workspace/bin/tool"),
            "/workspace/bin/tool",
        )
        self.assertEqual(self.bi.resolve_sandbox_executable("python3"), "python3")

        # 2) Supervisor result parser enforces exit 0, single line, exact keys/types, cleanup_confirmed=True!
        valid_line = _json.dumps(
            {"timed_out": False, "returncode": 0, "duration_ms": 5, "cleanup_confirmed": True}
        ).encode("utf-8") + b"\n"
        parsed = self.bi._parse_supervisor_result(0, valid_line)
        self.assertEqual(parsed["returncode"], 0)

        bad_cases = [
            ("cleanup_unconfirmed", 0, _json.dumps({"timed_out": False, "returncode": 0, "duration_ms": 5, "cleanup_confirmed": False}).encode() + b"\n"),
            ("nonzero_rc", 1, valid_line),
            ("killed_rc", -9, valid_line),
            ("two_lines", 0, valid_line + valid_line),
            ("missing_key", 0, _json.dumps({"timed_out": False, "returncode": 0, "duration_ms": 5}).encode() + b"\n"),
            ("extra_key", 0, _json.dumps({"timed_out": False, "returncode": 0, "duration_ms": 5, "cleanup_confirmed": True, "x": 1}).encode() + b"\n"),
            ("bad_type", 0, _json.dumps({"timed_out": 0, "returncode": 0, "duration_ms": 5, "cleanup_confirmed": 1}).encode() + b"\n"),
            ("empty", 0, b""),
        ]
        for label, rc, out_b in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(self.bi.BwrapCleanupError):
                    self.bi._parse_supervisor_result(rc, out_b)

        # 3) build_bwrap_argv resolves command_argv[0] and launches PID-1 bridge with -I -B -c!
        wt = root / "wt"
        hm = root / "hm"
        sk = root / "sk"
        for d in (wt, hm, sk):
            d.mkdir()
        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=wt,
            home_dir=hm,
            proxy_port=18080,
            arm_port=19090,
            bwrap_path=Path("/usr/bin/bwrap"),
        )
        env = self.bi.validate_sandbox_env(proxy_port=18080, arm_port=19090)
        b_argv = self.bi.build_bwrap_argv(
            config=cfg,
            command_argv=[str(usr_link), "-c", "pass"],
            resolved_worktree=wt,
            resolved_home=hm,
            resolved_sock_dir=sk,
            resolved_ro_binds=(),
            sandbox_env=env,
            python_exe=usr_link,
        )
        sep_idx = b_argv.index("--")
        self.assertEqual(b_argv[sep_idx - 2 : sep_idx], ["--remount-ro", "/"])
        self.assertLess(b_argv.index(self.bi.CONTAINER_WORKSPACE), sep_idx - 2)
        self.assertLess(b_argv.index(self.bi.CONTAINER_HOME), sep_idx - 2)
        self.assertEqual(b_argv[sep_idx + 1], os.path.realpath(real_py))
        self.assertEqual(b_argv[sep_idx + 2 : sep_idx + 5], ["-I", "-B", "-c"])
        bridge_cfg = _json.loads(b_argv[sep_idx + 6])
        self.assertEqual(bridge_cfg["argv"][0], os.path.realpath(real_py))

        sc_argv = self.bi.build_self_check_argv(Path("/usr/bin/bwrap"))
        sc_sep = sc_argv.index("--")
        self.assertEqual(sc_argv[sc_sep - 2 : sc_sep], ["--remount-ro", "/"])

        # 4) _detect_python_runtime_ro_binds returns () when python_exe resolves under /usr
        #    even when sys.base_prefix is outside /usr.
        with mock.patch.object(self.bi.sys, "base_prefix", str(root)):
            self.assertEqual(
                self.bi._detect_python_runtime_ro_binds(Path("/usr/bin/python3"), include_host_base_prefix=True),
                (),
            )

        # 5) Supervisor spawns bwrap with empty env={}, raises BwrapCleanupError (NOT BwrapTimeoutError!)
        #    on outer TimeoutExpired (calling os.killpg) and on cleanup_confirmed=False even when timed_out=True,
        #    and raises BwrapIsolationError on spawn_error.
        captured_specs: list[dict[str, Any]] = []

        class _FakeProcTimeout:
            pid = 424242
            returncode = -9

            def __enter__(self) -> _FakeProcTimeout:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def communicate(self, input: bytes, timeout: float | None = None) -> tuple[bytes, None]:
                captured_specs.append(_json.loads(input.decode("utf-8")))
                raise self.bi_mod.subprocess.TimeoutExpired(cmd=["python"], timeout=timeout or 1.0)

            def kill(self) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                return -9

        _FakeProcTimeout.bi_mod = self.bi
        import base64 as _base64

        x86_bpf = self.bi.key_filter("x86_64")
        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi, "key_filter", return_value=x86_bpf),
            mock.patch.object(self.bi.subprocess, "Popen", return_value=_FakeProcTimeout()),
            mock.patch.object(self.bi.os, "killpg") as mock_killpg,
        ):
            with self.assertRaises(self.bi.BwrapCleanupError) as ctx:
                self.bi.run_raw_bwrap_supervised(["/usr/bin/bwrap", "--", "/usr/bin/true"], timeout_secs=1.0)
            self.assertNotIsInstance(ctx.exception, self.bi.BwrapTimeoutError)
            mock_killpg.assert_called_once()
        self.assertEqual(captured_specs[-1]["env"], {})
        self.assertEqual(_base64.b64decode(captured_specs[-1]["seccomp_bpf_b64"]), x86_bpf)

        # Missing '--' separator or empty seccomp_bpf fails closed BEFORE spawning supervisor.
        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi.subprocess, "Popen") as mock_popen_never,
        ):
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "separator"):
                self.bi.run_raw_bwrap_supervised(["/usr/bin/bwrap", "/usr/bin/true"], seccomp_bpf=x86_bpf)
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "seccomp_bpf"):
                self.bi.run_raw_bwrap_supervised(["/usr/bin/bwrap", "--", "/usr/bin/true"], seccomp_bpf=b"")
            mock_popen_never.assert_not_called()

        class _FakeProcUnconfirmed:
            pid = 424243
            returncode = 0

            def __enter__(self) -> _FakeProcUnconfirmed:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def communicate(self, input: bytes, timeout: float | None = None) -> tuple[bytes, None]:
                payload = _json.dumps(
                    {
                        "timed_out": True,
                        "returncode": -1,
                        "duration_ms": 100,
                        "cleanup_confirmed": False,
                    }
                ).encode("utf-8") + b"\n"
                return payload, None

        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi, "key_filter", return_value=x86_bpf),
            mock.patch.object(self.bi.subprocess, "Popen", return_value=_FakeProcUnconfirmed()),
        ):
            with self.assertRaises(self.bi.BwrapCleanupError) as ctx2:
                self.bi.run_raw_bwrap_supervised(["/usr/bin/bwrap", "--", "/usr/bin/true"], timeout_secs=1.0)
            self.assertNotIsInstance(ctx2.exception, self.bi.BwrapTimeoutError)

        # spawn_error raises BwrapIsolationError (not BwrapCleanupError).
        spawn_err_line = _json.dumps(
            {
                "timed_out": False,
                "returncode": -1,
                "duration_ms": 1,
                "cleanup_confirmed": False,
                "spawn_error": "No such file or directory",
            }
        ).encode("utf-8") + b"\n"
        with self.assertRaises(self.bi.BwrapIsolationError) as ctx3:
            self.bi._parse_supervisor_result(0, spawn_err_line)
        self.assertNotIsInstance(ctx3.exception, self.bi.BwrapCleanupError)

        # 6) run_in_bwrap_sandbox propagates BwrapCleanupError and still unlinks bridge sockets.
        opt_py_bin = root / "opt_py" / "bin"
        opt_py_bin.mkdir(parents=True)
        opt_py = opt_py_bin / "python3.12"
        opt_py.write_text("#!/bin/sh\n", encoding="utf-8")
        fake_rec = self.bi.BwrapEnvironmentRecord(
            schema=self.bi.BWRAP_ENV_RECORD_SCHEMA,
            bwrap_path="/usr/bin/bwrap",
            bwrap_version="bubblewrap 0.9.0",
            bwrap_sha256="0" * 64,
            platform="linux",
            self_check_ok=True,
        )
        cfg_cleanup = self.bi.BwrapSandboxConfig(
            worktree_dir=wt,
            home_dir=hm,
            proxy_port=18080,
            arm_port=19090,
            sock_dir=sk,
            bwrap_path=Path("/usr/bin/bwrap"),
            python_executable=opt_py,
        )
        with (
            mock.patch.object(self.bi, "self_check_bwrap", return_value=fake_rec),
            mock.patch.object(
                self.bi,
                "run_raw_bwrap_supervised",
                side_effect=self.bi.BwrapCleanupError("unconfirmed"),
            ),
        ):
            with self.assertRaises(self.bi.BwrapCleanupError):
                self.bi.run_in_bwrap_sandbox(cfg_cleanup, [str(opt_py), "-c", "pass"])
        self.assertEqual(list(sk.iterdir()), [])


        # 7) Execute the real _HOST_BWRAP_SUPERVISOR_SCRIPT end-to-end on a local child
        #    (syntax/runtime check of pipe draining, cleanup confirmation, and timeout handling).
        sup_out = root / "sup_stdout.bin"
        sup_err = root / "sup_stderr.bin"
        sup_spec = _json.dumps(
            {
                "argv": [
                    sys.executable,
                    "-I",
                    "-c",
                    "import sys; sys.stdout.write('hello-out'); sys.stderr.write('hello-err')",
                ],
                "env": {},
                "seccomp_bpf_b64": None,
                "stdout_path": str(sup_out),
                "stderr_path": str(sup_err),
                "max_capture_bytes": 1024,
                "timeout_secs": 10.0,
                "cleanup_deadline_secs": 5.0,
            }
        ).encode("utf-8")
        import subprocess as _subprocess

        sup_run = _subprocess.run(
            [sys.executable, "-I", "-B", "-c", self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT],
            input=sup_spec,
            capture_output=True,
            check=False,
            timeout=15.0,
        )
        self.assertEqual(sup_run.returncode, 0, sup_run.stderr.decode("utf-8", errors="replace"))
        sup_parsed = self.bi._parse_supervisor_result(sup_run.returncode, sup_run.stdout)
        self.assertFalse(sup_parsed["timed_out"])
        self.assertEqual(sup_parsed["returncode"], 0)
        self.assertTrue(sup_parsed["cleanup_confirmed"])
        self.assertEqual(sup_out.read_bytes(), b"hello-out")
        self.assertEqual(sup_err.read_bytes(), b"hello-err")

        # Also test timeout path of the real _HOST_BWRAP_SUPERVISOR_SCRIPT.
        sup_spec_to = _json.dumps(
            {
                "argv": [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                "env": {},
                "seccomp_bpf_b64": None,
                "stdout_path": str(sup_out),
                "stderr_path": str(sup_err),
                "max_capture_bytes": 1024,
                "timeout_secs": 0.15,
                "cleanup_deadline_secs": 5.0,
            }
        ).encode("utf-8")
        sup_run_to = _subprocess.run(
            [sys.executable, "-I", "-B", "-c", self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT],
            input=sup_spec_to,
            capture_output=True,
            check=False,
            timeout=15.0,
        )
        self.assertEqual(sup_run_to.returncode, 0, sup_run_to.stderr.decode("utf-8", errors="replace"))
        sup_parsed_to = self.bi._parse_supervisor_result(sup_run_to.returncode, sup_run_to.stdout)
        self.assertTrue(sup_parsed_to["timed_out"])
        self.assertTrue(sup_parsed_to["cleanup_confirmed"])

        # Verify supervisor script wires --seccomp, pass_fds, PIPE stdout/stderr, and PR_SET_CHILD_SUBREAPER.
        sup_src = self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT
        for needle in (
            "prctl(36, 1",
            '"--seccomp"',
            "pass_fds=pass_fds",
            "stdin=subprocess.DEVNULL",
            "stdout=subprocess.PIPE",
            "stderr=subprocess.PIPE",
        ):
            self.assertIn(needle, sup_src)


class BwrapMountEnvAndBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bi = _load_bwrap()

    def test_validate_mount_sources_resolves_symlinks_and_rejects_forbidden_overlaps(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        eval_root = root / "eval-root"
        wt = eval_root / "reg1" / "runs" / "r1" / "worktree"
        hm = eval_root / "reg1" / "runs" / "r1" / "home"
        moved = eval_root / "reg1" / "moved-out" / "r1"
        grader = eval_root / "grader"
        ledger = eval_root / "ledger"
        arm_data = eval_root / "arm-data"
        creds = root / "creds" / "api.key"
        sock_dir = root / "sock"
        tool_bin = root / "bin-ro" / "rsia"

        for d in (wt, hm, moved, grader, ledger, arm_data, creds.parent, sock_dir, tool_bin.parent):
            d.mkdir(parents=True, exist_ok=True)
        creds.write_text("secret\n", encoding="utf-8")
        tool_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        # Clean valid setup passes.
        rw, rh, rs, rro = self.bi.validate_mount_sources(
            worktree_dir=wt,
            home_dir=hm,
            sock_dir=sock_dir,
            ro_bind_paths=(tool_bin,),
            forbidden_paths=(moved, grader, creds, ledger, arm_data),
            forbidden_ancestors=(eval_root,),
        )
        self.assertEqual(rw, Path(os.path.realpath(wt)))
        self.assertEqual(rh, Path(os.path.realpath(hm)))
        self.assertEqual(rs, Path(os.path.realpath(sock_dir)))
        self.assertEqual(rro, (Path(os.path.realpath(tool_bin)),))

        # Symlink in ro_bind_paths (leaf or parent dir!) pointing to forbidden path MUST be rejected!
        sneaky_link = root / "bin-ro" / "innocent-link"
        sneaky_link.symlink_to(creds)
        parent_link = root / "bin-ro" / "moved-alias"
        parent_link.symlink_to(moved)
        (moved / "inner.txt").write_text("secret\n", encoding="utf-8")
        for bad_sym in (sneaky_link, parent_link / "inner.txt"):
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "forbidden"):
                self.bi.validate_mount_sources(
                    worktree_dir=wt,
                    home_dir=hm,
                    sock_dir=sock_dir,
                    ro_bind_paths=(bad_sym,),
                    forbidden_paths=(moved, grader, creds, ledger, arm_data),
                    forbidden_ancestors=(eval_root,),
                )

        # Symlink worktree_dir pointing to forbidden moved-out dir MUST also be rejected!
        wt_link = root / "wt-to-moved"
        wt_link.symlink_to(moved)
        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "forbidden"):
            self.bi.validate_mount_sources(
                worktree_dir=wt_link,
                home_dir=hm,
                sock_dir=sock_dir,
                ro_bind_paths=(),
                forbidden_paths=(moved, grader, creds, ledger, arm_data),
                forbidden_ancestors=(eval_root,),
            )

        # Mounting eval_root or root ancestor or '/' MUST be rejected!
        for bad_ro in (eval_root, root, moved, grader, ledger, arm_data, Path("/")):
            with self.subTest(bad_ro=str(bad_ro)):
                with self.assertRaises(self.bi.BwrapIsolationError):
                    self.bi.validate_mount_sources(
                        worktree_dir=wt,
                        home_dir=hm,
                        sock_dir=sock_dir,
                        ro_bind_paths=(bad_ro,),
                        forbidden_paths=(moved, grader, creds, ledger, arm_data),
                        forbidden_ancestors=(eval_root,),
                    )

        # Mounting host HOME itself MUST be rejected!
        host_home = os.environ.get("HOME")
        if host_home and Path(host_home).is_dir():
            with self.assertRaises(self.bi.BwrapIsolationError):
                self.bi.validate_mount_sources(
                    worktree_dir=wt,
                    home_dir=hm,
                    sock_dir=sock_dir,
                    ro_bind_paths=(Path(host_home),),
                    forbidden_paths=(),
                    forbidden_ancestors=(),
                )

    def test_validate_sandbox_env_allowlist_and_locked_keys(self) -> None:
        env = self.bi.validate_sandbox_env(
            proxy_port=18080,
            arm_port=19090,
            extra_env={"TZ": "UTC", "NO_COLOR": "1"},
        )
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["NO_PROXY"], "127.0.0.1:19090")
        self.assertEqual(env["HOME"], self.bi.CONTAINER_HOME)
        self.assertEqual(env["TZ"], "UTC")

        # Same port refused.
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.validate_sandbox_env(proxy_port=18080, arm_port=18080)

        # Unlisted or locked keys refused.
        for bad_env in (
            {"LD_PRELOAD": "/tmp/evil.so"},
            {"ALL_PROXY": "socks5://127.0.0.1:1080"},
            {"AWS_SECRET_ACCESS_KEY": "secret"},
            {"HTTP_PROXY": "http://1.1.1.1:80"},
            {"HOME": "/root"},
        ):
            with self.subTest(bad_env=bad_env):
                with self.assertRaises(self.bi.BwrapIsolationError):
                    self.bi.validate_sandbox_env(proxy_port=18080, arm_port=19090, extra_env=bad_env)

    def test_host_two_port_socket_bridge_forwards_only_to_hardcoded_ports(self) -> None:
        proxy_srv, proxy_port, t1 = _start_echo_http("PROXY")
        arm_srv, arm_port, t2 = _start_echo_http("ARM")
        other_srv, other_port, t3 = _start_echo_http("OTHER")
        self.addCleanup(lambda: (proxy_srv.shutdown(), proxy_srv.server_close(), t1.join(2)))
        self.addCleanup(lambda: (arm_srv.shutdown(), arm_srv.server_close(), t2.join(2)))
        self.addCleanup(lambda: (other_srv.shutdown(), other_srv.server_close(), t3.join(2)))

        tmp = tempfile.TemporaryDirectory(prefix="rsia-s-")
        self.addCleanup(tmp.cleanup)
        sock_dir = Path(tmp.name)

        def _http_over_unix(sock_path: Path, req_line: str) -> str:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.settimeout(5.0)
                cli.connect(str(sock_path))
                cli.sendall(req_line.encode("ascii"))
                chunks = []
                while True:
                    b = cli.recv(4096)
                    if not b:
                        break
                    chunks.append(b)
            return b"".join(chunks).decode("utf-8", errors="replace")

        with self.bi.HostTwoPortSocketBridge(
            sock_dir=sock_dir, proxy_port=proxy_port, arm_port=arm_port
        ) as bridge:
            # Exactly two sockets exist in sock_dir.
            self.assertEqual(
                sorted(p.name for p in sock_dir.iterdir()),
                ["arm.sock", "proxy.sock"],
            )
            # Even if sandbox sends an absolute URL pointing at OTHER port, bridge connects ONLY to proxy_port!
            r_proxy = _http_over_unix(
                bridge.proxy_sock_path,
                f"GET http://127.0.0.1:{other_port}/steal HTTP/1.1\r\nHost: 127.0.0.1:{other_port}\r\nConnection: close\r\n\r\n",
            )
            self.assertIn("PROXY:http://127.0.0.1:", r_proxy)
            self.assertNotIn("OTHER:", r_proxy)

            r_arm = _http_over_unix(
                bridge.arm_sock_path,
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            self.assertIn("ARM:/health", r_arm)

        # Sockets cleaned up on close.
        self.assertFalse((sock_dir / "proxy.sock").exists())
        self.assertFalse((sock_dir / "arm.sock").exists())

        # Symlink sock_dir and overly long (>100 bytes) sock_dir refused.
        sym_sock = Path(tmp.name) / "sym-sock"
        real_sub = Path(tmp.name) / "real-sub"
        real_sub.mkdir()
        sym_sock.symlink_to(real_sub)
        with self.assertRaises(self.bi.BwrapIsolationError):
            self.bi.HostTwoPortSocketBridge(sock_dir=sym_sock, proxy_port=proxy_port, arm_port=arm_port)

        long_dir = Path(tmp.name) / ("a" * 40) / ("b" * 40) / ("c" * 40)
        long_dir.mkdir(parents=True)
        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "exceeds"):
            self.bi.HostTwoPortSocketBridge(sock_dir=long_dir, proxy_port=proxy_port, arm_port=arm_port)

    def test_key_filter_seccomp_bpf_and_base_bwrap_args_invariants(self) -> None:
        import struct

        for machine, expected_arch, expected_calls in (
            ("x86_64", 0xC000003E, (248, 249, 250)),
            ("aarch64", 0xC00000B7, (217, 218, 219)),
        ):
            raw = self.bi.key_filter(machine)
            self.assertEqual(len(raw) % 8, 0)
            insns = [struct.unpack("=HBBI", raw[i : i + 8]) for i in range(0, len(raw), 8)]
            self.assertEqual(len(insns), 13)
            # Load arch (offset 4), verify expected_arch else KILL_PROCESS (0x80000000).
            self.assertEqual(insns[0], (0x20, 0, 0, 4))
            self.assertEqual(insns[1], (0x15, 1, 0, expected_arch))
            self.assertEqual(insns[2], (0x06, 0, 0, 0x80000000))
            # Load syscall nr (offset 0): EPERM for x32/keyring/io_uring_setup(425); ENOSYS for clone3(435).
            self.assertEqual(insns[3], (0x20, 0, 0, 0))
            self.assertEqual(insns[4], (0x35, 7, 0, 0x40000000))
            self.assertEqual([insns[5][3], insns[6][3], insns[7][3]], list(expected_calls))
            self.assertEqual(insns[8], (0x15, 3, 0, 425))
            self.assertEqual(insns[9], (0x15, 1, 0, 435))
            self.assertEqual(insns[10], (0x06, 0, 0, 0x7FFF0000))
            self.assertEqual(insns[11], (0x06, 0, 0, 0x00050026))
            self.assertEqual(insns[12], (0x06, 0, 0, 0x00050001))

        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "unsupported machine"):
            self.bi.key_filter("riscv64")

        argv = self.bi.build_base_bwrap_args(Path("/usr/bin/bwrap"))
        for flag in (
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--disable-userns",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
        ):
            self.assertIn(flag, argv)
        joined = " ".join(argv)
        self.assertIn("--cap-drop ALL", joined)
        self.assertIn("--ro-bind /dev/null /proc/keys", joined)
        self.assertIn("--ro-bind /dev/null /proc/key-users", joined)
        self.assertIn("--dev /dev", joined)
        self.assertIn("--tmpfs /tmp", joined)

    def test_resolve_tmp_host_symlink_and_bridge_signal_exit_code(self) -> None:
        import json as _json
        import signal as _signal
        import socket as _socket
        import subprocess as _subprocess
        import threading as _threading

        # 1) Existing host symlink under /tmp/... resolves to its real target (Linux TemporaryDirectory
        #    lives under /tmp), while nonexistent container-local /tmp/... paths stay verbatim.
        tmp_dir = tempfile.TemporaryDirectory(dir="/tmp", prefix="rsia-tmp-resolve-")
        self.addCleanup(tmp_dir.cleanup)
        tmp_name = Path(tmp_dir.name).name
        real_target = Path(tmp_dir.name) / "python3.12"
        real_target.write_text("#!/bin/sh\n", encoding="utf-8")
        link_in_tmp = Path(tmp_dir.name) / "python3"
        link_in_tmp.symlink_to(real_target)

        raw_tmp_link = f"/tmp/{tmp_name}/python3"
        self.assertEqual(
            self.bi.resolve_sandbox_executable(raw_tmp_link),
            os.path.realpath(real_target),
        )
        self.assertEqual(
            self.bi.resolve_sandbox_executable("/tmp/rsia-nonexistent-in-sandbox-tool"),
            "/tmp/rsia-nonexistent-in-sandbox-tool",
        )
        self.assertEqual(self.bi.resolve_sandbox_executable("/tmp"), "/tmp")

        # 2) _SANDBOX_PID1_BRIDGE_SCRIPT maps negative signal wait codes (-sig) to POSIX 128 + sig
        #    instead of letting SystemExit(-sig) wrap to (-sig) & 0xFF (e.g. -31 -> 159, not 225).
        class _FakeSrv:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                self._closed = _threading.Event()

            def setsockopt(self, *_a: Any, **_kw: Any) -> None:
                return None

            def bind(self, *_a: Any, **_kw: Any) -> None:
                return None

            def listen(self, *_a: Any, **_kw: Any) -> None:
                return None

            def accept(self) -> tuple[Any, Any]:
                self._closed.wait(timeout=2.0)
                raise OSError("closed")

            def close(self) -> None:
                self._closed.set()

        cfg_arg = _json.dumps(
            {
                "proxy_port": 18080,
                "arm_port": 19090,
                "proxy_sock": "/run/rsia-sock/proxy.sock",
                "arm_sock": "/run/rsia-sock/arm.sock",
                "argv": ["/usr/bin/true"],
                "cwd": "/workspace",
            }
        )
        for wait_rc, expected_exit in ((0, 0), (7, 7), (-9, 137), (-31, 159)):
            with self.subTest(wait_rc=wait_rc):
                fake_proc = mock.MagicMock()
                fake_proc.wait.return_value = wait_rc
                kill_calls: list[tuple[int, int]] = []
                with (
                    mock.patch.object(_socket, "socket", _FakeSrv),
                    mock.patch.object(_subprocess, "Popen", return_value=fake_proc),
                    mock.patch.object(
                        os, "kill", side_effect=lambda pid, sig: kill_calls.append((pid, sig))
                    ),
                    mock.patch.object(os, "waitpid", side_effect=ChildProcessError),
                    mock.patch.object(sys, "argv", ["bridge", cfg_arg]),
                ):
                    with self.assertRaises(SystemExit) as cm:
                        exec(
                            compile(self.bi._SANDBOX_PID1_BRIDGE_SCRIPT, "<bridge>", "exec"),
                            {},
                        )
                self.assertEqual(cm.exception.code, expected_exit)
                self.assertEqual(kill_calls, [(-1, _signal.SIGKILL)])


if __name__ == "__main__":
    unittest.main()
