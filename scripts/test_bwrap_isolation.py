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

        # Seccomp BPF filter builds exact 20-instruction program for x86_64 & aarch64:
        #   - foreign arch -> SECCOMP_RET_KILL_PROCESS (0x80000000)
        #   - x32 (>= 0x40000000), add_key, request_key, keyctl, io_uring_setup (425) -> EPERM (0x00050001)
        #   - clone3 (435) -> ENOSYS (0x00050026) so modern glibc pthread_create falls back to clone
        #   - socket / socketpair -> allowlist {AF_UNIX(1), AF_INET(2), AF_INET6(10)} -> ALLOW;
        #     any other address family (e.g. AF_VSOCK(40), AF_NETLINK(16), AF_PACKET(17)) -> EAFNOSUPPORT (0x00050061)
        #   - normal syscalls (read, write, getpid, clone) -> ALLOW (0x7FFF0000)
        # and refuses unsupported architectures fail-closed.
        import struct as _struct

        def _eval_bpf(
            program_bytes: bytes, *, arch_val: int, nr_val: int, arg0_val: int = 0
        ) -> int:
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
                    elif k == 16:
                        acc = arg0_val & 0xFFFFFFFF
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

        for arch_name, (arch_id, add_nr, req_nr, ctl_nr), (sock_nr, spair_nr) in (
            ("x86_64", (0xC000003E, 248, 249, 250), (41, 53)),
            ("aarch64", (0xC00000B7, 217, 218, 219), (198, 199)),
        ):
            self.assertEqual(self.bi.key_syscalls(arch_name), (arch_id, add_nr, req_nr, ctl_nr))
            self.assertEqual(self.bi.socket_syscalls(arch_name), (sock_nr, spair_nr))
            bpf = self.bi.key_filter(arch_name)
            self.assertEqual(len(bpf), 20 * _struct.calcsize("=HBBI"))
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
            # socket and socketpair allowlist: ONLY AF_UNIX(1), AF_INET(2), AF_INET6(10) allowed.
            for sys_nr in (sock_nr, spair_nr):
                for allowed_af in (1, 2, 10):
                    self.assertEqual(
                        _eval_bpf(bpf, arch_val=arch_id, nr_val=sys_nr, arg0_val=allowed_af),
                        0x7FFF0000,
                        f"expected ALLOW for syscall {sys_nr} af={allowed_af} on {arch_name}",
                    )
                for blocked_af in (0, 16, 17, 31, 40, 999):
                    self.assertEqual(
                        _eval_bpf(bpf, arch_val=arch_id, nr_val=sys_nr, arg0_val=blocked_af),
                        0x00050061,
                        f"expected EAFNOSUPPORT for syscall {sys_nr} af={blocked_af} on {arch_name}",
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

        for machine, expected_arch, expected_calls, (sock_nr, spair_nr) in (
            ("x86_64", 0xC000003E, (248, 249, 250), (41, 53)),
            ("aarch64", 0xC00000B7, (217, 218, 219), (198, 199)),
        ):
            raw = self.bi.key_filter(machine)
            self.assertEqual(len(raw) % 8, 0)
            insns = [struct.unpack("=HBBI", raw[i : i + 8]) for i in range(0, len(raw), 8)]
            self.assertEqual(len(insns), 20)
            # Load arch (offset 4), verify expected_arch else KILL_PROCESS (0x80000000).
            self.assertEqual(insns[0], (0x20, 0, 0, 4))
            self.assertEqual(insns[1], (0x15, 1, 0, expected_arch))
            self.assertEqual(insns[2], (0x06, 0, 0, 0x80000000))
            # Load syscall nr (offset 0): EPERM for x32/keyring/io_uring_setup(425); ENOSYS for clone3(435).
            self.assertEqual(insns[3], (0x20, 0, 0, 0))
            self.assertEqual(insns[4], (0x35, 14, 0, 0x40000000))
            self.assertEqual([insns[5][3], insns[6][3], insns[7][3]], list(expected_calls))
            self.assertEqual(insns[8], (0x15, 10, 0, 425))
            self.assertEqual(insns[9], (0x15, 8, 0, 435))
            # socket / socketpair -> load args[0] (offset 16), allow only AF_UNIX(1)/AF_INET(2)/AF_INET6(10).
            self.assertEqual(insns[10], (0x15, 1, 0, sock_nr))
            self.assertEqual(insns[11], (0x15, 0, 5, spair_nr))
            self.assertEqual(insns[12], (0x20, 0, 0, 16))
            self.assertEqual(insns[13], (0x15, 3, 0, 1))
            self.assertEqual(insns[14], (0x15, 2, 0, 2))
            self.assertEqual(insns[15], (0x15, 1, 0, 10))
            self.assertEqual(insns[16], (0x06, 0, 0, 0x00050061))
            self.assertEqual(insns[17], (0x06, 0, 0, 0x7FFF0000))
            self.assertEqual(insns[18], (0x06, 0, 0, 0x00050026))
            self.assertEqual(insns[19], (0x06, 0, 0, 0x00050001))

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
        self.assertIn("--tmpfs /proc/sys --remount-ro /proc/sys", joined)
        self.assertIn("--tmpfs /proc/irq --remount-ro /proc/irq", joined)
        self.assertIn("--tmpfs /proc/bus --remount-ro /proc/bus", joined)
        self.assertIn("--ro-bind-try /proc/sysrq-trigger /proc/sysrq-trigger", joined)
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

    def test_refuses_root_uid_0_and_enforces_self_check_fail_closed(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wt = root / "wt"
        hm = root / "hm"
        sk = root / "sk"
        for d in (wt, hm, sk):
            d.mkdir()
        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=wt,
            home_dir=hm,
            sock_dir=sk,
            proxy_port=18080,
            arm_port=19090,
            bwrap_path=Path("/usr/bin/bwrap"),
            timeout_secs=30.0,
        )

        # 1) Refuses uid 0 or euid 0 in self_check_bwrap, run_raw_bwrap_supervised, and run_in_bwrap_sandbox.
        for fn_name in ("getuid", "geteuid"):
            with (
                mock.patch.object(self.bi.sys, "platform", "linux"),
                mock.patch.object(self.bi.os, fn_name, return_value=0),
            ):
                with self.assertRaisesRegex(self.bi.BwrapIsolationError, "root"):
                    self.bi.self_check_bwrap(Path("/usr/bin/bwrap"))
                with self.assertRaisesRegex(self.bi.BwrapIsolationError, "root"):
                    self.bi.run_raw_bwrap_supervised(
                        ["/usr/bin/bwrap", "--", "/usr/bin/true"],
                        timeout_secs=10.0,
                        seccomp_bpf=self.bi.key_filter("x86_64"),
                    )
                with self.assertRaisesRegex(self.bi.BwrapIsolationError, "root"):
                    self.bi.run_in_bwrap_sandbox(cfg, ["/usr/bin/true"])

        # 2) self_check_bwrap MUST raise BwrapIsolationError whenever supervised self-check exits non-zero,
        #    and return BwrapEnvironmentRecord(self_check_ok=True) only on returncode == 0.
        for bad_rc, stderr_b, needle in (
            (1, b"bwrap: setting up uid map: Permission denied\n", "/etc/apparmor.d/bwrap"),
            (11, b"self-check failed: writable proc path /proc/sys/kernel/core_pattern\n", "core_pattern"),
            (13, b"self-check failed: AF_VSOCK unexpectedly succeeded\n", "AF_VSOCK"),
        ):
            with self.subTest(bad_rc=bad_rc):
                with (
                    mock.patch.object(self.bi.sys, "platform", "linux"),
                    mock.patch.object(self.bi.os, "getuid", return_value=1000),
                    mock.patch.object(self.bi.os, "geteuid", return_value=1000),
                    mock.patch.object(
                        self.bi,
                        "validate_bwrap_binary",
                        return_value=(Path("/usr/bin/bwrap"), "bubblewrap 0.9.0", "a" * 64),
                    ),
                    mock.patch.object(
                        self.bi,
                        "run_raw_bwrap_supervised",
                        return_value=self.bi.BwrapRawResult(
                            returncode=bad_rc, stdout=b"", stderr=stderr_b, duration_ms=4
                        ),
                    ),
                ):
                    with self.assertRaisesRegex(self.bi.BwrapIsolationError, needle):
                        self.bi.self_check_bwrap(Path("/usr/bin/bwrap"))

        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(
                self.bi,
                "validate_bwrap_binary",
                return_value=(Path("/usr/bin/bwrap"), "bubblewrap 0.9.0", "a" * 64),
            ),
            mock.patch.object(
                self.bi,
                "run_raw_bwrap_supervised",
                return_value=self.bi.BwrapRawResult(returncode=0, stdout=b"", stderr=b"", duration_ms=4),
            ),
        ):
            rec = self.bi.self_check_bwrap(Path("/usr/bin/bwrap"))
        self.assertTrue(rec.self_check_ok)
        self.assertEqual(rec.bwrap_sha256, "a" * 64)

        # 3) run_in_bwrap_sandbox MUST execute self_check_bwrap before run_raw_bwrap_supervised;
        #    when self_check_bwrap fails, run_raw_bwrap_supervised is never invoked and sock_dir stays empty.
        with (
            mock.patch.object(
                self.bi,
                "self_check_bwrap",
                side_effect=self.bi.BwrapIsolationError("simulated self-check failure"),
            ) as mock_sc,
            mock.patch.object(self.bi, "run_raw_bwrap_supervised") as mock_raw,
        ):
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "simulated self-check failure"):
                self.bi.run_in_bwrap_sandbox(cfg, ["/usr/bin/true"])
        mock_sc.assert_called_once_with(Path("/usr/bin/bwrap"))
        mock_raw.assert_not_called()
        self.assertEqual(list(sk.iterdir()), [])

        # 4) build_self_check_argv embeds /proc/sys write-refusal and AF_VSOCK EAFNOSUPPORT probes.
        sc_argv = self.bi.build_self_check_argv(Path("/usr/bin/bwrap"))
        probe_src = sc_argv[-1]
        for needle in (
            "/proc/sys/kernel/core_pattern",
            "/proc/sys/vm/drop_caches",
            "/proc/sysrq-trigger",
            "/proc/irq",
            "/proc/bus",
            "AF_VSOCK",
            "EAFNOSUPPORT",
        ):
            self.assertIn(needle, probe_src)

    def test_timeout_bounds_and_runner_death_kills_supervised_child(self) -> None:
        import json as _json
        import signal as _signal
        import subprocess as _subprocess
        import time as _time

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wt = root / "wt"
        hm = root / "hm"
        wt.mkdir()
        hm.mkdir()

        # 1) Default timeout_secs is positive and bounded (never None); bad values raise ValueError.
        default_cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=wt, home_dir=hm, proxy_port=18080, arm_port=19090
        )
        self.assertIsNotNone(default_cfg.timeout_secs)
        self.assertGreater(default_cfg.timeout_secs, 0)
        self.assertLessEqual(default_cfg.timeout_secs, self.bi.MAX_SANDBOX_TIMEOUT_SECS)

        bad_timeouts: list[Any] = [
            None,
            0,
            -1.0,
            True,
            False,
            float("inf"),
            float("nan"),
            self.bi.MAX_SANDBOX_TIMEOUT_SECS + 1.0,
        ]
        x86_bpf = self.bi.key_filter("x86_64")
        for bad_to in bad_timeouts:
            with self.subTest(bad_timeout=bad_to):
                with self.assertRaises(ValueError):
                    self.bi.BwrapSandboxConfig(
                        worktree_dir=wt,
                        home_dir=hm,
                        proxy_port=18080,
                        arm_port=19090,
                        timeout_secs=bad_to,
                    )
                with (
                    mock.patch.object(self.bi.sys, "platform", "linux"),
                    mock.patch.object(self.bi.os, "getuid", return_value=1000),
                    mock.patch.object(self.bi.os, "geteuid", return_value=1000),
                ):
                    with self.assertRaises(ValueError):
                        self.bi.run_raw_bwrap_supervised(
                            ["/usr/bin/bwrap", "--", "/usr/bin/true"],
                            timeout_secs=bad_to,
                            seccomp_bpf=x86_bpf,
                        )

        # 2) Supervisor script wires PR_SET_PDEATHSIG + getppid() race check + parent_watch_fd watcher.
        sup_src = self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT
        for needle in ("prctl(1,", "getppid()", "parent_watch_fd"):
            self.assertIn(needle, sup_src)

        # 3) Live parent-death test: spawn a runner subprocess that launches _HOST_BWRAP_SUPERVISOR_SCRIPT
        #    with a long-sleeping marked child; SIGKILL the runner and confirm both supervisor and child
        #    terminate within 5 seconds.
        marker = f"rsia-runner-kill-{os.getpid()}-{os.urandom(6).hex()}"
        pid_file = root / "child.pid"
        sup_out = root / "sup_out.bin"
        sup_err = root / "sup_err.bin"
        runner_code = f"""
import json, os, subprocess, sys, time
r_fd, w_fd = os.pipe()
child_script = (
    "import os, pathlib, time; "
    f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='ascii'); "
    "time.sleep(60)"
)
spec = json.dumps({{
    "argv": [sys.executable, "-I", "-c", child_script, {marker!r}],
    "env": {{}},
    "seccomp_bpf_b64": None,
    "stdout_path": {str(sup_out)!r},
    "stderr_path": {str(sup_err)!r},
    "max_capture_bytes": 1024,
    "timeout_secs": 60.0,
    "cleanup_deadline_secs": 5.0,
    "parent_pid": os.getpid(),
    "parent_watch_fd": r_fd,
    "require_bridge_status": False,
}}).encode("utf-8")
sup = subprocess.Popen(
    [sys.executable, "-I", "-B", "-c", {self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT!r}],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
    close_fds=True,
    pass_fds=(r_fd,),
)
os.close(r_fd)
assert sup.stdin is not None
sup.stdin.write(spec)
sup.stdin.close()
print(json.dumps({{"runner_pid": os.getpid(), "sup_pid": sup.pid}}), flush=True)
time.sleep(60)
"""
        runner_proc = _subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", runner_code],
            stdout=_subprocess.PIPE,
            stderr=_subprocess.PIPE,
            text=True,
        )
        sup_pid = -1
        child_pid = -1
        try:
            assert runner_proc.stdout is not None
            info_line = runner_proc.stdout.readline()
            info = _json.loads(info_line)
            sup_pid = int(info["sup_pid"])
            wait_start = _time.monotonic()
            while not pid_file.exists() and (_time.monotonic() - wait_start) < 5.0:
                _time.sleep(0.02)
            self.assertTrue(pid_file.exists(), "supervised child never started")
            child_pid = int(pid_file.read_text(encoding="ascii").strip())

            # Kill the runner abruptly with SIGKILL!
            os.kill(runner_proc.pid, _signal.SIGKILL)
            runner_proc.wait(timeout=5.0)

            def _pid_alive(pid: int) -> bool:
                try:
                    os.kill(pid, 0)
                    return True
                except ProcessLookupError:
                    return False
                except PermissionError:
                    return True

            deadline = _time.monotonic() + 5.0
            while _time.monotonic() < deadline:
                if not _pid_alive(child_pid) and not _pid_alive(sup_pid):
                    break
                _time.sleep(0.05)
            self.assertFalse(_pid_alive(child_pid), f"child pid {child_pid} still alive after runner SIGKILL")
            self.assertFalse(_pid_alive(sup_pid), f"supervisor pid {sup_pid} still alive after runner SIGKILL")
        finally:
            if runner_proc.poll() is None:
                runner_proc.kill()
                runner_proc.wait(timeout=5.0)
            if runner_proc.stdout is not None:
                runner_proc.stdout.close()
            if runner_proc.stderr is not None:
                runner_proc.stderr.close()
            for p in (child_pid, sup_pid):
                if p > 0:
                    try:
                        os.kill(p, _signal.SIGKILL)
                    except OSError:
                        pass

    def test_validate_mount_sources_fail_closed_sensitive_home_and_ro_overlaps(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wt = root / "work" / "wt"
        wt_sub = wt / "sub"
        hm = root / "work" / "hm"
        sk = root / "work" / "sk"
        fake_home = root / "user_home_parent" / "fake_home"
        for d in (wt_sub, hm, sk, fake_home):
            d.mkdir(parents=True)

        # 1) Every sensitive host HOME subdirectory/file MUST be refused even with empty forbidden_paths.
        sensitives = (".ssh", ".aws", ".gnupg", ".netrc", ".git-credentials", ".config")
        for s_name in sensitives:
            p = fake_home / s_name
            if s_name in (".netrc", ".git-credentials"):
                p.write_text("secret\n", encoding="utf-8")
            else:
                p.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
            for s_name in sensitives:
                target = fake_home / s_name
                with self.subTest(sensitive=s_name):
                    with self.assertRaisesRegex(self.bi.BwrapIsolationError, "forbidden"):
                        self.bi.validate_mount_sources(
                            worktree_dir=wt,
                            home_dir=hm,
                            sock_dir=sk,
                            ro_bind_paths=(target,),
                            forbidden_paths=(),
                            forbidden_ancestors=(),
                        )
                    if target.is_dir():
                        with self.assertRaisesRegex(self.bi.BwrapIsolationError, "forbidden"):
                            self.bi.validate_mount_sources(
                                worktree_dir=target,
                                home_dir=hm,
                                sock_dir=sk,
                                ro_bind_paths=(),
                                forbidden_paths=(),
                                forbidden_ancestors=(),
                            )

        # 2) Host HOME itself and its parent MUST be refused independently of the sensitive-dir list
        #    (even when all 6 sensitive entries are symlinks pointing outside fake_home).
        home2 = root / "isolated_parent" / "home2"
        outside = root / "outside_sens"
        home2.mkdir(parents=True)
        outside.mkdir(parents=True)
        for s_name in sensitives:
            ext = outside / s_name
            ext.mkdir()
            (home2 / s_name).symlink_to(ext)
        with mock.patch.dict(os.environ, {"HOME": str(home2)}):
            for bad_home_src in (home2, home2.parent):
                with self.subTest(bad_home_src=bad_home_src.name):
                    with self.assertRaisesRegex(self.bi.BwrapIsolationError, "host HOME"):
                        self.bi.validate_mount_sources(
                            worktree_dir=wt,
                            home_dir=hm,
                            sock_dir=sk,
                            ro_bind_paths=(bad_home_src,),
                            forbidden_paths=(),
                            forbidden_ancestors=(),
                        )
                    with self.assertRaisesRegex(self.bi.BwrapIsolationError, "host HOME"):
                        self.bi.validate_mount_sources(
                            worktree_dir=bad_home_src,
                            home_dir=hm,
                            sock_dir=sk,
                            ro_bind_paths=(),
                            forbidden_paths=(),
                            forbidden_ancestors=(),
                        )

        # 3) ro_bind_paths overlapping worktree_dir (exact, child, or parent), home_dir, or sock_dir
        #    MUST be refused even with empty forbidden_paths and forbidden_ancestors.
        with mock.patch.dict(os.environ, {"HOME": str(home2)}):
            for overlap_label, bad_ro in (
                ("wt_exact", wt),
                ("wt_child", wt_sub),
                ("wt_parent", wt.parent),
                ("home_exact", hm),
                ("sock_exact", sk),
            ):
                with self.subTest(overlap=overlap_label):
                    with self.assertRaisesRegex(self.bi.BwrapIsolationError, "overlaps"):
                        self.bi.validate_mount_sources(
                            worktree_dir=wt,
                            home_dir=hm,
                            sock_dir=sk,
                            ro_bind_paths=(bad_ro,),
                            forbidden_paths=(),
                            forbidden_ancestors=(),
                        )

    def test_bridge_status_pipe_distinguishes_startup_failure_from_command_exit_1(self) -> None:
        import json as _json
        import socket as _socket
        import subprocess as _subprocess
        import threading as _threading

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

        # 1) _SANDBOX_PID1_BRIDGE_SCRIPT emits {"started":true} when Popen succeeds (even if child exits 1),
        #    and emits {"started":false,"error":...} when Popen fails with FileNotFoundError.
        for label, popen_side_effect, expected_started in (
            ("started_exit_1", None, True),
            ("missing_command", FileNotFoundError("No such file"), False),
        ):
            with self.subTest(bridge_case=label):
                r_fd, w_fd = os.pipe()
                try:
                    cfg_arg = _json.dumps(
                        {
                            "proxy_port": 18080,
                            "arm_port": 19090,
                            "proxy_sock": "/run/rsia-sock/proxy.sock",
                            "arm_sock": "/run/rsia-sock/arm.sock",
                            "argv": ["/usr/bin/missing"],
                            "cwd": "/workspace",
                            "status_fd": w_fd,
                        }
                    )
                    fake_proc = mock.MagicMock()
                    fake_proc.wait.return_value = 1
                    popen_patch = (
                        mock.patch.object(_subprocess, "Popen", side_effect=popen_side_effect)
                        if popen_side_effect is not None
                        else mock.patch.object(_subprocess, "Popen", return_value=fake_proc)
                    )
                    with (
                        mock.patch.object(_socket, "socket", _FakeSrv),
                        popen_patch,
                        mock.patch.object(os, "kill"),
                        mock.patch.object(os, "waitpid", side_effect=ChildProcessError),
                        mock.patch.object(sys, "argv", ["bridge", cfg_arg]),
                    ):
                        with self.assertRaises(SystemExit) as cm:
                            exec(
                                compile(self.bi._SANDBOX_PID1_BRIDGE_SCRIPT, "<bridge>", "exec"),
                                {},
                            )
                    self.assertEqual(cm.exception.code, 1)
                    import select as _select

                    ready, _, _ = _select.select([r_fd], [], [], 0.5)
                    self.assertTrue(ready, "bridge did not write startup status to status_fd")
                    raw_status = os.read(r_fd, 4096).decode("utf-8")
                    st_obj = _json.loads(raw_status)
                    self.assertEqual(st_obj["started"], expected_started)
                    if not expected_started:
                        self.assertIn("FileNotFoundError", st_obj["error"])
                finally:
                    os.close(r_fd)
                    try:
                        os.close(w_fd)
                    except OSError:
                        pass

        # 2) End-to-end host supervisor + run_raw_bwrap_supervised with require_bridge_status=True:
        #    (a) bridge never writes to status_fd (e.g. bwrap execvp fails) -> BwrapIsolationError (NOT rc=1!)
        #    (b) bridge writes started=false -> BwrapIsolationError
        #    (c) bridge writes started=true and exits 1 -> BwrapRawResult(returncode=1)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for case_label, child_code, expect_error in (
            (
                "bwrap_never_started_bridge",
                "import sys; sys.stderr.write('bwrap: execvp failed\\n'); raise SystemExit(1)",
                True,
            ),
            (
                "bridge_reported_spawn_failure",
                (
                    "import json, os, sys; cfg = json.loads(sys.argv[1]); "
                    "os.write(cfg['status_fd'], b'{\"started\":false,\"error\":\"FileNotFoundError: missing\"}\\n'); "
                    "os.close(cfg['status_fd']); raise SystemExit(1)"
                ),
                True,
            ),
            (
                "command_started_then_exited_1",
                (
                    "import json, os, sys; cfg = json.loads(sys.argv[1]); "
                    "os.write(cfg['status_fd'], b'{\"started\":true}\\n'); "
                    "os.close(cfg['status_fd']); raise SystemExit(1)"
                ),
                False,
            ),
        ):
            with self.subTest(sup_case=case_label):
                sup_out = root / f"{case_label}.out"
                sup_err = root / f"{case_label}.err"
                bridge_cfg_str = _json.dumps({"status_fd": None})
                spec = _json.dumps(
                    {
                        "argv": [sys.executable, "-I", "-B", "-c", child_code, bridge_cfg_str],
                        "env": {},
                        "seccomp_bpf_b64": None,
                        "stdout_path": str(sup_out),
                        "stderr_path": str(sup_err),
                        "max_capture_bytes": 1024,
                        "timeout_secs": 10.0,
                        "cleanup_deadline_secs": 5.0,
                        "require_bridge_status": True,
                    }
                ).encode("utf-8")
                run_res = _subprocess.run(
                    [sys.executable, "-I", "-B", "-c", self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT],
                    input=spec,
                    capture_output=True,
                    check=False,
                    timeout=15.0,
                )
                self.assertEqual(run_res.returncode, 0, run_res.stderr.decode("utf-8", errors="replace"))
                parsed = self.bi._parse_supervisor_result(run_res.returncode, run_res.stdout)
                self.assertEqual(parsed["bridge_started"], not expect_error)

                # Verify run_raw_bwrap_supervised translates bridge_started=False into BwrapIsolationError
                # and bridge_started=True + returncode=1 into BwrapRawResult(returncode=1).
                class _FakeSup:
                    pid = 99999
                    returncode = 0

                    def __init__(self, out_bytes: bytes) -> None:
                        self._out = out_bytes

                    def __enter__(self) -> _FakeSup:
                        return self

                    def __exit__(self, *_a: Any) -> None:
                        return None

                    def communicate(self, input: bytes, timeout: float | None = None) -> tuple[bytes, None]:
                        return self._out, None

                with (
                    mock.patch.object(self.bi.sys, "platform", "linux"),
                    mock.patch.object(self.bi.os, "getuid", return_value=1000),
                    mock.patch.object(self.bi.os, "geteuid", return_value=1000),
                    mock.patch.object(self.bi, "key_filter", return_value=self.bi.key_filter("x86_64")),
                    mock.patch.object(self.bi.subprocess, "Popen", return_value=_FakeSup(run_res.stdout)),
                ):
                    if expect_error:
                        with self.assertRaises(self.bi.BwrapIsolationError) as cm_err:
                            self.bi.run_raw_bwrap_supervised(
                                ["/usr/bin/bwrap", "--", "/usr/bin/python3", "-c", "pass", bridge_cfg_str],
                                timeout_secs=10.0,
                                require_bridge_status=True,
                            )
                        self.assertNotIsInstance(cm_err.exception, self.bi.BwrapCleanupError)
                    else:
                        raw = self.bi.run_raw_bwrap_supervised(
                            ["/usr/bin/bwrap", "--", "/usr/bin/python3", "-c", "pass", bridge_cfg_str],
                            timeout_secs=10.0,
                            require_bridge_status=True,
                        )
                        self.assertEqual(raw.returncode, 1)

    def test_tmpfs_size_quotas_bridge_permissions_conn_cap_and_close_disconnects_live(
        self,
    ) -> None:
        import time as _time

        # 1) /tmp and /dev/shm both receive explicit --size tmpfs quotas in build_base_bwrap_args.
        base_argv = self.bi.build_base_bwrap_args(Path("/usr/bin/bwrap"))
        joined = " ".join(base_argv)
        self.assertIn(
            f"--size {self.bi.DEFAULT_TMPFS_TMP_SIZE_BYTES} --tmpfs /tmp",
            joined,
        )
        self.assertIn(
            f"--size {self.bi.DEFAULT_TMPFS_DEV_SHM_SIZE_BYTES} --tmpfs /dev/shm",
            joined,
        )
        self.assertIn("BoundedSemaphore", self.bi._SANDBOX_PID1_BRIDGE_SCRIPT)

        # 2) HostTwoPortSocketBridge validates max_conns bounds.
        tmp = tempfile.TemporaryDirectory(prefix="rsia-br-")
        self.addCleanup(tmp.cleanup)
        sock_dir = Path(tmp.name) / "socks"
        sock_dir.mkdir()
        os.chmod(sock_dir, 0o755)

        for bad_max in (0, -1, True, self.bi.MAX_BRIDGE_MAX_CONNS + 1):
            with self.subTest(bad_max_conns=bad_max):
                with self.assertRaises(self.bi.BwrapIsolationError):
                    self.bi.HostTwoPortSocketBridge(
                        sock_dir=sock_dir,
                        proxy_port=18080,
                        arm_port=19090,
                        max_conns=bad_max,
                    )

        # 3) Holding TCP server that accepts connections and keeps them open until released.
        release_event = threading.Event()
        accepted_conns: list[socket.socket] = []
        accepted_lock = threading.Lock()
        accepted_ready = threading.Event()
        hold_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hold_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        hold_srv.bind(("127.0.0.1", 0))
        hold_port = int(hold_srv.getsockname()[1])
        hold_srv.listen(16)
        hold_srv.settimeout(0.1)

        def _hold_loop() -> None:
            while not release_event.is_set():
                try:
                    c, _ = hold_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with accepted_lock:
                    accepted_conns.append(c)
                    if len(accepted_conns) >= 2:
                        accepted_ready.set()

        hold_t = threading.Thread(target=_hold_loop, daemon=True)
        hold_t.start()

        def _cleanup_hold() -> None:
            release_event.set()
            try:
                hold_srv.close()
            except OSError:
                pass
            hold_t.join(timeout=2.0)
            with accepted_lock:
                for c in accepted_conns:
                    try:
                        c.close()
                    except OSError:
                        pass

        self.addCleanup(_cleanup_hold)

        bridge = self.bi.HostTwoPortSocketBridge(
            sock_dir=sock_dir,
            proxy_port=hold_port,
            arm_port=hold_port + 1 if hold_port < 65535 else hold_port - 1,
            max_conns=2,
        )
        bridge.start()
        c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            # Verify sock_dir 0700 and both socket files 0600.
            self.assertEqual(stat.S_IMODE(os.stat(sock_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(bridge.proxy_sock_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(bridge.arm_sock_path).st_mode), 0o600)

            # Open 2 live connections up to max_conns=2.
            c1.settimeout(2.0)
            c2.settimeout(2.0)
            c1.connect(str(bridge.proxy_sock_path))
            c2.connect(str(bridge.proxy_sock_path))
            self.assertTrue(accepted_ready.wait(timeout=3.0), "2 live connections did not reach upstream")

            # 3rd..8th concurrent connections MUST be rejected/closed immediately without spawning extra workers.
            for _ in range(6):
                extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    extra.settimeout(2.0)
                    extra.connect(str(bridge.proxy_sock_path))
                    self.assertEqual(extra.recv(16), b"")
                finally:
                    extra.close()
            self.assertLessEqual(len(bridge._threads), bridge.max_conns)

            # Closing the bridge while c1 and c2 are active MUST disconnect both immediately!
            t_close0 = _time.monotonic()
            bridge.close()
            self.assertEqual(c1.recv(16), b"")
            self.assertEqual(c2.recv(16), b"")
            self.assertLess(_time.monotonic() - t_close0, 2.5)
            self.assertFalse(bridge.proxy_sock_path.exists())
            self.assertFalse(bridge.arm_sock_path.exists())
        finally:
            bridge.close()
            for c in (c1, c2, c3):
                try:
                    c.close()
                except OSError:
                    pass

    def test_timeout_error_is_not_infrastructure_isolation_error(self) -> None:
        import json as _json

        # BwrapTimeoutError represents wall-clock truncation after command launch (y=0),
        # never an infrastructure failure (must NOT inherit from BwrapIsolationError).
        self.assertTrue(issubclass(self.bi.BwrapTimeoutError, Exception))
        self.assertFalse(issubclass(self.bi.BwrapTimeoutError, self.bi.BwrapIsolationError))
        self.assertFalse(issubclass(self.bi.BwrapTimeoutError, self.bi.BwrapCleanupError))
        self.assertTrue(issubclass(self.bi.BwrapCleanupError, self.bi.BwrapIsolationError))

        class _TimedOutSup:
            pid = 99998
            returncode = 0

            def __enter__(self) -> _TimedOutSup:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def communicate(self, input: bytes, timeout: float | None = None) -> tuple[bytes, None]:
                spec = _json.loads(input.decode("utf-8"))
                Path(spec["stdout_path"]).write_bytes(b"partial-stdout-bytes\n")
                Path(spec["stderr_path"]).write_bytes(b"partial-stderr-bytes\n")
                return (
                    _json.dumps(
                        {
                            "timed_out": True,
                            "returncode": -1,
                            "duration_ms": 1200,
                            "cleanup_confirmed": True,
                            "bridge_started": True,
                        }
                    ).encode("utf-8")
                    + b"\n",
                    None,
                )

        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(self.bi, "key_filter", return_value=self.bi.key_filter("x86_64")),
            mock.patch.object(self.bi.subprocess, "Popen", return_value=_TimedOutSup()),
        ):
            caught_isolation = False
            caught_timeout = False
            try:
                self.bi.run_raw_bwrap_supervised(
                    ["/usr/bin/bwrap", "--", "/usr/bin/python3", "-c", "pass"],
                    timeout_secs=1.0,
                    require_bridge_status=True,
                )
            except self.bi.BwrapIsolationError:
                caught_isolation = True
            except self.bi.BwrapTimeoutError as exc:
                caught_timeout = True
                self.assertNotIsInstance(exc, self.bi.BwrapIsolationError)
                self.assertEqual(exc.stdout, b"partial-stdout-bytes\n")
                self.assertEqual(exc.stderr, b"partial-stderr-bytes\n")
                self.assertEqual(exc.duration_ms, 1200)
            self.assertFalse(caught_isolation, "timeout must not be caught by BwrapIsolationError")
            self.assertTrue(caught_timeout, "timeout must raise BwrapTimeoutError")

        # Host startup self-check timing out is still a host infrastructure failure.
        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(
                self.bi,
                "validate_bwrap_binary",
                return_value=(Path("/usr/bin/bwrap"), "bubblewrap 0.9.0", "a" * 64),
            ),
            mock.patch.object(
                self.bi,
                "run_raw_bwrap_supervised",
                side_effect=self.bi.BwrapTimeoutError("self-check timed out"),
            ),
        ):
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "timed out"):
                self.bi.self_check_bwrap(Path("/usr/bin/bwrap"))

    def test_ruling15_dumpable_fixed_command_post_launch_and_mount_segment_hygiene(self) -> None:
        import json as _json

        # 1) PR_SET_DUMPABLE=0 is enforced on both the in-sandbox bridge and host supervisor.
        self.assertIn("PR_SET_DUMPABLE", self.bi._SANDBOX_PID1_BRIDGE_SCRIPT)
        self.assertIn("prctl(4, 0, 0, 0, 0)", self.bi._SANDBOX_PID1_BRIDGE_SCRIPT)
        self.assertIn("PR_SET_DUMPABLE", self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT)
        self.assertIn("prctl(4, 0, 0, 0, 0)", self.bi._HOST_BWRAP_SUPERVISOR_SCRIPT)

        # 2) build_bwrap_argv refuses relative or candidate-writable command_argv[0].
        tmp = tempfile.TemporaryDirectory(prefix="rsia-r15-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        wt = root / "eval-root" / "reg-1" / "runs" / ("a" * 32) / "worktree"
        hm = root / "eval-root" / "reg-1" / "runs" / ("a" * 32) / "home"
        sk = root / "sock-dir"
        for d in (wt, hm, sk):
            d.mkdir(parents=True)
        cand_bin = wt / "cand_exec.sh"
        cand_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sym_to_cand = root / "fake_bin" / "sneaky"
        sym_to_cand.parent.mkdir(parents=True)
        sym_to_cand.symlink_to(cand_bin)

        cfg = self.bi.BwrapSandboxConfig(
            worktree_dir=wt,
            home_dir=hm,
            proxy_port=18080,
            arm_port=19090,
            bwrap_path=Path("/usr/bin/bwrap"),
        )
        env = self.bi.validate_sandbox_env(proxy_port=18080, arm_port=19090)
        for bad_cmd in (
            ["./cand_exec.sh"],
            ["python3", "-c", "pass"],
            ["/workspace/cand_exec.sh"],
            ["/home/sandbox/evil"],
            ["/dev/shm/evil"],
            ["/run/rsia-sock/evil"],
            ["/tmp/rsia-nonexistent-cand-bin"],
            [str(cand_bin)],
            [str(sym_to_cand)],
        ):
            with self.subTest(bad_cmd=bad_cmd[0]):
                with self.assertRaises(self.bi.BwrapIsolationError):
                    self.bi.build_bwrap_argv(
                        config=cfg,
                        command_argv=bad_cmd,
                        resolved_worktree=Path(os.path.realpath(wt)),
                        resolved_home=Path(os.path.realpath(hm)),
                        resolved_sock_dir=Path(os.path.realpath(sk)),
                        resolved_ro_binds=(),
                        sandbox_env=env,
                        python_exe=Path("/usr/bin/python3"),
                    )

        # 3) Post-launch signal kill / bridge kill (bridge_started=True, returncode=-9)
        #    returns BwrapRawResult(returncode=137) and NEVER raises BwrapIsolationError.
        class _KilledSup:
            pid = 99997
            returncode = 0

            def __enter__(self) -> _KilledSup:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def communicate(self, input: bytes, timeout: float | None = None) -> tuple[bytes, None]:
                return (
                    _json.dumps(
                        {
                            "timed_out": False,
                            "returncode": -9,
                            "duration_ms": 55,
                            "cleanup_confirmed": True,
                            "bridge_started": True,
                        }
                    ).encode("utf-8")
                    + b"\n",
                    None,
                )

        with (
            mock.patch.object(self.bi.sys, "platform", "linux"),
            mock.patch.object(self.bi.os, "getuid", return_value=1000),
            mock.patch.object(self.bi.os, "geteuid", return_value=1000),
            mock.patch.object(self.bi, "key_filter", return_value=self.bi.key_filter("x86_64")),
            mock.patch.object(self.bi.subprocess, "Popen", return_value=_KilledSup()),
        ):
            raw_killed = self.bi.run_raw_bwrap_supervised(
                ["/usr/bin/bwrap", "--", "/usr/bin/python3", "-c", "pass"],
                timeout_secs=10.0,
                require_bridge_status=True,
            )
            self.assertEqual(raw_killed.returncode, 137)
            self.assertEqual(raw_killed.duration_ms, 55)

        # 4) Mount path segments MUST NOT contain host HOME, host username, or tokens.
        fake_home = root / "home_root" / "alice_operator"
        under_home_wt = fake_home / "eval" / "wt"
        uname_wt = root / "staging" / "alice_operator" / "wt"
        tok_wt = root / "staging" / "tok-secret-999" / "wt"
        prefix_tok_wt = root / "staging" / "sk-live123456789" / "wt"
        for d in (under_home_wt, uname_wt, tok_wt, prefix_tok_wt):
            d.mkdir(parents=True)

        with mock.patch.dict(
            os.environ,
            {"HOME": str(fake_home), "USER": "alice_operator", "LOGNAME": "alice_operator"},
        ):
            # Clean neutral paths succeed.
            r_wt, r_hm, r_sk, _ = self.bi.validate_mount_sources(
                worktree_dir=wt,
                home_dir=hm,
                sock_dir=sk,
                ro_bind_paths=(),
                forbidden_paths=(),
                forbidden_ancestors=(),
                forbidden_path_tokens=("tok-secret-999",),
            )
            for p in (r_wt, r_hm, r_sk):
                self.assertNotIn("alice_operator", p.parts)
                self.assertNotIn("tok-secret-999", str(p))
                self.assertNotIn(str(Path(os.path.realpath(fake_home))), str(p))

            # Child under host HOME refused.
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "host HOME"):
                self.bi.validate_mount_sources(
                    worktree_dir=under_home_wt,
                    home_dir=hm,
                    sock_dir=sk,
                    ro_bind_paths=(),
                    forbidden_paths=(),
                    forbidden_ancestors=(),
                )

            # Path segment matching host username refused.
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "username"):
                self.bi.validate_mount_sources(
                    worktree_dir=uname_wt,
                    home_dir=hm,
                    sock_dir=sk,
                    ro_bind_paths=(),
                    forbidden_paths=(),
                    forbidden_ancestors=(),
                )

            # Path segment containing forbidden token or secret prefix refused.
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "token"):
                self.bi.validate_mount_sources(
                    worktree_dir=tok_wt,
                    home_dir=hm,
                    sock_dir=sk,
                    ro_bind_paths=(),
                    forbidden_paths=(),
                    forbidden_ancestors=(),
                    forbidden_path_tokens=("tok-secret-999",),
                )
            with self.assertRaisesRegex(self.bi.BwrapIsolationError, "token"):
                self.bi.validate_mount_sources(
                    worktree_dir=prefix_tok_wt,
                    home_dir=hm,
                    sock_dir=sk,
                    ro_bind_paths=(),
                    forbidden_paths=(),
                    forbidden_ancestors=(),
                )


if __name__ == "__main__":
    unittest.main()
