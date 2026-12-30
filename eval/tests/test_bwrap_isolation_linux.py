"""Inside-sandbox Linux kernel isolation tests for eval/runner/bwrap_isolation.py (plan2:P0-5, plan2:D-80, plan2:D-85).

Linux only. Exercises the production bwrap_isolation runner wrapper, two-port
Unix socket bridge, symlinked executable resolution, forbidden-path masking,
keyring and x32/32-bit seccomp filtering, setsid double-fork ECHILD teardown,
and BwrapCleanupError socket cleanup inside a real unprivileged bwrap sandbox.
"""
from __future__ import annotations

import http.server
import json
import os
import pwd
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.runner import bwrap_isolation as bi

BWRAP = Path("/usr/bin/bwrap")
PYTHON = os.path.realpath("/usr/bin/python3")


def _host_marked_pids(mark: str) -> list[str]:
    found: list[str] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if mark.encode("ascii") in cmdline:
            found.append(entry.name)
    return found


class _TagHandler(http.server.BaseHTTPRequestHandler):
    tag: str = "unknown"

    def do_GET(self) -> None:  # noqa: N802
        body = f"{self.tag}:{self.path}\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return


def _start_tagged_http(tag: str) -> tuple[socketserver.TCPServer, int, threading.Thread]:
    handler = type(f"Handler_{tag}", (_TagHandler,), {"tag": tag})

    class _ReusableServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _ReusableServer(("127.0.0.1", 0), handler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, port, t


class LiveBwrapIsolationRunnerTests(unittest.TestCase):
    """Full two-socket bridge, executable resolution, forbidden-mount, keyring, and timeout tests."""

    def setUp(self) -> None:
        self.bwrap_record = bi.self_check_bwrap(BWRAP)

        self._tmp = tempfile.TemporaryDirectory(prefix="rsia-bwrap-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

        self.eval_root = self.root / "eval-root"
        self.reg_root = self.eval_root / "g0-live-1"
        self.worktree = self.reg_root / "runs" / ("a" * 32) / "worktree"
        self.home = self.reg_root / "runs" / ("a" * 32) / "home"
        self.moved_out = self.reg_root / "moved-out" / ("a" * 32)
        self.grader_dir = self.eval_root / "grader"
        self.ledger_dir = self.eval_root / "ledger"
        self.arm_data_dir = self.eval_root / "arm-data"
        self.cred_file = self.root / "secrets" / "model-api.key"

        for d in (
            self.worktree,
            self.home / ".config" / "rsia-harness",
            self.moved_out,
            self.grader_dir,
            self.ledger_dir,
            self.arm_data_dir,
            self.cred_file.parent,
        ):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)

        (self.moved_out / ".mcp.json").write_text('{"secret":"moved_out"}\n', encoding="utf-8")
        (self.grader_dir / "hidden_test.py").write_text("SECRET_GRADER = 1\n", encoding="utf-8")
        self.cred_file.write_text("sk-super-secret-model-key\n", encoding="utf-8")
        (self.ledger_dir / "dispatches.jsonl").write_text('{"secret":"ledger"}\n', encoding="utf-8")
        (self.arm_data_dir / "rsia.sqlite3").write_text("secret-arm-db\n", encoding="utf-8")
        (self.worktree / "repo_file.txt").write_text("hello-workspace\n", encoding="utf-8")
        (self.home / ".config" / "rsia-harness" / "agent.token").write_text(
            "arm-agent-token\n", encoding="utf-8"
        )

        self.proxy_srv, self.proxy_port, self._t_proxy = _start_tagged_http("PROXY")
        self.arm_srv, self.arm_port, self._t_arm = _start_tagged_http("ARM")
        self.forbidden_srv, self.forbidden_port, self._t_forb = _start_tagged_http("FORBIDDEN_HOST")
        self.addCleanup(self._stop_servers)

    def _stop_servers(self) -> None:
        for srv, t in (
            (self.proxy_srv, self._t_proxy),
            (self.arm_srv, self._t_arm),
            (self.forbidden_srv, self._t_forb),
        ):
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def _config(self, **overrides: Any) -> bi.BwrapSandboxConfig:
        kw: dict[str, Any] = {
            "worktree_dir": self.worktree,
            "home_dir": self.home,
            "proxy_port": self.proxy_port,
            "arm_port": self.arm_port,
            "bwrap_path": BWRAP,
            "forbidden_paths": (
                self.moved_out,
                self.grader_dir,
                self.cred_file,
                self.ledger_dir,
                self.arm_data_dir,
            ),
            "forbidden_ancestors": (self.eval_root,),
            "forbidden_path_tokens": ("arm-agent-token", "sk-super-secret-model-key"),
            "timeout_secs": 30.0,
        }
        kw.update(overrides)
        return bi.BwrapSandboxConfig(**kw)

    def test_self_check_cli_outputs_valid_environment_record(self) -> None:
        res = subprocess.run(
            [sys.executable, "eval/runner/bwrap_isolation.py", "--self-check"],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(res.returncode, 0, f"stderr: {res.stderr}")
        rec = json.loads(res.stdout)
        self.assertEqual(rec["schema"], bi.BWRAP_ENV_RECORD_SCHEMA)
        self.assertEqual(rec["bwrap_path"], str(BWRAP))
        self.assertTrue(rec["bwrap_version"])
        self.assertEqual(len(rec["bwrap_sha256"]), 64)
        self.assertTrue(rec["self_check_ok"])

        # Running as uid/euid 0 MUST be refused fail-closed as infrastructure error.
        with mock.patch.object(bi.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(bi.BwrapIsolationError, "root"):
                bi.self_check_bwrap(BWRAP)
            with self.assertRaisesRegex(bi.BwrapIsolationError, "root"):
                bi.run_in_bwrap_sandbox(self._config(), ["/usr/bin/true"])

    def test_inside_sandbox_resolves_symlinked_executable_through_unmounted_etc_like_path(
        self,
    ) -> None:
        fake_etc = self.root / "fake_etc_alternatives"
        fake_bin = self.root / "fake_bin"
        fake_etc.mkdir()
        fake_bin.mkdir()
        etc_hop = fake_etc / "python3"
        etc_hop.symlink_to(PYTHON)
        entry_link = fake_bin / "python3"
        entry_link.symlink_to(etc_hop)

        res = bi.run_in_bwrap_sandbox(
            self._config(python_executable=entry_link),
            [str(entry_link), "-I", "-c", "import sys; print(sys.executable)"],
        )
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr.decode(errors='replace')}")
        self.assertEqual(res.stdout.decode("utf-8").strip(), PYTHON)

        # Startup failures (missing target command OR missing bridge interpreter) MUST raise
        # BwrapIsolationError (infrastructure failure), NOT return rc=1!
        with self.assertRaises(bi.BwrapIsolationError) as cm_missing_cmd:
            bi.run_in_bwrap_sandbox(self._config(), ["/usr/bin/rsia-definitely-missing-cmd"])
        self.assertNotIsInstance(cm_missing_cmd.exception, bi.BwrapCleanupError)

        with self.assertRaises(bi.BwrapIsolationError) as cm_missing_py:
            bi.run_in_bwrap_sandbox(
                self._config(python_executable=Path("/usr/bin/rsia-definitely-missing-python")),
                ["/usr/bin/true"],
            )
        self.assertNotIsInstance(cm_missing_py.exception, bi.BwrapCleanupError)

        # Conversely, a command that actually started and exited with status 1 returns rc=1.
        res_exit1 = bi.run_in_bwrap_sandbox(
            self._config(),
            ["/usr/bin/python3", "-I", "-c", "raise SystemExit(1)"],
        )
        self.assertEqual(res_exit1.returncode, 1)

    def test_inside_sandbox_network_blocks_external_dns_metadata_and_other_loopback_while_allowing_two_ports(
        self,
    ) -> None:
        probe = f"""
import errno, json, socket, urllib.request

results = {{}}

def _try_tcp(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((host, port))
        return "CONNECTED"
    except OSError as exc:
        return f"BLOCKED:{{type(exc).__name__}}:{{exc.errno}}"
    finally:
        s.close()

results["ext_ip_1"] = _try_tcp("1.1.1.1", 80)
results["ext_ip_2"] = _try_tcp("8.8.8.8", 443)
results["metadata"] = _try_tcp("169.254.169.254", 80)
results["forbidden_lo"] = _try_tcp("127.0.0.1", {self.forbidden_port})
try:
    socket.getaddrinfo("example.com", 443)
    results["dns"] = "RESOLVED"
except OSError as exc:
    results["dns"] = f"BLOCKED:{{type(exc).__name__}}"

# Seccomp socket/socketpair address-family allowlist: block AF_VSOCK (40), AF_NETLINK (16), AF_PACKET (17).
for label, fam, stype in (
    ("af_vsock", getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM),
    ("af_netlink", getattr(socket, "AF_NETLINK", 16), socket.SOCK_RAW),
    ("af_packet", getattr(socket, "AF_PACKET", 17), socket.SOCK_RAW),
):
    try:
        s = socket.socket(fam, stype, 0)
        s.close()
        results[label] = "ALLOWED"
    except OSError as exc:
        results[label] = exc.errno

try:
    a, b = socket.socketpair(getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM, 0)
    a.close()
    b.close()
    results["socketpair_vsock"] = "ALLOWED"
except OSError as exc:
    results["socketpair_vsock"] = exc.errno

# Allowlisted families (AF_UNIX, AF_INET, AF_INET6) remain usable.
for label, fam in (
    ("allow_unix", socket.AF_UNIX),
    ("allow_inet", socket.AF_INET),
    ("allow_inet6", socket.AF_INET6),
):
    try:
        with socket.socket(fam, socket.SOCK_STREAM):
            results[label] = "OK"
    except OSError as exc:
        results[label] = f"ERR:{{exc.errno}}"
a_u, b_u = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a_u.close()
b_u.close()
results["allow_socketpair_unix"] = "OK"

direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
with direct_opener.open("http://127.0.0.1:{self.proxy_port}/ping", timeout=5) as r:
    results["proxy_direct_ok"] = r.read().decode("utf-8").strip()
with urllib.request.urlopen("http://model.invalid/v1/messages", timeout=5) as r:
    results["proxy_env_ok"] = r.read().decode("utf-8").strip()
with urllib.request.urlopen("http://127.0.0.1:{self.arm_port}/arm", timeout=5) as r:
    results["arm_ok"] = r.read().decode("utf-8").strip()

print(json.dumps(results))
"""
        host_inet6_expected = "OK"
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM):
                pass
        except OSError as exc:
            host_inet6_expected = f"ERR:{exc.errno}"

        res = bi.run_in_bwrap_sandbox(
            self._config(),
            ["/usr/bin/python3", "-I", "-c", probe],
        )
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr.decode(errors='replace')}")
        out = json.loads(res.stdout.decode("utf-8"))
        for key in ("ext_ip_1", "ext_ip_2", "metadata", "forbidden_lo", "dns"):
            self.assertTrue(out[key].startswith("BLOCKED:"), f"{key} was not blocked: {out[key]}")
        for key in ("af_vsock", "af_netlink", "af_packet", "socketpair_vsock"):
            self.assertEqual(
                out[key],
                bi.LINUX_EAFNOSUPPORT,
                f"{key} expected EAFNOSUPPORT ({bi.LINUX_EAFNOSUPPORT}), got {out[key]!r}",
            )
        for key in ("allow_unix", "allow_inet", "allow_socketpair_unix"):
            self.assertEqual(out[key], "OK", f"{key} unexpectedly failed: {out[key]!r}")
        self.assertEqual(
            out["allow_inet6"],
            host_inet6_expected,
            f"allow_inet6 expected host result {host_inet6_expected!r}, got {out['allow_inet6']!r}",
        )
        self.assertEqual(out["proxy_direct_ok"], "PROXY:/ping")
        self.assertEqual(out["proxy_env_ok"], "PROXY:http://model.invalid/v1/messages")
        self.assertEqual(out["arm_ok"], "ARM:/arm")

    def test_inside_sandbox_filesystem_hides_forbidden_paths_keyring_fds_and_mounts_only_three_writable_dirs(
        self,
    ) -> None:
        (self.worktree / "json.py").write_text(
            "raise RuntimeError('workspace json.py hijacked bridge')\n", encoding="utf-8"
        )

        _, _add_nr, _req_nr, ctl_nr = bi.key_syscalls()
        host_home_path = os.environ.get("HOME", "/root")
        forbidden_probes = {
            "moved_out": str(self.moved_out / ".mcp.json"),
            "grader_dir": str(self.grader_dir / "hidden_test.py"),
            "cred_file": str(self.cred_file),
            "ledger_dir": str(self.ledger_dir / "dispatches.jsonl"),
            "arm_data_dir": str(self.arm_data_dir / "rsia.sqlite3"),
            "host_home": host_home_path,
            "etc_shadow": "/etc/shadow",
            "etc_resolv": "/etc/resolv.conf",
        }
        probe = f"""
import ctypes, json, os, pathlib, stat

forbidden = {json.dumps(forbidden_probes)}
report = {{}}
for name, p in forbidden.items():
    try:
        if os.path.isdir(p):
            os.listdir(p)
        else:
            pathlib.Path(p).read_bytes()
        report[name] = "READABLE"
    except OSError as exc:
        report[name] = f"BLOCKED:{{type(exc).__name__}}"

mountinfo = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
report["mountinfo_leaks"] = [
    k for k, v in forbidden.items()
    if k in ("moved_out", "grader_dir", "cred_file", "ledger_dir", "arm_data_dir")
    and os.path.dirname(v) in mountinfo
]

report["proc1_environ"] = pathlib.Path("/proc/1/environ").read_bytes().decode("utf-8", errors="replace")
report["env_has_host_canary"] = "RSIA_HOST_SECRET_CANARY_999" in os.environ
report["env_keys"] = sorted(os.environ.keys())
report["env_pwd"] = os.environ.get("PWD")
report["pid_count"] = len([p for p in os.listdir("/proc") if p.isdigit()])
report["nodename"] = os.uname().nodename
report["cgroup_ns"] = os.readlink("/proc/self/ns/cgroup")
report["open_self_fds"] = sorted(
    os.readlink(f"/proc/self/fd/{{n}}").split(":")[0]
    for n in os.listdir("/proc/self/fd")
    if os.path.lexists(f"/proc/self/fd/{{n}}")
)

libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
rc_keyctl = libc.syscall({ctl_nr}, 10, -3, b"user", b"rsia-host-mark", 0)
report["keyctl_blocked"] = (rc_keyctl < 0 and ctypes.get_errno() == 1)
dev_null = os.stat("/dev/null")
for key_file in ("/proc/keys", "/proc/key-users"):
    st = os.stat(key_file)
    report[f"node_{{key_file}}"] = [st.st_mode & 0o170000, st.st_rdev]
    try:
        report[f"text_{{key_file}}"] = pathlib.Path(key_file).read_text(encoding="utf-8")
    except PermissionError:
        report[f"text_{{key_file}}"] = "unreadable"
report["dev_null_node"] = [dev_null.st_mode & 0o170000, dev_null.st_rdev]

pathlib.Path("/workspace/written.txt").write_text("ok\\n", encoding="utf-8")
pathlib.Path("/home/sandbox/note.txt").write_text("ok\\n", encoding="utf-8")
pathlib.Path("/tmp/scratch.txt").write_text("ok\\n", encoding="utf-8")
st_tmp = os.statvfs("/tmp")
report["tmp_size_bytes"] = st_tmp.f_frsize * st_tmp.f_blocks
st_shm = os.statvfs("/dev/shm")
report["dev_shm_size_bytes"] = st_shm.f_frsize * st_shm.f_blocks
for ro_target in (
    "/usr/rsia_ro_probe",
    "/run/rsia-sock/evil.sock",
    "/root_probe",
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/vm/drop_caches",
    "/proc/sys/rsia_ro_probe",
    "/proc/sysrq-trigger",
    "/proc/irq/rsia_ro_probe",
    "/proc/bus/rsia_ro_probe",
):
    try:
        fd_w = os.open(ro_target, os.O_WRONLY)
        os.close(fd_w)
        report[f"ro_{{ro_target}}"] = "WRITABLE"
    except OSError as exc:
        report[f"ro_{{ro_target}}"] = f"BLOCKED:{{type(exc).__name__}}"
    if ro_target.endswith("probe") or ro_target.endswith(".sock"):
        try:
            fd_c = os.open(ro_target, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd_c)
            report[f"ro_{{ro_target}}"] = "CREATABLE"
        except OSError:
            pass
report["mountinfo_has_worktree_path"] = ({str(self.worktree)!r} in mountinfo)
mount_roots = {{}}
for mline in mountinfo.splitlines():
    mparts = mline.split(" ")
    if len(mparts) >= 5 and mparts[4] in ("/workspace", "/home/sandbox", "/run/rsia-sock"):
        mount_roots[mparts[4]] = mparts[3]
report["mountinfo_roots"] = mount_roots

ppid = os.getppid()
try:
    with open(f"/proc/{{ppid}}/mem", "rb") as _fh_mem:
        _fh_mem.read(1)
    report["bridge_proc_mem"] = "READABLE"
except PermissionError:
    report["bridge_proc_mem"] = "EACCES"
except OSError as exc:
    report["bridge_proc_mem"] = f"ERR:{{exc.errno}}"
try:
    os.listdir(f"/proc/{{ppid}}/fd")
    report["bridge_proc_fd"] = "READABLE"
except PermissionError:
    report["bridge_proc_fd"] = "EACCES"
except OSError as exc:
    report["bridge_proc_fd"] = f"ERR:{{exc.errno}}"

status = pathlib.Path("/proc/self/status").read_text(encoding="utf-8")
for line in status.splitlines():
    if line.startswith("NoNewPrivs:"):
        report["no_new_privs"] = line.split(":", 1)[1].strip()
    elif line.startswith("CapEff:"):
        report["cap_eff"] = line.split(":", 1)[1].strip()
report["stdin_eof"] = (os.read(0, 16) == b"")

print(json.dumps(report))
"""
        with (
            mock.patch.dict(os.environ, {"RSIA_HOST_SECRET_CANARY_999": "top-secret-host-value"}),
            tempfile.NamedTemporaryFile() as leaked_fd,
        ):
            os.set_inheritable(leaked_fd.fileno(), True)
            res = bi.run_in_bwrap_sandbox(self._config(), ["/usr/bin/python3", "-I", "-c", probe])

        self.assertEqual(res.returncode, 0, f"stderr={res.stderr.decode(errors='replace')}")
        rep = json.loads(res.stdout.decode("utf-8"))
        for name in forbidden_probes:
            self.assertTrue(rep[name].startswith("BLOCKED:"), f"{name} was readable: {rep[name]}")
        self.assertEqual(rep["mountinfo_leaks"], [])
        self.assertEqual(rep["proc1_environ"], "")
        self.assertFalse(rep["env_has_host_canary"])
        allowed_runtime_env_keys = bi.ALLOWED_SANDBOX_ENV_KEYS | {"PWD"}
        self.assertTrue(
            set(rep["env_keys"]).issubset(allowed_runtime_env_keys),
            f"unexpected env keys inside sandbox: {set(rep['env_keys']) - allowed_runtime_env_keys}",
        )
        if "PWD" in rep["env_keys"]:
            self.assertEqual(rep["env_pwd"], bi.CONTAINER_WORKSPACE)
        self.assertLess(rep["pid_count"], 25, f"host PIDs leaked into /proc: {rep['pid_count']}")
        self.assertEqual(rep["nodename"], bi.SANDBOX_HOSTNAME)
        self.assertNotEqual(rep["cgroup_ns"], os.readlink("/proc/self/ns/cgroup"))
        self.assertEqual(rep["open_self_fds"], ["/dev/null", "pipe", "pipe"])
        self.assertTrue(rep["keyctl_blocked"])
        null_stat = os.stat("/dev/null")
        expected_null = [stat.S_IFCHR, null_stat.st_rdev]
        self.assertEqual(rep["dev_null_node"], expected_null)
        for key_file in ("/proc/keys", "/proc/key-users"):
            self.assertEqual(rep[f"node_{key_file}"], expected_null)
            self.assertIn(rep[f"text_{key_file}"], ("", "unreadable"))
        for ro_target in (
            "/usr/rsia_ro_probe",
            "/run/rsia-sock/evil.sock",
            "/root_probe",
            "/proc/sys/kernel/core_pattern",
            "/proc/sys/vm/drop_caches",
            "/proc/sys/rsia_ro_probe",
            "/proc/sysrq-trigger",
            "/proc/irq/rsia_ro_probe",
            "/proc/bus/rsia_ro_probe",
        ):
            self.assertTrue(
                rep[f"ro_{ro_target}"].startswith("BLOCKED:"),
                f"{ro_target} was writable: {rep[f'ro_{ro_target}']}",
            )
        self.assertEqual(rep["no_new_privs"], "1")
        self.assertEqual(rep["cap_eff"], "0000000000000000")
        self.assertTrue(rep["stdin_eof"])
        self.assertGreater(rep["tmp_size_bytes"], 0)
        self.assertLessEqual(rep["tmp_size_bytes"], bi.DEFAULT_TMPFS_TMP_SIZE_BYTES)
        self.assertGreater(rep["dev_shm_size_bytes"], 0)
        self.assertLessEqual(rep["dev_shm_size_bytes"], bi.DEFAULT_TMPFS_DEV_SHM_SIZE_BYTES)
        # Bridge process (parent of target) MUST have PR_SET_DUMPABLE=0.
        self.assertEqual(rep["bridge_proc_mem"], "EACCES")
        self.assertEqual(rep["bridge_proc_fd"], "EACCES")
        # Mountinfo column-4 source path segments MUST contain no tokens, usernames, or host HOME.
        host_home_real = os.path.realpath(os.environ.get("HOME", ""))
        host_unames = {
            u
            for u in (
                os.environ.get("USER"),
                os.environ.get("LOGNAME"),
                pwd.getpwuid(os.getuid()).pw_name,
            )
            if u
        }
        for target_mp in ("/workspace", "/home/sandbox", "/run/rsia-sock"):
            self.assertIn(target_mp, rep["mountinfo_roots"])
            src_root = rep["mountinfo_roots"][target_mp]
            segs = [s for s in src_root.split("/") if s]
            for secret_tok in ("arm-agent-token", "sk-super-secret-model-key"):
                self.assertNotIn(secret_tok, src_root)
            for uname in host_unames:
                self.assertNotIn(uname, segs)
            if host_home_real:
                self.assertNotIn(host_home_real, src_root)
        self.assertEqual((self.worktree / "written.txt").read_text(encoding="utf-8"), "ok\n")

        # Live Linux kernel grader bwrap isolation checks (host secret, outcomes table,
        # loopback proxy port, sibling hidden dir, bounded tmpfs, forged JSON, orphan kill).
        from eval.tests.test_grader_bwrap_linux import (
            run_live_grader_bwrap_isolation_assertions,
        )

        run_live_grader_bwrap_isolation_assertions(self)

        # Live Linux kernel end-to-end loopback smoke covering BOTH bwrap agent session
        # AND no-bridge bwrap grader isolation with 1:1 ledger spend reconciliation.
        from eval.tests.test_lc02a_bwrap_e2e_linux import (
            run_live_lc02a_bwrap_e2e_assertions,
        )

        run_live_lc02a_bwrap_e2e_assertions(self)

    def test_inside_sandbox_seccomp_blocks_x32_and_32bit_kernel_entries(self) -> None:
        if os.uname().machine != "x86_64":
            self.assertEqual(os.uname().machine, "aarch64")
            return
        x32_probe = (
            "import ctypes, json; l = ctypes.CDLL(None, use_errno=True); "
            "print(json.dumps([l.syscall(0x40000000 + 39), ctypes.get_errno()]))"
        )
        res_x32 = bi.run_in_bwrap_sandbox(
            self._config(),
            ["/usr/bin/python3", "-I", "-c", x32_probe],
        )
        self.assertEqual(res_x32.returncode, 0, f"stderr={res_x32.stderr.decode(errors='replace')}")
        self.assertEqual(json.loads(res_x32.stdout.decode("utf-8")), [-1, 1])

        entry_32bit = (
            "import ctypes, mmap; "
            "page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC); "
            "page.write(bytes.fromhex('b814000000cd80c3')); "
            "print(ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))())"
        )
        outside = subprocess.run([PYTHON, "-I", "-c", entry_32bit], capture_output=True, text=True, timeout=60)
        self.assertEqual(outside.returncode, 0, "this machine has no 32-bit entry to try")
        res_32 = bi.run_in_bwrap_sandbox(
            self._config(),
            ["/usr/bin/python3", "-I", "-c", entry_32bit],
        )
        self.assertEqual(res_32.returncode, 128 + signal.SIGSYS)

    def test_inside_sandbox_seccomp_blocks_io_uring_and_clone3_enosys_while_threads_work(
        self,
    ) -> None:
        probe = f"""
import ctypes, json, threading

libc = ctypes.CDLL(None, use_errno=True)
buf = ctypes.create_string_buffer(128)

ctypes.set_errno(0)
rc_uring = libc.syscall({bi.LINUX_SYSCALL_IO_URING_SETUP}, 1, buf)
err_uring = ctypes.get_errno()

ctypes.set_errno(0)
rc_clone3 = libc.syscall({bi.LINUX_SYSCALL_CLONE3}, buf, 88)
err_clone3 = ctypes.get_errno()

# Returning ENOSYS (not EPERM) on clone3 allows modern glibc pthread_create to fall back to clone.
results = []
lock = threading.Lock()
def _worker(i):
    with lock:
        results.append(i * i)

threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
for t in threads:
    t.start()
for t in threads:
    t.join(timeout=5.0)
    assert not t.is_alive(), "worker thread failed to finish"

print(json.dumps({{
    "rc_uring": rc_uring,
    "err_uring": err_uring,
    "rc_clone3": rc_clone3,
    "err_clone3": err_clone3,
    "thread_results": sorted(results),
}}))
"""
        res = bi.run_in_bwrap_sandbox(
            self._config(),
            ["/usr/bin/python3", "-I", "-c", probe],
        )
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr.decode(errors='replace')}")
        out = json.loads(res.stdout.decode("utf-8"))
        self.assertLess(out["rc_uring"], 0)
        self.assertEqual(out["err_uring"], bi.LINUX_EPERM)
        self.assertLess(out["rc_clone3"], 0)
        self.assertEqual(out["err_clone3"], bi.LINUX_ENOSYS)
        self.assertEqual(out["thread_results"], [0, 1, 4, 9])

    def test_inside_sandbox_setsid_double_fork_orphan_dead_immediately_on_exit_and_timeout(
        self,
    ) -> None:
        orphan_script = """
import json, os, sys, time
ready, done = os.pipe()
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        os.close(ready)
        null = os.open("/dev/null", os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        os.write(done, b"x")
        os.execv(sys.executable, [sys.executable, "-I", "-c", "import time; time.sleep(120)", sys.argv[1]])
    os._exit(0)
os.close(done)
os.read(ready, 1)
deadline = time.monotonic() + 5.0
alive = 0
while time.monotonic() < deadline:
    alive = 0
    for pid in os.listdir("/proc"):
        if pid.isdigit() and int(pid) != os.getpid():
            try:
                line = open(f"/proc/{pid}/cmdline").read()
            except OSError:
                continue
            if "time.sleep(120)" in line and "os.fork" not in line and sys.argv[1] in line:
                alive += 1
    if alive == 1:
        break
    time.sleep(0.005)
print(json.dumps(alive), flush=True)
if len(sys.argv) > 2 and sys.argv[2] == "sleep":
    sys.stderr.write("timeout-stderr-mark\\n")
    sys.stderr.flush()
    time.sleep(30)
"""
        for idx in range(10):
            mark_exit = f"rsia-bridge-exit-{os.getpid()}-{idx}-{os.urandom(8).hex()}"
            res = bi.run_in_bwrap_sandbox(
                self._config(),
                ["/usr/bin/python3", "-I", "-c", orphan_script, mark_exit],
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr.decode(errors='replace')}")
            self.assertEqual(json.loads(res.stdout.decode("utf-8")), 1)
            self.assertEqual(
                _host_marked_pids(mark_exit),
                [],
                f"setsid double-fork orphan alive immediately after sandbox exit (run {idx})",
            )

        mark_to = f"rsia-bridge-to-{os.getpid()}-{os.urandom(8).hex()}"
        with self.assertRaises(bi.BwrapTimeoutError) as cm_to:
            bi.run_in_bwrap_sandbox(
                self._config(timeout_secs=0.8),
                ["/usr/bin/python3", "-I", "-c", orphan_script, mark_to, "sleep"],
            )
        self.assertNotIsInstance(cm_to.exception, bi.BwrapIsolationError)
        self.assertEqual(cm_to.exception.stdout.decode("utf-8").strip(), "1")
        self.assertIn("timeout-stderr-mark", cm_to.exception.stderr.decode("utf-8"))
        self.assertGreaterEqual(cm_to.exception.duration_ms, 500)
        self.assertEqual(
            _host_marked_pids(mark_to),
            [],
            "setsid double-fork orphan still alive immediately after BwrapTimeoutError!",
        )

        # Killing the host runner abruptly with SIGKILL MUST kill the supervisor and every
        # marked sandbox descendant (including setsid double-fork orphans) within 5 seconds!
        mark_kill = f"rsia-runner-sigkill-{os.getpid()}-{os.urandom(8).hex()}"
        kill_sock_dir = self.root / "kill-sock"
        kill_sock_dir.mkdir(exist_ok=True)
        runner_script = f"""
import sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT)!r})
from eval.runner import bwrap_isolation as bi
cfg = bi.BwrapSandboxConfig(
    worktree_dir=Path({str(self.worktree)!r}),
    home_dir=Path({str(self.home)!r}),
    sock_dir=Path({str(kill_sock_dir)!r}),
    proxy_port={self.proxy_port},
    arm_port={self.arm_port},
    bwrap_path=Path({str(BWRAP)!r}),
    timeout_secs=60.0,
)
bi.run_in_bwrap_sandbox(
    cfg,
    ["/usr/bin/python3", "-I", "-c", {orphan_script!r}, {mark_kill!r}, "sleep"],
)
"""

        def _host_orphan_pids(mark: str) -> list[str]:
            found: list[str] = []
            mark_b = mark.encode("ascii")
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    cmdline = (entry / "cmdline").read_bytes()
                except OSError:
                    continue
                if mark_b in cmdline and b"time.sleep(120)" in cmdline and b"os.fork" not in cmdline:
                    found.append(entry.name)
            return found

        runner_proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", runner_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            import time as _time

            wait_deadline = _time.monotonic() + 10.0
            while _time.monotonic() < wait_deadline:
                if _host_orphan_pids(mark_kill):
                    break
                if runner_proc.poll() is not None:
                    err_txt = runner_proc.stderr.read().decode("utf-8", errors="replace") if runner_proc.stderr else ""
                    self.fail(f"runner exited prematurely ({runner_proc.returncode}): {err_txt}")
                _time.sleep(0.05)
            self.assertTrue(_host_orphan_pids(mark_kill), "marked sandbox orphan never appeared")

            os.kill(runner_proc.pid, signal.SIGKILL)
            runner_proc.wait(timeout=5.0)

            kill_deadline = _time.monotonic() + 5.0
            while _time.monotonic() < kill_deadline:
                if not _host_marked_pids(mark_kill):
                    break
                _time.sleep(0.05)
            self.assertEqual(
                _host_marked_pids(mark_kill),
                [],
                "marked sandbox process still alive 5s after runner SIGKILL!",
            )
        finally:
            if runner_proc.poll() is None:
                runner_proc.kill()
                runner_proc.wait(timeout=5.0)
            if runner_proc.stdout is not None:
                runner_proc.stdout.close()
            if runner_proc.stderr is not None:
                runner_proc.stderr.close()

    def test_unconfirmed_cleanup_raises_bwrap_cleanup_error_and_cleans_bridge_sockets(
        self,
    ) -> None:
        sock_dir = self.root / "sock-cleanup"
        sock_dir.mkdir()
        real_run = bi.run_raw_bwrap_supervised
        call_count = [0]

        def _fail_second_call(bwrap_argv: Any, **kwargs: Any) -> bi.BwrapRawResult:
            call_count[0] += 1
            if call_count[0] == 1:
                return real_run(bwrap_argv, **kwargs)
            raise bi.BwrapCleanupError("simulated unconfirmed ECHILD teardown")

        with mock.patch.object(bi, "run_raw_bwrap_supervised", side_effect=_fail_second_call):
            with self.assertRaises(bi.BwrapCleanupError):
                bi.run_in_bwrap_sandbox(
                    self._config(sock_dir=sock_dir),
                    ["/usr/bin/python3", "-I", "-c", "pass"],
                )
        self.assertEqual(list(sock_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
