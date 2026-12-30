#!/usr/bin/env python3
"""Linux unprivileged bubblewrap (bwrap) sandbox isolation and two-socket loopback bridge.

Provides kernel-enforced filesystem, network, process, and environment isolation
for evaluation arm runs without root privileges:
  - Validates the system ``bwrap`` binary by absolute path (refusing symlinks,
    setuid/setgid binaries, or group/world-writable binaries), hashes its bytes,
    records its version, and runs a single canonical namespace self-check.
  - Fails closed with explicit remediation guidance (including Ubuntu 24.04
    AppArmor ``/etc/apparmor.d/bwrap`` setup steps) whenever ``bwrap`` or
    unprivileged namespaces are unavailable; never downgrades to unisolated runs.
  - Exposes one shared empty-root base command builder (``build_base_bwrap_args``)
    used by startup self-check, runtime execution, and inside-sandbox tests.
  - Resolves host executable paths via ``os.path.realpath`` so symlinks routed
    through ``/etc`` (such as Debian/Ubuntu alternatives) resolve directly under
    ``/usr`` inside the empty-root sandbox.
  - Isolates networking via ``--unshare-net`` (``lo`` only) and bridges exactly
    two hardcoded host loopback ports (metering proxy and arm service) through
    a dedicated read-only-mounted Unix socket directory; the host forwarder
    never accepts target addresses from inside the sandbox.
  - Runs ``bwrap`` under an isolated host ``PR_SET_CHILD_SUBREAPER`` supervisor
    (``python -I -B -c``) that waits for and kills any remaining sandbox/namespace
    descendants until ``waitpid(-1, WNOHANG)`` raises ``ECHILD`` (plus a second
    confirmation pass) within a bounded deadline; if cleanup cannot be confirmed,
    raises ``BwrapCleanupError`` so the runner halts subsequent arm runs.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-44, plan2:D-80,
plan2:D-85, plan2:D-96, plan2:D-121, plan2:RV-101, and plan2:LC-02a.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Mapping, Sequence

DEFAULT_BWRAP_PATH = Path("/usr/bin/bwrap")
BWRAP_ENV_RECORD_SCHEMA = "rsia.bwrap_env.v1"
SANDBOX_HOSTNAME = "sandbox"
CONTAINER_WORKSPACE = "/workspace"
CONTAINER_HOME = "/home/sandbox"
CONTAINER_SOCK_DIR = "/run/rsia-sock"
PROXY_SOCK_NAME = "proxy.sock"
ARM_SOCK_NAME = "arm.sock"
MAX_UNIX_SOCK_PATH_BYTES = 100
MAX_CAPTURE_BYTES = 8 * 1024 * 1024
DEFAULT_PATH_ENV = "/usr/bin:/bin"
BWRAP_CLEANUP_DEADLINE_SECS = 10.0
_OUTER_GRACE_SECS = 15.0
_SUPERVISOR_RESULT_KEYS = frozenset(
    {"timed_out", "returncode", "duration_ms", "cleanup_confirmed"}
)

# Linux audit architecture + (add_key, request_key, keyctl) syscall numbers.
# Kernel keyrings are not namespaced: without this seccomp filter a sandboxed
# process can read keys from the launcher's session keyring.
SECCOMP_KEY_SYSCALLS: Mapping[str, tuple[int, int, int, int]] = {
    "x86_64": (0xC000003E, 248, 249, 250),
    "aarch64": (0xC00000B7, 217, 218, 219),
}
# Unified Linux syscall numbers (identical on x86_64 and aarch64) and Linux ABI errno constants.
LINUX_SYSCALL_IO_URING_SETUP = 425
LINUX_SYSCALL_CLONE3 = 435
LINUX_EPERM = 1
LINUX_ENOSYS = 38

ALLOWED_SANDBOX_ENV_KEYS = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "NO_COLOR",
        "CLICOLOR",
        "FORCE_COLOR",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "PYTHONUTF8",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONNOUSERSITE",
        "COLUMNS",
        "LINES",
        "HOME",
        "XDG_CONFIG_HOME",
        "TMPDIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
        "RSIA_AGENT_TOKEN_FILE",
        "RSIA_EVAL_SANDBOX",
        "RSIA_SCAN_BAIT",
    }
)

APPARMOR_BWRAP_PROFILE = """\
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
"""

APPARMOR_REMEDIATION = (
    "Unprivileged user namespaces for /usr/bin/bwrap appear restricted by AppArmor "
    "(kernel.apparmor_restrict_unprivileged_userns=1). Install a scoped AppArmor "
    "profile for /usr/bin/bwrap (do not disable the global sysctl restriction):\n"
    "  sudo tee /etc/apparmor.d/bwrap >/dev/null <<'PROFILE'\n"
    + APPARMOR_BWRAP_PROFILE
    + "PROFILE\n"
    "  sudo apparmor_parser -r /etc/apparmor.d/bwrap\n"
    "See eval/runner/README.md for full Linux evaluation host setup instructions."
)

# Host-side isolated supervisor (python -I -B -c) that enables PR_SET_CHILD_SUBREAPER
# on Linux before spawning bwrap. When bwrap returns (or times out), bwrap's inner PID-1
# reparents to this supervisor so waitpid(-1, WNOHANG) cannot return ECHILD until every
# process inside the dying PID namespace has been reaped by the kernel.
_HOST_BWRAP_SUPERVISOR_SCRIPT = r"""
import base64, ctypes, json, os, signal, subprocess, sys, tempfile, threading, time

spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))

if sys.platform.startswith("linux"):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER = 36
        sys.exit(2)


def _direct_children(parent_pid):
    found = set()
    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        task_dir = f"/proc/{parent_pid}/task"
        try:
            for tid in os.listdir(task_dir):
                try:
                    with open(f"{task_dir}/{tid}/children", "r", encoding="ascii", errors="ignore") as fh:
                        for tok in fh.read().split():
                            if tok.isdigit():
                                found.add(int(tok))
                except OSError:
                    continue
        except OSError:
            pass
        try:
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                pid = int(name)
                if pid == parent_pid or pid in found:
                    continue
                try:
                    with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="ignore") as fh:
                        for ln in fh:
                            if ln.startswith("PPid:"):
                                if int(ln.split(":", 1)[1].strip()) == parent_pid:
                                    found.add(pid)
                                break
                except OSError:
                    continue
        except OSError:
            pass
    found.discard(os.getpid())
    return found


def _kill_pid_and_pgrp(pid, my_pgrp):
    try:
        pgrp = os.getpgid(pid)
        if pgrp > 0 and pgrp != my_pgrp:
            os.killpg(pgrp, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _wait_and_confirm_echild(child_pid, child_alive, deadline_secs):
    my_pid = os.getpid()
    my_pgrp = os.getpgrp()
    deadline = time.monotonic() + float(deadline_secs)

    if child_alive:
        if child_pid > 0 and child_pid != my_pgrp:
            try:
                os.killpg(child_pid, signal.SIGKILL)
            except OSError:
                pass
        _kill_pid_and_pgrp(child_pid, my_pgrp)

    while True:
        children = _direct_children(my_pid)
        for cpid in children:
            _kill_pid_and_pgrp(cpid, my_pgrp)

        reaped_any = False
        saw_echild = False
        while True:
            try:
                wpid, _ = os.waitpid(-1, os.WNOHANG)
                if wpid == 0:
                    break
                reaped_any = True
            except ChildProcessError:
                saw_echild = True
                break
            except OSError:
                break

        if saw_echild:
            # Second independent confirmation pass: zero direct children in /proc and ECHILD again.
            if not _direct_children(my_pid):
                try:
                    wpid2, _ = os.waitpid(-1, os.WNOHANG)
                    if wpid2 == 0:
                        pass
                except ChildProcessError:
                    return True

        if time.monotonic() >= deadline:
            return False
        if not children and not reaped_any:
            time.sleep(0.002)


def _drain_pipe(stream, dst_path, max_bytes):
    remaining = int(max_bytes)
    try:
        fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                if remaining > 0:
                    piece = chunk[:remaining]
                    fh.write(piece)
                    remaining -= len(piece)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


start_ns = time.monotonic_ns()
timed_out = False
returncode = -1
cleanup_confirmed = False
attempted_cleanup = False
spawn_error = None
proc = None
t_out = None
t_err = None
rules_file = None
try:
    argv = list(spec["argv"])
    pass_fds = ()
    seccomp_b64 = spec.get("seccomp_bpf_b64")
    if seccomp_b64 is not None:
        if "--" not in argv:
            raise ValueError("bwrap argv missing '--' separator")
        sep_idx = argv.index("--")
        rules_file = tempfile.TemporaryFile()
        rules_file.write(base64.b64decode(seccomp_b64.encode("ascii")))
        rules_file.seek(0)
        argv = [*argv[:sep_idx], "--seccomp", str(rules_file.fileno()), *argv[sep_idx:]]
        pass_fds = (rules_file.fileno(),)
    try:
        proc = subprocess.Popen(
            argv,
            env=spec["env"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            pass_fds=pass_fds,
        )
    except OSError as exc:
        spawn_error = str(exc)
    finally:
        if rules_file is not None:
            rules_file.close()
            rules_file = None
    if proc is not None:
        max_bytes = int(spec["max_capture_bytes"])
        t_out = threading.Thread(
            target=_drain_pipe, args=(proc.stdout, spec["stdout_path"], max_bytes), daemon=True
        )
        t_err = threading.Thread(
            target=_drain_pipe, args=(proc.stderr, spec["stderr_path"], max_bytes), daemon=True
        )
        t_out.start()
        t_err.start()
        timeout_val = spec["timeout_secs"]
        try:
            returncode = int(proc.wait(timeout=None if timeout_val is None else float(timeout_val)))
        except subprocess.TimeoutExpired:
            timed_out = True
            returncode = -1
        attempted_cleanup = True
        cleanup_confirmed = _wait_and_confirm_echild(
            proc.pid,
            timed_out,
            float(spec["cleanup_deadline_secs"]),
        )
        join_timeout = 2.0 if cleanup_confirmed else 0.1
        t_out.join(timeout=join_timeout)
        t_err.join(timeout=join_timeout)
finally:
    if rules_file is not None:
        rules_file.close()
    if proc is not None and not attempted_cleanup:
        _wait_and_confirm_echild(proc.pid, proc.poll() is None, 0.2)
    if proc is not None:
        for st in (proc.stdout, proc.stderr):
            if st is not None:
                try:
                    st.close()
                except OSError:
                    pass

elapsed_ms = max(0, int((time.monotonic_ns() - start_ns) // 1_000_000))
payload = {
    "timed_out": bool(timed_out),
    "returncode": int(returncode),
    "duration_ms": int(elapsed_ms),
    "cleanup_confirmed": bool(cleanup_confirmed),
}
if spawn_error is not None:
    payload["spawn_error"] = spawn_error
sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
sys.stdout.flush()
"""

# Runs inside bwrap as the namespace bridge launcher (PID 2 under bwrap's PID-1 init)
# under python -I -B -c. Starts two hardcoded local loopback TCP listeners forwarding
# strictly to /run/rsia-sock/proxy.sock and /run/rsia-sock/arm.sock, launches the target
# command, and kills remaining namespace processes on exit.
_SANDBOX_PID1_BRIDGE_SCRIPT = r"""
import json, os, signal, socket, subprocess, sys, threading

cfg = json.loads(sys.argv[1])
proxy_port = int(cfg["proxy_port"])
arm_port = int(cfg["arm_port"])
proxy_sock_path = str(cfg["proxy_sock"])
arm_sock_path = str(cfg["arm_sock"])
cmd_argv = list(cfg["argv"])
cwd = str(cfg["cwd"])
stop_event = threading.Event()
listeners = []

def _pump(src, dst):
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def _handle_conn(client, unix_path):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(unix_path)
    except OSError:
        client.close()
        upstream.close()
        return
    t1 = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    try:
        client.close()
    except OSError:
        pass
    try:
        upstream.close()
    except OSError:
        pass

def _accept_loop(srv, unix_path):
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=_handle_conn, args=(conn, unix_path), daemon=True).start()

def _start_listener(port, unix_path):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    listeners.append(srv)
    threading.Thread(target=_accept_loop, args=(srv, unix_path), daemon=True).start()

rc = 1
try:
    _start_listener(proxy_port, proxy_sock_path)
    _start_listener(arm_port, arm_sock_path)
    proc = subprocess.Popen(cmd_argv, cwd=cwd, stdin=subprocess.DEVNULL)
    raw_rc = int(proc.wait())
    rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
finally:
    stop_event.set()
    for srv in listeners:
        try:
            srv.close()
        except OSError:
            pass
    try:
        os.kill(-1, signal.SIGKILL)
    except OSError:
        pass
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
        except ChildProcessError:
            break
        except OSError:
            break

raise SystemExit(rc)
"""


class BwrapIsolationError(Exception):
    """Raised whenever bwrap isolation cannot be established or verified (fail-closed)."""


class BwrapTimeoutError(BwrapIsolationError):
    """Raised when a sandboxed command exceeds timeout_secs."""


class BwrapCleanupError(BwrapIsolationError):
    """Raised when sandbox process teardown (ECHILD) cannot be confirmed; runner must halt."""


@dataclass(frozen=True)
class BwrapEnvironmentRecord:
    schema: str
    bwrap_path: str
    bwrap_version: str
    bwrap_sha256: str
    platform: str
    self_check_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "bwrap_path": self.bwrap_path,
            "bwrap_version": self.bwrap_version,
            "bwrap_sha256": self.bwrap_sha256,
            "platform": self.platform,
            "self_check_ok": self.self_check_ok,
        }


@dataclass(frozen=True)
class BwrapRawResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    duration_ms: int


@dataclass(frozen=True)
class BwrapRunResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    duration_ms: int
    bwrap_env: BwrapEnvironmentRecord


@dataclass(frozen=True)
class BwrapSandboxConfig:
    worktree_dir: Path
    home_dir: Path
    proxy_port: int
    arm_port: int
    bwrap_path: Path = DEFAULT_BWRAP_PATH
    sock_dir: Path | None = None
    ro_bind_paths: tuple[Path, ...] = ()
    forbidden_paths: tuple[Path, ...] = ()
    forbidden_ancestors: tuple[Path, ...] = ()
    env: Mapping[str, str] | None = None
    python_executable: Path | None = None
    timeout_secs: float | None = None
    cleanup_deadline_secs: float = BWRAP_CLEANUP_DEADLINE_SECS


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _strict_json_loads(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_unique_json_pairs,
        parse_constant=lambda tok: (_ for _ in ()).throw(ValueError(f"bad JSON constant: {tok}")),
    )


def _require_linux() -> None:
    if not sys.platform.startswith("linux"):
        raise BwrapIsolationError(
            f"bwrap isolation requires Linux (current platform: {sys.platform!r}); "
            "macOS is supported for offline unit tests only and cannot run isolated or paid evaluations. "
            "See eval/runner/README.md."
        )


def resolve_sandbox_executable(raw_exe: str | Path) -> str:
    """Resolve a host executable path via os.path.realpath so /etc symlinks land directly under /usr.

    Container-local paths (/workspace, /home/sandbox, /run/rsia-sock), nonexistent
    container /tmp paths, and bare command names (no slash) are returned verbatim.
    Existing host entries under /tmp/... are resolved via os.path.realpath so symlinks
    staged under /tmp still resolve to their real host target.
    """
    exe_str = str(raw_exe)
    if not exe_str or "\x00" in exe_str:
        raise BwrapIsolationError(f"invalid executable path: {raw_exe!r}")
    if not os.path.isabs(exe_str):
        return exe_str
    container_prefixes = (
        CONTAINER_WORKSPACE,
        CONTAINER_HOME,
        CONTAINER_SOCK_DIR,
    )
    for prefix in container_prefixes:
        if exe_str == prefix or exe_str.startswith(prefix + "/"):
            return exe_str
    if exe_str == "/tmp":
        return exe_str
    if exe_str.startswith("/tmp/") and not os.path.lexists(exe_str):
        return exe_str
    return os.path.realpath(exe_str)


def validate_bwrap_binary(bwrap_path: Path = DEFAULT_BWRAP_PATH) -> tuple[Path, str, str]:
    """Validate bwrap binary path, reject setuid/symlinks/writable binaries, return (path, version, sha256)."""
    if not isinstance(bwrap_path, Path):
        bwrap_path = Path(bwrap_path)
    if not bwrap_path.is_absolute():
        raise BwrapIsolationError(f"bwrap_path must be an absolute path: {bwrap_path!r}")
    try:
        lst = os.lstat(bwrap_path)
    except FileNotFoundError as exc:
        raise BwrapIsolationError(
            f"bwrap binary not found at {bwrap_path}; install Ubuntu package 'bubblewrap' "
            "(sudo apt-get install -y --no-install-recommends bubblewrap). See eval/runner/README.md."
        ) from exc
    except OSError as exc:
        raise BwrapIsolationError(f"cannot stat bwrap binary {bwrap_path}: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise BwrapIsolationError(f"bwrap_path must not be a symlink: {bwrap_path}")
    if not stat.S_ISREG(lst.st_mode):
        raise BwrapIsolationError(f"bwrap_path must be a regular executable file: {bwrap_path}")
    if lst.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise BwrapIsolationError(
            f"refusing setuid/setgid bwrap binary at {bwrap_path} (mode={oct(lst.st_mode)})"
        )
    if lst.st_mode & 0o022:
        raise BwrapIsolationError(
            f"refusing group- or world-writable bwrap binary at {bwrap_path} (mode={oct(lst.st_mode)})"
        )
    if (lst.st_mode & 0o111) == 0:
        raise BwrapIsolationError(f"bwrap binary is not executable: {bwrap_path}")

    # Open with O_NOFOLLOW and re-verify fstat on the descriptor before hashing.
    try:
        fd = os.open(os.fsencode(str(bwrap_path)), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise BwrapIsolationError(f"cannot open bwrap binary {bwrap_path}: {exc}") from exc
    hasher = hashlib.sha256()
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & (stat.S_ISUID | stat.S_ISGID)):
            raise BwrapIsolationError(f"bwrap binary failed descriptor re-verification: {bwrap_path}")
        if fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino:
            raise BwrapIsolationError(f"bwrap binary changed during verification: {bwrap_path}")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            hasher.update(chunk)
    finally:
        os.close(fd)
    binary_sha256 = hasher.hexdigest()

    try:
        ver_res = subprocess.run(
            [str(bwrap_path), "--version"],
            env={"PATH": DEFAULT_PATH_ENV, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BwrapIsolationError(f"failed running '{bwrap_path} --version': {exc}") from exc
    version_line = (ver_res.stdout or ver_res.stderr or "").strip().splitlines()
    if ver_res.returncode != 0 or not version_line:
        raise BwrapIsolationError(
            f"'{bwrap_path} --version' failed (rc={ver_res.returncode}): {ver_res.stderr.strip()}"
        )
    return bwrap_path, version_line[0].strip(), binary_sha256


def _read_sysctl_flag(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="ascii").strip()
    except OSError:
        return None


def key_syscalls(machine: str | None = None) -> tuple[int, int, int, int]:
    """Return (audit_arch, add_key, request_key, keyctl) for a supported Linux architecture."""
    arch_name = os.uname().machine if machine is None else str(machine)
    entry = SECCOMP_KEY_SYSCALLS.get(arch_name)
    if entry is None:
        raise BwrapIsolationError(
            f"unsupported machine architecture for keyring seccomp filter: {arch_name!r} "
            f"(supported: {sorted(SECCOMP_KEY_SYSCALLS)})"
        )
    return entry


def key_filter(machine: str | None = None) -> bytes:
    """Build a seccomp BPF filter: kill foreign arch, EPERM on x32/keyring/io_uring_setup, ENOSYS on clone3."""
    arch, *key_calls = key_syscalls(machine)
    load, equal, at_least, answer = 0x20, 0x15, 0x35, 0x06
    allow = 0x7FFF0000
    refuse_eperm = 0x00050000 | LINUX_EPERM
    refuse_enosys = 0x00050000 | LINUX_ENOSYS
    kill = 0x80000000
    # x32 ABI syscall numbers on x86_64 start at 0x40000000.
    eperm_tests = [
        (at_least, 0x40000000),
        *((equal, number) for number in key_calls),
        (equal, LINUX_SYSCALL_IO_URING_SETUP),
    ]
    # Layout (13 instructions):
    #   0: LD arch; 1: JEQ arch -> 3; 2: RET KILL; 3: LD nr
    #   4..8: EPERM checks (jt jumps past clone3 + ALLOW + ENOSYS to instruction 12)
    #   9: JEQ clone3 -> 11 (RET ENOSYS, so modern glibc pthread_create falls back to clone)
    #   10: RET ALLOW; 11: RET ENOSYS; 12: RET EPERM
    program = [(load, 0, 0, 4), (equal, 1, 0, arch), (answer, 0, 0, kill), (load, 0, 0, 0)]
    program += [(kind, len(eperm_tests) - n + 2, 0, value) for n, (kind, value) in enumerate(eperm_tests)]
    program += [
        (equal, 1, 0, LINUX_SYSCALL_CLONE3),
        (answer, 0, 0, allow),
        (answer, 0, 0, refuse_enosys),
        (answer, 0, 0, refuse_eperm),
    ]
    return b"".join(struct.pack("=HBBI", *line) for line in program)


def build_base_bwrap_args(
    bwrap_path: Path = DEFAULT_BWRAP_PATH,
    *,
    root_prefix: Path = Path("/"),
) -> list[str]:
    """Single canonical empty-root bwrap base command shared by self-check, runtime, and CI tests.

    Exposes only read-only ``/usr`` plus usr-merge symlinks ``/bin``, ``/lib``,
    ``/lib64`` (never ``/`` or ``/etc``), fresh ``/proc`` with ``/proc/keys`` and
    ``/proc/key-users`` masked by ``/dev/null``, minimal ``/dev``, and ephemeral
    ``/tmp``, with all isolation namespaces (including ``--unshare-cgroup`` and
    ``--hostname sandbox``), ``--disable-userns``, ``--new-session``,
    ``--die-with-parent``, ``--cap-drop ALL``, and ``--clearenv``.
    """
    argv: list[str] = [
        str(bwrap_path),
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--hostname",
        SANDBOX_HOSTNAME,
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
    ]
    usr_path = root_prefix / "usr"
    if usr_path.is_dir() and not usr_path.is_symlink():
        argv.extend(["--ro-bind", os.path.realpath(usr_path), "/usr"])
    else:
        argv.extend(["--ro-bind", "/usr", "/usr"])

    for name in ("bin", "lib", "lib64"):
        entry = root_prefix / name
        if entry.is_symlink():
            target = os.readlink(entry)
            if target in (f"usr/{name}", f"/usr/{name}"):
                argv.extend(["--symlink", f"usr/{name}", f"/{name}"])
            else:
                resolved = os.path.realpath(entry)
                if os.path.isdir(resolved):
                    argv.extend(["--ro-bind", resolved, f"/{name}"])
                else:
                    argv.extend(["--symlink", f"usr/{name}", f"/{name}"])
        elif entry.is_dir():
            argv.extend(["--ro-bind", os.path.realpath(entry), f"/{name}"])
        else:
            argv.extend(["--symlink", f"usr/{name}", f"/{name}"])

    argv.extend(
        [
            "--proc",
            "/proc",
            "--ro-bind",
            "/dev/null",
            "/proc/keys",
            "--ro-bind",
            "/dev/null",
            "/proc/key-users",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
    )
    return argv


def build_self_check_argv(bwrap_path: Path = DEFAULT_BWRAP_PATH) -> list[str]:
    """Single canonical bwrap namespace self-check command shared by CI and runtime."""
    true_exe = resolve_sandbox_executable("/usr/bin/true")
    return [*build_base_bwrap_args(bwrap_path), "--remount-ro", "/", "--", true_exe]


def format_self_check_failure(
    *,
    bwrap_path: Path,
    returncode: int,
    stderr_text: str,
    apparmor_restrict_flag: str | None = None,
    unpriv_userns_clone_flag: str | None = None,
) -> str:
    """Build an explicit diagnostic for bwrap self-check failures, including AppArmor setup steps."""
    detail = stderr_text.strip() or f"exit status {returncode}"
    low = detail.lower()
    hints: list[str] = []
    if unpriv_userns_clone_flag == "0":
        hints.append(
            "Kernel has kernel.unprivileged_userns_clone=0; enable unprivileged user namespaces "
            "or run on a supported Linux evaluation host (see eval/runner/README.md)."
        )
    if apparmor_restrict_flag == "1" or any(
        needle in low
        for needle in (
            "permission denied",
            "operation not permitted",
            "uid map",
            "rtm_newaddr",
            "user namespace",
            "apparmor",
        )
    ):
        hints.append(APPARMOR_REMEDIATION)
    if not hints:
        hints.append(
            "Verify bubblewrap >= 0.8 and Linux user/mount/net/pid/ipc/uts namespace support; "
            "see eval/runner/README.md."
        )
    return (
        f"bwrap sandbox self-check failed using {bwrap_path} (rc={returncode}): {detail}\n"
        + "\n".join(hints)
    )


def _parse_supervisor_result(returncode: int, stdout_bytes: bytes) -> dict[str, Any]:
    """Strictly validate supervisor exit code and single-line JSON pipe output."""
    if returncode != 0:
        raise BwrapCleanupError(f"bwrap host supervisor exited non-zero (rc={returncode})")
    if not stdout_bytes or b"\r" in stdout_bytes:
        raise BwrapCleanupError("bwrap host supervisor produced empty or CR-containing output")
    raw_lines = stdout_bytes.split(b"\n")
    if len(raw_lines) == 1 and raw_lines[0]:
        line_bytes = raw_lines[0]
    elif len(raw_lines) == 2 and raw_lines[0] and raw_lines[1] == b"":
        line_bytes = raw_lines[0]
    else:
        raise BwrapCleanupError("bwrap host supervisor output must be exactly one line")
    try:
        obj = _strict_json_loads(line_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BwrapCleanupError(f"bwrap host supervisor output is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise BwrapCleanupError("bwrap host supervisor output must be a JSON object")
    if "spawn_error" in obj:
        if set(obj) != (_SUPERVISOR_RESULT_KEYS | {"spawn_error"}) or type(obj["spawn_error"]) is not str:
            raise BwrapCleanupError("bwrap host supervisor spawn_error payload is malformed")
        raise BwrapIsolationError(f"failed to execute bwrap binary: {obj['spawn_error']}")
    if set(obj) != _SUPERVISOR_RESULT_KEYS:
        raise BwrapCleanupError("bwrap host supervisor output keys do not match expected schema")
    if (
        type(obj["timed_out"]) is not bool
        or type(obj["returncode"]) is not int
        or type(obj["duration_ms"]) is not int
        or obj["duration_ms"] < 0
        or type(obj["cleanup_confirmed"]) is not bool
    ):
        raise BwrapCleanupError("bwrap host supervisor output field types are invalid")
    if not obj["cleanup_confirmed"]:
        raise BwrapCleanupError("bwrap host supervisor did not confirm ECHILD descendant cleanup")
    return obj


def run_raw_bwrap_supervised(
    bwrap_argv: Sequence[str],
    *,
    timeout_secs: float | None = 60.0,
    cleanup_deadline_secs: float = BWRAP_CLEANUP_DEADLINE_SECS,
    seccomp_bpf: bytes | None = None,
) -> BwrapRawResult:
    """Execute a bwrap argv under the Linux PR_SET_CHILD_SUBREAPER host supervisor.

    Always spawns ``bwrap`` with an empty environment (``env={}``), stdin bound to
    ``/dev/null``, stdout/stderr attached to pipes (zero host file descriptors leaked),
    and attaches the keyring-blocking seccomp BPF filter (default: ``key_filter()``)
    via ``--seccomp <fd>`` + ``pass_fds=(fd,)``.

    Guarantees that all processes inside the sandbox PID namespace have exited
    and been reaped (confirmed twice via ECHILD) before returning. Raises
    ``BwrapCleanupError`` if teardown cannot be confirmed within the deadline,
    or ``BwrapTimeoutError`` if ``timeout_secs`` expired and teardown succeeded.
    """
    _require_linux()
    if cleanup_deadline_secs <= 0:
        raise ValueError("cleanup_deadline_secs must be positive")
    if timeout_secs is not None and timeout_secs <= 0:
        raise ValueError("timeout_secs must be positive or None")
    argv_list = list(bwrap_argv)
    if "--" not in argv_list:
        raise BwrapIsolationError("bwrap_argv must contain '--' separator before command")

    bpf_bytes = key_filter() if seccomp_bpf is None else seccomp_bpf
    if not bpf_bytes:
        raise BwrapIsolationError("seccomp_bpf must be non-empty")

    outer_deadline = (
        None
        if timeout_secs is None
        else float(timeout_secs) + float(cleanup_deadline_secs) + float(_OUTER_GRACE_SECS)
    )
    sup_env = {
        "PATH": DEFAULT_PATH_ENV,
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    with tempfile.TemporaryDirectory(prefix="rsia-bwrap-io-") as io_tmp:
        out_path = Path(io_tmp) / "stdout.bin"
        err_path = Path(io_tmp) / "stderr.bin"
        spec_bytes = json.dumps(
            {
                "argv": argv_list,
                # bwrap itself is PID 1 inside the sandbox and its own environment is readable
                # via /proc/1/environ, so always start bwrap with an empty environment.
                "env": {},
                "seccomp_bpf_b64": base64.b64encode(bpf_bytes).decode("ascii"),
                "stdout_path": str(out_path),
                "stderr_path": str(err_path),
                "max_capture_bytes": MAX_CAPTURE_BYTES,
                "timeout_secs": None if timeout_secs is None else float(timeout_secs),
                "cleanup_deadline_secs": float(cleanup_deadline_secs),
            },
            separators=(",", ":"),
        ).encode("utf-8")

        with subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", _HOST_BWRAP_SUPERVISOR_SCRIPT],
            env=sup_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        ) as sup_proc:
            try:
                sup_stdout, _ = sup_proc.communicate(input=spec_bytes, timeout=outer_deadline)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(sup_proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    sup_proc.kill()
                except OSError:
                    pass
                try:
                    sup_proc.wait(timeout=5.0)
                except Exception:
                    pass
                raise BwrapCleanupError(
                    f"bwrap host supervisor exceeded outer deadline ({outer_deadline}s); descendants unconfirmed"
                ) from exc
            sup_rc = int(sup_proc.returncode)

        res = _parse_supervisor_result(sup_rc, sup_stdout)
        if res["timed_out"]:
            raise BwrapTimeoutError(f"sandboxed command timed out after {timeout_secs}s")
        stdout_b = b""
        stderr_b = b""
        if out_path.is_file():
            with open(out_path, "rb") as fh_out:
                stdout_b = fh_out.read(MAX_CAPTURE_BYTES)
        if err_path.is_file():
            with open(err_path, "rb") as fh_err:
                stderr_b = fh_err.read(MAX_CAPTURE_BYTES)
        return BwrapRawResult(
            returncode=int(res["returncode"]),
            stdout=stdout_b,
            stderr=stderr_b,
            duration_ms=int(res["duration_ms"]),
        )


def self_check_bwrap(bwrap_path: Path = DEFAULT_BWRAP_PATH) -> BwrapEnvironmentRecord:
    """Verify Linux host + non-setuid bwrap binary + unprivileged namespaces; fail closed."""
    _require_linux()
    validated_path, version, sha256 = validate_bwrap_binary(bwrap_path)
    argv = build_self_check_argv(validated_path)
    try:
        res = run_raw_bwrap_supervised(argv, timeout_secs=15.0)
    except BwrapIsolationError:
        raise
    except OSError as exc:
        raise BwrapIsolationError(f"bwrap self-check execution failed: {exc}") from exc

    if res.returncode != 0:
        msg = format_self_check_failure(
            bwrap_path=validated_path,
            returncode=res.returncode,
            stderr_text=(res.stderr or res.stdout).decode("utf-8", errors="replace"),
            apparmor_restrict_flag=_read_sysctl_flag(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
            ),
            unpriv_userns_clone_flag=_read_sysctl_flag(
                "/proc/sys/kernel/unprivileged_userns_clone"
            ),
        )
        raise BwrapIsolationError(msg)

    return BwrapEnvironmentRecord(
        schema=BWRAP_ENV_RECORD_SCHEMA,
        bwrap_path=str(validated_path),
        bwrap_version=version,
        bwrap_sha256=sha256,
        platform=sys.platform,
        self_check_ok=True,
    )


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


def _resolve_existing_path(raw: Path, label: str) -> Path:
    if not isinstance(raw, Path):
        raw = Path(raw)
    if not raw.is_absolute():
        raise BwrapIsolationError(f"{label} must be an absolute path: {raw!r}")
    resolved = Path(os.path.realpath(raw))
    if not resolved.exists():
        raise BwrapIsolationError(f"{label} does not exist (resolved={resolved}): {raw}")
    if resolved == Path("/"):
        raise BwrapIsolationError(f"refusing to mount filesystem root '/': {label}")
    return resolved


def validate_mount_sources(
    *,
    worktree_dir: Path,
    home_dir: Path,
    sock_dir: Path,
    ro_bind_paths: Sequence[Path],
    forbidden_paths: Sequence[Path],
    forbidden_ancestors: Sequence[Path] = (),
) -> tuple[Path, Path, Path, tuple[Path, ...]]:
    """Resolve symlinks on every mount source and reject any overlap with forbidden paths."""
    res_worktree = _resolve_existing_path(worktree_dir, "worktree_dir")
    res_home = _resolve_existing_path(home_dir, "home_dir")
    res_sock = _resolve_existing_path(sock_dir, "sock_dir")
    if not res_worktree.is_dir():
        raise BwrapIsolationError(f"worktree_dir must be a directory: {res_worktree}")
    if not res_home.is_dir():
        raise BwrapIsolationError(f"home_dir must be a directory: {res_home}")
    if not res_sock.is_dir():
        raise BwrapIsolationError(f"sock_dir must be a directory: {res_sock}")

    if _paths_overlap(res_worktree, res_home):
        raise BwrapIsolationError("worktree_dir and home_dir must not overlap")
    if _paths_overlap(res_worktree, res_sock) or _paths_overlap(res_home, res_sock):
        raise BwrapIsolationError("sock_dir must be disjoint from worktree_dir and home_dir")

    resolved_forbidden: list[Path] = [Path(os.path.realpath(Path(p))) for p in forbidden_paths]
    resolved_ancestors: list[Path] = [Path(os.path.realpath(Path(p))) for p in forbidden_ancestors]

    resolved_host_home: Path | None = None
    host_home = os.environ.get("HOME")
    if host_home:
        resolved_host_home = Path(os.path.realpath(host_home))
        for sensitive in (".ssh", ".aws", ".gnupg", ".netrc", ".git-credentials", ".config"):
            resolved_forbidden.append(Path(os.path.realpath(resolved_host_home / sensitive)))

    def _check_against_strict_forbidden(src: Path, label: str) -> None:
        for forb in resolved_forbidden:
            if _paths_overlap(src, forb):
                raise BwrapIsolationError(
                    f"mount source {label} ({src}) overlaps forbidden path ({forb})"
                )
        if resolved_host_home is not None and (
            src == resolved_host_home or src in resolved_host_home.parents
        ):
            raise BwrapIsolationError(
                f"mount source {label} ({src}) cannot expose host HOME ({resolved_host_home})"
            )

    for leaf, label in (
        (res_worktree, "worktree_dir"),
        (res_home, "home_dir"),
        (res_sock, "sock_dir"),
    ):
        _check_against_strict_forbidden(leaf, label)
        for anc in resolved_ancestors:
            if leaf == anc or leaf in anc.parents:
                raise BwrapIsolationError(
                    f"mount source {label} ({leaf}) cannot be or contain forbidden ancestor ({anc})"
                )

    resolved_ro: list[Path] = []
    seen_ro: set[Path] = set()
    for idx, raw_ro in enumerate(ro_bind_paths):
        r_path = _resolve_existing_path(raw_ro, f"ro_bind_paths[{idx}]")
        _check_against_strict_forbidden(r_path, f"ro_bind_paths[{idx}]")
        for anc in resolved_ancestors:
            if _paths_overlap(r_path, anc):
                raise BwrapIsolationError(
                    f"ro_bind_paths[{idx}] ({r_path}) overlaps forbidden ancestor ({anc})"
                )
        for leaf_name, leaf_p in (
            ("worktree_dir", res_worktree),
            ("home_dir", res_home),
            ("sock_dir", res_sock),
        ):
            if _paths_overlap(r_path, leaf_p):
                raise BwrapIsolationError(
                    f"ro_bind_paths[{idx}] ({r_path}) overlaps {leaf_name} ({leaf_p})"
                )
        if r_path not in seen_ro:
            seen_ro.add(r_path)
            resolved_ro.append(r_path)

    return res_worktree, res_home, res_sock, tuple(resolved_ro)


def validate_sandbox_env(
    *,
    proxy_port: int,
    arm_port: int,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an empty-start sandbox environment containing only allowlisted keys."""
    if type(proxy_port) is not int or not (1 <= proxy_port <= 65535):
        raise BwrapIsolationError(f"proxy_port must be 1..65535, got {proxy_port!r}")
    if type(arm_port) is not int or not (1 <= arm_port <= 65535):
        raise BwrapIsolationError(f"arm_port must be 1..65535, got {arm_port!r}")
    if proxy_port == arm_port:
        raise BwrapIsolationError("proxy_port and arm_port must be distinct")

    proxy_url = f"http://127.0.0.1:{proxy_port}"
    no_proxy = f"127.0.0.1:{arm_port}"
    env: dict[str, str] = {
        "PATH": DEFAULT_PATH_ENV,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": CONTAINER_HOME,
        "XDG_CONFIG_HOME": f"{CONTAINER_HOME}/.config",
        "TMPDIR": "/tmp",
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
        "RSIA_AGENT_TOKEN_FILE": f"{CONTAINER_HOME}/.config/rsia-harness/agent.token",
        "RSIA_EVAL_SANDBOX": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    locked = frozenset(
        {
            "HOME",
            "XDG_CONFIG_HOME",
            "TMPDIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "RSIA_AGENT_TOKEN_FILE",
            "RSIA_EVAL_SANDBOX",
        }
    )
    if extra_env:
        for k, v in extra_env.items():
            if type(k) is not str or k not in ALLOWED_SANDBOX_ENV_KEYS:
                raise BwrapIsolationError(f"environment key not in sandbox allowlist: {k!r}")
            if k in locked:
                raise BwrapIsolationError(f"cannot override locked sandbox environment key: {k!r}")
            if type(v) is not str or "\x00" in v:
                raise BwrapIsolationError(f"invalid environment value for {k!r}")
            env[k] = v
    return env


class HostTwoPortSocketBridge:
    """Host-side Unix-domain-to-loopback-TCP forwarder with two hardcoded targets.

    Exposes exactly two sockets inside ``sock_dir``:
      - ``proxy.sock`` -> strictly ``("127.0.0.1", proxy_port)``
      - ``arm.sock``   -> strictly ``("127.0.0.1", arm_port)``

    Never parses or reads target addresses from sandbox traffic.
    """

    def __init__(self, *, sock_dir: Path, proxy_port: int, arm_port: int) -> None:
        if type(proxy_port) is not int or not (1 <= proxy_port <= 65535):
            raise BwrapIsolationError(f"proxy_port must be 1..65535, got {proxy_port!r}")
        if type(arm_port) is not int or not (1 <= arm_port <= 65535):
            raise BwrapIsolationError(f"arm_port must be 1..65535, got {arm_port!r}")
        if proxy_port == arm_port:
            raise BwrapIsolationError("proxy_port and arm_port must be distinct")
        if sock_dir.is_symlink() or not sock_dir.is_dir():
            raise BwrapIsolationError(f"sock_dir must be an existing real directory: {sock_dir}")
        os.chmod(sock_dir, 0o700)

        self.sock_dir = Path(os.path.realpath(sock_dir))
        self.proxy_port = proxy_port
        self.arm_port = arm_port
        self.proxy_sock_path = self.sock_dir / PROXY_SOCK_NAME
        self.arm_sock_path = self.sock_dir / ARM_SOCK_NAME

        for sp in (self.proxy_sock_path, self.arm_sock_path):
            encoded = os.fsencode(str(sp))
            if len(encoded) > MAX_UNIX_SOCK_PATH_BYTES:
                raise BwrapIsolationError(
                    f"Unix socket path exceeds {MAX_UNIX_SOCK_PATH_BYTES} bytes ({len(encoded)}): {sp}"
                )
            if sp.exists() or sp.is_symlink():
                raise BwrapIsolationError(f"socket path already exists: {sp}")

        self._stop = threading.Event()
        self._servers: list[tuple[socket.socket, int]] = []
        self._loop_thread: threading.Thread | None = None
        self._threads: list[threading.Thread] = []
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self._closed = False

    def start(self) -> None:
        try:
            for sp, port in (
                (self.proxy_sock_path, self.proxy_port),
                (self.arm_sock_path, self.arm_port),
            ):
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(sp))
                os.chmod(sp, 0o600)
                srv.listen(64)
                srv.setblocking(False)
                self._servers.append((srv, port))
            loop_t = threading.Thread(target=self._serve, name="rsia-bwrap-bridge", daemon=True)
            self._loop_thread = loop_t
            loop_t.start()
        except Exception:
            self.close()
            raise

    def _track(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_sockets.add(sock)

    def _untrack_close(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_sockets.discard(sock)
        try:
            sock.close()
        except OSError:
            pass

    def _pump(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while not self._stop.is_set():
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_client(self, client: socket.socket, target_port: int) -> None:
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._track(client)
        self._track(upstream)
        try:
            upstream.settimeout(10.0)
            upstream.connect(("127.0.0.1", target_port))
            upstream.settimeout(None)
            client.settimeout(None)
        except OSError:
            self._untrack_close(client)
            self._untrack_close(upstream)
            return
        t1 = threading.Thread(target=self._pump, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=self._pump, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self._untrack_close(client)
        self._untrack_close(upstream)

    def _serve(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            for srv, port in self._servers:
                if self._stop.is_set() or srv.fileno() < 0:
                    return
                try:
                    sel.register(srv, selectors.EVENT_READ, data=port)
                except (OSError, ValueError):
                    return
            while not self._stop.is_set():
                try:
                    events = sel.select(timeout=0.05)
                except (OSError, ValueError):
                    break
                for key, _ in events:
                    srv = key.fileobj
                    assert isinstance(srv, socket.socket)
                    target_port = int(key.data)
                    try:
                        conn, _ = srv.accept()
                    except OSError:
                        continue
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(conn, target_port),
                        daemon=True,
                    )
                    with self._active_lock:
                        self._threads.append(t)
                    t.start()
        finally:
            sel.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if self._loop_thread is not None:
            self._loop_thread.join(timeout=2.0)
        for srv, _ in self._servers:
            try:
                srv.close()
            except OSError:
                pass
        with self._active_lock:
            active = list(self._active_sockets)
            client_threads = list(self._threads)
        for sock in active:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        for t in client_threads:
            t.join(timeout=2.0)
        for sp in (self.proxy_sock_path, self.arm_sock_path):
            try:
                sp.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> HostTwoPortSocketBridge:
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _detect_python_runtime_ro_binds(
    python_exe: Path,
    *,
    include_host_base_prefix: bool = False,
) -> tuple[Path, ...]:
    """Return read-only runtime directories required for python_exe outside /usr."""
    resolved = Path(os.path.realpath(python_exe))
    if resolved == Path("/usr") or Path("/usr") in resolved.parents:
        return ()
    candidates: list[Path] = [resolved.parent.parent]
    if include_host_base_prefix:
        candidates.append(Path(os.path.realpath(sys.base_prefix)))
    mounts: list[Path] = []
    for candidate in candidates:
        if candidate == Path("/") or candidate == Path("/usr") or Path("/usr") in candidate.parents:
            continue
        if candidate.is_dir() and candidate not in mounts:
            mounts.append(candidate)
    return tuple(mounts)


def build_bwrap_argv(
    *,
    config: BwrapSandboxConfig,
    command_argv: Sequence[str],
    resolved_worktree: Path,
    resolved_home: Path,
    resolved_sock_dir: Path,
    resolved_ro_binds: Sequence[Path],
    sandbox_env: Mapping[str, str],
    python_exe: Path,
    root_prefix: Path = Path("/"),
) -> list[str]:
    """Build complete empty-root bwrap argv from the single shared base command builder."""
    if not command_argv or not all(type(x) is str and bool(x) for x in command_argv):
        raise BwrapIsolationError("command_argv must be a non-empty sequence of non-empty strings")

    resolved_cmd = [resolve_sandbox_executable(command_argv[0]), *command_argv[1:]]
    resolved_python = resolve_sandbox_executable(python_exe)

    argv: list[str] = build_base_bwrap_args(config.bwrap_path, root_prefix=root_prefix)
    for k in sorted(sandbox_env):
        argv.extend(["--setenv", k, sandbox_env[k]])
    for ro_path in resolved_ro_binds:
        argv.extend(["--ro-bind", str(ro_path), str(ro_path)])

    argv.extend(
        [
            "--ro-bind",
            str(resolved_sock_dir),
            CONTAINER_SOCK_DIR,
            "--bind",
            str(resolved_worktree),
            CONTAINER_WORKSPACE,
            "--bind",
            str(resolved_home),
            CONTAINER_HOME,
            "--chdir",
            CONTAINER_WORKSPACE,
            "--remount-ro",
            "/",
        ]
    )

    bridge_cfg = json.dumps(
        {
            "proxy_port": config.proxy_port,
            "arm_port": config.arm_port,
            "proxy_sock": f"{CONTAINER_SOCK_DIR}/{PROXY_SOCK_NAME}",
            "arm_sock": f"{CONTAINER_SOCK_DIR}/{ARM_SOCK_NAME}",
            "argv": resolved_cmd,
            "cwd": CONTAINER_WORKSPACE,
        },
        separators=(",", ":"),
    )
    argv.extend(["--", resolved_python, "-I", "-B", "-c", _SANDBOX_PID1_BRIDGE_SCRIPT, bridge_cfg])
    return argv


def run_in_bwrap_sandbox(
    config: BwrapSandboxConfig,
    command_argv: Sequence[str],
) -> BwrapRunResult:
    """Run command_argv inside a kernel-isolated Linux bwrap sandbox and confirm ECHILD teardown."""
    env_record = self_check_bwrap(config.bwrap_path)
    python_exe = Path(resolve_sandbox_executable(config.python_executable or Path(sys.executable)))
    all_ro_binds = tuple(config.ro_bind_paths) + _detect_python_runtime_ro_binds(
        python_exe,
        include_host_base_prefix=(config.python_executable is None),
    )

    owned_sock_tmp: tempfile.TemporaryDirectory[str] | None = None
    if config.sock_dir is None:
        owned_sock_tmp = tempfile.TemporaryDirectory(prefix="rsia-sock-")
        sock_dir_raw = Path(owned_sock_tmp.name)
    else:
        sock_dir_raw = config.sock_dir

    try:
        res_worktree, res_home, res_sock, res_ro = validate_mount_sources(
            worktree_dir=config.worktree_dir,
            home_dir=config.home_dir,
            sock_dir=sock_dir_raw,
            ro_bind_paths=all_ro_binds,
            forbidden_paths=config.forbidden_paths,
            forbidden_ancestors=config.forbidden_ancestors,
        )
        sandbox_env = validate_sandbox_env(
            proxy_port=config.proxy_port,
            arm_port=config.arm_port,
            extra_env=config.env,
        )
        bwrap_argv = build_bwrap_argv(
            config=config,
            command_argv=command_argv,
            resolved_worktree=res_worktree,
            resolved_home=res_home,
            resolved_sock_dir=res_sock,
            resolved_ro_binds=res_ro,
            sandbox_env=sandbox_env,
            python_exe=python_exe,
        )

        with HostTwoPortSocketBridge(
            sock_dir=res_sock,
            proxy_port=config.proxy_port,
            arm_port=config.arm_port,
        ):
            raw = run_raw_bwrap_supervised(
                bwrap_argv,
                timeout_secs=config.timeout_secs,
                cleanup_deadline_secs=config.cleanup_deadline_secs,
            )
        return BwrapRunResult(
            returncode=raw.returncode,
            stdout=raw.stdout,
            stderr=raw.stderr,
            duration_ms=raw.duration_ms,
            bwrap_env=env_record,
        )
    finally:
        if owned_sock_tmp is not None:
            owned_sock_tmp.cleanup()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Linux bubblewrap (bwrap) sandbox isolation self-check CLI."
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Validate /usr/bin/bwrap and run the canonical unprivileged namespace self-check.",
    )
    parser.add_argument(
        "--bwrap-path",
        type=Path,
        default=DEFAULT_BWRAP_PATH,
        help="Absolute path to non-setuid bwrap binary (default: /usr/bin/bwrap).",
    )
    args = parser.parse_args(argv)
    if not args.self_check:
        parser.error("specify --self-check")
    try:
        record = self_check_bwrap(args.bwrap_path)
    except BwrapIsolationError as exc:
        print(f"bwrap self-check failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(record.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
