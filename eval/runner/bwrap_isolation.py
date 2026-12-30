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
plan2:D-85, plan2:D-96, plan2:D-116, plan2:D-121, plan2:RV-101, plan2:RV-104,
and plan2:LC-02a.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None  # type: ignore[assignment]
import selectors
import shutil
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
DEFAULT_TMPFS_TMP_SIZE_BYTES = 512 * 1024 * 1024
DEFAULT_TMPFS_DEV_SHM_SIZE_BYTES = 64 * 1024 * 1024
DEFAULT_TMPFS_HOME_SIZE_BYTES = 128 * 1024 * 1024
MAX_TMPFS_HOME_SIZE_BYTES = 512 * 1024 * 1024
DEFAULT_BRIDGE_MAX_CONNS = 64
MAX_BRIDGE_MAX_CONNS = 256
_SECRET_PATH_PREFIXES = ("sk-", "ghp_", "gho_", "github_pat_", "AIza", "xoxb-", "AKIA")
DEFAULT_PATH_ENV = "/usr/bin:/bin"
DEFAULT_SANDBOX_TIMEOUT_SECS = 600.0
MAX_SANDBOX_TIMEOUT_SECS = 3600.0
BWRAP_CLEANUP_DEADLINE_SECS = 10.0
MAX_CLEANUP_DEADLINE_SECS = 120.0
_OUTER_GRACE_SECS = 15.0
_SUPERVISOR_RESULT_KEYS = frozenset(
    {"timed_out", "returncode", "duration_ms", "cleanup_confirmed"}
)
_SUPERVISOR_OPTIONAL_KEYS = frozenset(
    {"spawn_error", "bridge_started", "bridge_error", "bridge_spawn_errno"}
)

# Linux audit architecture + (add_key, request_key, keyctl) syscall numbers.
# Kernel keyrings are not namespaced: without this seccomp filter a sandboxed
# process can read keys from the launcher's session keyring.
SECCOMP_KEY_SYSCALLS: Mapping[str, tuple[int, int, int, int]] = {
    "x86_64": (0xC000003E, 248, 249, 250),
    "aarch64": (0xC00000B7, 217, 218, 219),
}
# Per-architecture (socket, socketpair) syscall numbers for address-family allowlisting.
SECCOMP_SOCKET_SYSCALLS: Mapping[str, tuple[int, int]] = {
    "x86_64": (41, 53),
    "aarch64": (198, 199),
}
# Unified Linux syscall numbers (identical on x86_64 and aarch64) and Linux ABI constants.
LINUX_SYSCALL_IO_URING_SETUP = 425
LINUX_SYSCALL_CLONE3 = 435
LINUX_EPERM = 1
LINUX_ENOSYS = 38
LINUX_EAFNOSUPPORT = 97
LINUX_AF_UNIX = 1
LINUX_AF_INET = 2
LINUX_AF_INET6 = 10
ALLOWED_SANDBOX_SOCKET_FAMILIES = (LINUX_AF_UNIX, LINUX_AF_INET, LINUX_AF_INET6)

ALLOWED_NO_BRIDGE_ENV_KEYS = frozenset(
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
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "TMPDIR",
        "RSIA_EVAL_SANDBOX",
    }
)

ALLOWED_SANDBOX_ENV_KEYS = ALLOWED_NO_BRIDGE_ENV_KEYS | frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
        "RSIA_AGENT_TOKEN_FILE",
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

# Self-check probe executed inside the canonical bwrap sandbox during startup
# self-check: verifies /proc/sys, /proc/sysrq-trigger, /proc/irq, and /proc/bus
# cannot be opened for write or created, AF_VSOCK is rejected with EAFNOSUPPORT,
# and allowlisted AF_UNIX/AF_INET sockets remain functional.
_SELF_CHECK_PROBE_SCRIPT = r"""
import errno, os, socket, sys

for path in (
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/vm/drop_caches",
    "/proc/sys/rsia_ro_probe",
    "/proc/sysrq-trigger",
    "/proc/irq/rsia_ro_probe",
    "/proc/bus/rsia_ro_probe",
):
    try:
        fd = os.open(path, os.O_WRONLY)
    except OSError:
        pass
    else:
        os.close(fd)
        sys.stderr.write(f"self-check failed: writable proc path {path}\n")
        raise SystemExit(11)
    if path.endswith("rsia_ro_probe"):
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        except OSError:
            pass
        else:
            os.close(fd)
            sys.stderr.write(f"self-check failed: creatable proc path {path}\n")
            raise SystemExit(12)

af_vsock = getattr(socket, "AF_VSOCK", 40)
try:
    s = socket.socket(af_vsock, socket.SOCK_STREAM, 0)
except OSError as exc:
    if exc.errno != errno.EAFNOSUPPORT:
        sys.stderr.write(
            f"self-check failed: AF_VSOCK returned errno {exc.errno}, "
            f"expected EAFNOSUPPORT ({errno.EAFNOSUPPORT})\n"
        )
        raise SystemExit(13)
else:
    s.close()
    sys.stderr.write("self-check failed: AF_VSOCK socket unexpectedly succeeded\n")
    raise SystemExit(14)

for fam in (socket.AF_UNIX, socket.AF_INET):
    with socket.socket(fam, socket.SOCK_STREAM):
        pass
"""

# Host-side isolated supervisor (python -I -B -c) that enables PR_SET_CHILD_SUBREAPER
# and PR_SET_PDEATHSIG on Linux (plus an OS parent-death watcher pipe) before spawning
# bwrap. If the parent runner is killed, the supervisor immediately kills bwrap and
# reaps all remaining namespace descendants until ECHILD is confirmed twice.
_HOST_BWRAP_SUPERVISOR_SCRIPT = r"""
import base64, ctypes, json, os, signal, subprocess, sys, tempfile, threading, time

spec = json.loads(sys.stdin.buffer.read().decode("utf-8"))
parent_dead = threading.Event()
proc_lock = threading.Lock()
proc_ref = [None]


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


def _trigger_parent_death(_signum=None, _frame=None):
    parent_dead.set()
    with proc_lock:
        active = proc_ref[0]
    if active is not None:
        _kill_pid_and_pgrp(active.pid, os.getpgrp())


signal.signal(signal.SIGTERM, _trigger_parent_death)

if sys.platform.startswith("linux"):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER = 36
        sys.exit(2)
    if libc.prctl(1, int(signal.SIGTERM), 0, 0, 0) != 0:  # PR_SET_PDEATHSIG = 1
        sys.exit(2)
    if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE = 4
        sys.exit(2)

expected_ppid = spec.get("parent_pid")
if expected_ppid is not None and os.getppid() != int(expected_ppid):
    parent_dead.set()

parent_watch_fd = spec.get("parent_watch_fd")
if parent_watch_fd is not None:
    parent_watch_fd = int(parent_watch_fd)
    try:
        os.set_inheritable(parent_watch_fd, False)
    except OSError:
        pass

    def _watch_parent_pipe(fd):
        try:
            while True:
                chunk = os.read(fd, 16)
                if not chunk:
                    break
        except OSError:
            pass
        finally:
            _trigger_parent_death()
            try:
                os.close(fd)
            except OSError:
                pass

    threading.Thread(target=_watch_parent_pipe, args=(parent_watch_fd,), daemon=True).start()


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


def _drain_status_fd(r_fd, holder):
    chunks = []
    remaining = 4096
    try:
        while remaining > 0:
            data = os.read(r_fd, remaining)
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
    except OSError:
        pass
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass
    holder.append(b"".join(chunks))


start_ns = time.monotonic_ns()
timed_out = False
returncode = -1
cleanup_confirmed = False
attempted_cleanup = False
spawn_error = None
require_bridge_status = bool(spec.get("require_bridge_status", False))
bridge_started = None
bridge_error = None
bridge_spawn_errno = None
proc = None
t_out = None
t_err = None
t_status = None
status_holder = []
status_r = None
status_w = None
rules_file = None
try:
    if parent_dead.is_set():
        sys.exit(3)
    argv = list(spec["argv"])
    pass_fds_list = []
    seccomp_b64 = spec.get("seccomp_bpf_b64")
    if seccomp_b64 is not None:
        if "--" not in argv:
            raise ValueError("bwrap argv missing '--' separator")
        sep_idx = argv.index("--")
        rules_file = tempfile.TemporaryFile()
        rules_file.write(base64.b64decode(seccomp_b64.encode("ascii")))
        rules_file.seek(0)
        argv = [*argv[:sep_idx], "--seccomp", str(rules_file.fileno()), *argv[sep_idx:]]
        pass_fds_list.append(rules_file.fileno())
    if require_bridge_status:
        status_r, status_w = os.pipe()
        bridge_cfg = json.loads(argv[-1])
        bridge_cfg["status_fd"] = int(status_w)
        argv[-1] = json.dumps(bridge_cfg, separators=(",", ":"))
        pass_fds_list.append(status_w)
        t_status = threading.Thread(
            target=_drain_status_fd, args=(status_r, status_holder), daemon=True
        )
        t_status.start()
        status_r = None
    pass_fds = tuple(pass_fds_list)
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
        with proc_lock:
            proc_ref[0] = proc
        if parent_dead.is_set():
            _kill_pid_and_pgrp(proc.pid, os.getpgrp())
    except OSError as exc:
        spawn_error = str(exc)
    finally:
        if rules_file is not None:
            rules_file.close()
            rules_file = None
        if status_w is not None:
            try:
                os.close(status_w)
            except OSError:
                pass
            status_w = None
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
        timeout_val = float(spec["timeout_secs"])
        try:
            returncode = int(proc.wait(timeout=timeout_val))
        except subprocess.TimeoutExpired:
            timed_out = True
            returncode = -1
        attempted_cleanup = True
        cleanup_confirmed = _wait_and_confirm_echild(
            proc.pid,
            timed_out or parent_dead.is_set(),
            float(spec["cleanup_deadline_secs"]),
        )
        join_timeout = 2.0 if cleanup_confirmed else 0.1
        t_out.join(timeout=join_timeout)
        t_err.join(timeout=join_timeout)
        if t_status is not None:
            t_status.join(timeout=join_timeout)
    elif t_status is not None:
        t_status.join(timeout=0.5)
    if require_bridge_status:
        raw_status = status_holder[0] if status_holder else b""
        bridge_started = False
        if raw_status:
            try:
                st_line = raw_status.splitlines()[0].decode("utf-8")
                st_obj = json.loads(st_line)
                if isinstance(st_obj, dict) and type(st_obj.get("started")) is bool:
                    bridge_started = st_obj["started"]
                    if not bridge_started:
                        bridge_error = str(st_obj.get("error") or "sandbox bridge startup failed")
                        raw_se = st_obj.get("spawn_errno")
                        if type(raw_se) is int:
                            bridge_spawn_errno = raw_se
                else:
                    bridge_error = "malformed sandbox bridge status payload"
            except Exception as exc:
                bridge_error = f"invalid sandbox bridge status payload: {exc}"
        else:
            bridge_error = f"sandbox bridge did not start (bwrap rc={returncode})"
finally:
    if rules_file is not None:
        rules_file.close()
    if status_w is not None:
        try:
            os.close(status_w)
        except OSError:
            pass
    if status_r is not None:
        try:
            os.close(status_r)
        except OSError:
            pass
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
if require_bridge_status:
    payload["bridge_started"] = bool(bridge_started)
    if bridge_error is not None:
        payload["bridge_error"] = str(bridge_error)
    if bridge_spawn_errno is not None:
        payload["bridge_spawn_errno"] = int(bridge_spawn_errno)
sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
sys.stdout.flush()
"""

# Runs inside bwrap as the namespace bridge launcher (PID 2 under bwrap's PID-1 init)
# under python -I -B -c. Starts two hardcoded local loopback TCP listeners forwarding
# strictly to /run/rsia-sock/proxy.sock and /run/rsia-sock/arm.sock, reports startup
# status over the dedicated host status_fd pipe (closed before waiting, never inherited
# by the target command), launches the target command, and kills remaining namespace
# processes on exit.
_SANDBOX_PID1_BRIDGE_SCRIPT = r"""
import json, os, signal, socket, subprocess, sys, threading

cfg = json.loads(sys.argv[1])
proxy_port = int(cfg["proxy_port"])
arm_port = int(cfg["arm_port"])
proxy_sock_path = str(cfg["proxy_sock"])
arm_sock_path = str(cfg["arm_sock"])
cmd_argv = list(cfg["argv"])
cwd = str(cfg["cwd"])
max_conns = max(1, int(cfg.get("max_conns", 64)))
status_fd = cfg.get("status_fd")
if status_fd is not None:
    status_fd = int(status_fd)
    try:
        os.set_inheritable(status_fd, False)
    except OSError:
        pass
stop_event = threading.Event()
conn_sem = threading.BoundedSemaphore(max_conns)
listeners = []


def _emit_status(payload):
    global status_fd
    if status_fd is None:
        return
    fd = status_fd
    status_fd = None
    try:
        data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        os.write(fd, data)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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
    upstream = None
    try:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(unix_path)
        except OSError:
            return
        t1 = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    finally:
        try:
            client.close()
        except OSError:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        conn_sem.release()

def _accept_loop(srv, unix_path):
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        if not conn_sem.acquire(blocking=False):
            try:
                conn.close()
            except OSError:
                pass
            continue
        try:
            threading.Thread(target=_handle_conn, args=(conn, unix_path), daemon=True).start()
        except Exception:
            conn_sem.release()
            try:
                conn.close()
            except OSError:
                pass

def _start_listener(port, unix_path):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    listeners.append(srv)
    threading.Thread(target=_accept_loop, args=(srv, unix_path), daemon=True).start()

rc = 1
try:
    try:
        if sys.platform.startswith("linux"):
            import ctypes as _ctypes

            _libc = _ctypes.CDLL(None)
            _libc.prctl.argtypes = [
                _ctypes.c_int,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
            ]
            _libc.prctl.restype = _ctypes.c_int
            if _libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE = 4
                raise OSError("prctl(PR_SET_DUMPABLE, 0) failed")
        _start_listener(proxy_port, proxy_sock_path)
        _start_listener(arm_port, arm_sock_path)
        proc = subprocess.Popen(cmd_argv, cwd=cwd, stdin=subprocess.DEVNULL, close_fds=True)
    except Exception as exc:
        _emit_status({"started": False, "error": f"{type(exc).__name__}: {exc}"})
        rc = 1
    else:
        _emit_status({"started": True})
        raw_rc = int(proc.wait())
        rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
finally:
    if status_fd is not None:
        try:
            os.close(status_fd)
        except OSError:
            pass
        status_fd = None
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


# Runs inside bwrap for no-bridge isolated grader execution (PID 2 under bwrap's
# PID-1 init) under python -I -B -c. Starts ZERO sockets or listeners, drops
# dumpability (PR_SET_DUMPABLE=0), reports startup/spawn-errno status over the
# non-inheritable status_fd pipe (closed before waiting), runs the grader test
# command with stdout/stderr redirected to DEVNULL when discard_output=True, and
# kills remaining namespace processes on exit.
_SANDBOX_PID1_NO_BRIDGE_SCRIPT = r"""
import json, os, signal, subprocess, sys

cfg = json.loads(sys.argv[1])
cmd_argv = list(cfg["argv"])
cwd = str(cfg["cwd"])
discard_output = bool(cfg.get("discard_output", False))
status_fd = cfg.get("status_fd")
if status_fd is not None:
    status_fd = int(status_fd)
    try:
        os.set_inheritable(status_fd, False)
    except OSError:
        pass


def _emit_status(payload):
    global status_fd
    if status_fd is None:
        return
    fd = status_fd
    status_fd = None
    try:
        data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        os.write(fd, data)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


rc = 1
try:
    try:
        if sys.platform.startswith("linux"):
            import ctypes as _ctypes

            _libc = _ctypes.CDLL(None)
            _libc.prctl.argtypes = [
                _ctypes.c_int,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
                _ctypes.c_ulong,
            ]
            _libc.prctl.restype = _ctypes.c_int
            if _libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE = 4
                raise OSError("prctl(PR_SET_DUMPABLE, 0) failed")
        sandbox_home = os.environ.get("HOME") or "/home/sandbox"
        for sub in (".config", ".cache", ".local/share"):
            os.makedirs(os.path.join(sandbox_home, sub), mode=0o700, exist_ok=True)
        out_target = subprocess.DEVNULL if discard_output else None
        try:
            proc = subprocess.Popen(
                cmd_argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=out_target,
                stderr=out_target,
                close_fds=True,
            )
        except OSError as exc:
            _emit_status(
                {
                    "started": False,
                    "spawn_errno": int(exc.errno) if exc.errno is not None else 0,
                    "error": str(exc),
                }
            )
            rc = 1
        else:
            _emit_status({"started": True})
            raw_rc = int(proc.wait())
            rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
    except Exception as exc:
        _emit_status({"started": False, "error": f"{type(exc).__name__}: {exc}"})
        rc = 1
finally:
    if status_fd is not None:
        try:
            os.close(status_fd)
        except OSError:
            pass
        status_fd = None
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


class BwrapCommandSpawnError(BwrapIsolationError):
    """Raised when the in-sandbox launcher started cleanly but exec of target command failed with OSError."""

    def __init__(
        self,
        message: str,
        *,
        spawn_errno: int,
        spawn_error: str,
        duration_ms: int = 0,
    ) -> None:
        super().__init__(message)
        self.spawn_errno: int = int(spawn_errno)
        self.spawn_error: str = str(spawn_error)
        self.duration_ms: int = int(duration_ms)


class BwrapTimeoutError(Exception):
    """Raised when a sandboxed command exceeds timeout_secs.

    Wall-clock truncation (truncated_wall_clock, y = 0 per plan2:D-116 and
    plan2:RV-104), NOT an infrastructure failure; intentionally does not
    inherit from BwrapIsolationError. Carries captured stdout, stderr, and
    duration_ms from the truncated execution.
    """

    def __init__(
        self,
        message: str,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        duration_ms: int = 0,
    ) -> None:
        super().__init__(message)
        self.stdout: bytes = bytes(stdout)
        self.stderr: bytes = bytes(stderr)
        self.duration_ms: int = int(duration_ms)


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
    home_dir: Path | None = None
    proxy_port: int | None = None
    arm_port: int | None = None
    bwrap_path: Path = DEFAULT_BWRAP_PATH
    sock_dir: Path | None = None
    ro_bind_paths: tuple[Path, ...] = ()
    forbidden_paths: tuple[Path, ...] = ()
    forbidden_ancestors: tuple[Path, ...] = ()
    forbidden_path_tokens: tuple[str, ...] = ()
    env: Mapping[str, str] | None = None
    python_executable: Path | None = None
    timeout_secs: float = DEFAULT_SANDBOX_TIMEOUT_SECS
    cleanup_deadline_secs: float = BWRAP_CLEANUP_DEADLINE_SECS
    enable_network_bridge: bool = True
    home_tmpfs_size_bytes: int | None = None
    allow_workspace_command: bool = False
    discard_output: bool = False

    def __post_init__(self) -> None:
        _validate_timeout_secs(self.timeout_secs)
        _validate_cleanup_deadline_secs(self.cleanup_deadline_secs)
        if type(self.enable_network_bridge) is not bool:
            raise BwrapIsolationError("enable_network_bridge must be a bool")
        if type(self.allow_workspace_command) is not bool:
            raise BwrapIsolationError("allow_workspace_command must be a bool")
        if type(self.discard_output) is not bool:
            raise BwrapIsolationError("discard_output must be a bool")
        if self.enable_network_bridge:
            if self.home_dir is None:
                raise BwrapIsolationError(
                    "home_dir is required when enable_network_bridge=True"
                )
            if self.allow_workspace_command:
                raise BwrapIsolationError(
                    "allow_workspace_command is forbidden when enable_network_bridge=True"
                )
            if self.home_tmpfs_size_bytes is not None:
                raise BwrapIsolationError(
                    "home_tmpfs_size_bytes is only valid when enable_network_bridge=False"
                )
        else:
            if self.proxy_port is not None or self.arm_port is not None:
                raise BwrapIsolationError(
                    "proxy_port and arm_port must be None when enable_network_bridge=False"
                )
            if self.sock_dir is not None:
                raise BwrapIsolationError(
                    "sock_dir must be None when enable_network_bridge=False"
                )
            if self.home_dir is not None:
                raise BwrapIsolationError(
                    "home_dir must be None (bounded tmpfs HOME) when enable_network_bridge=False"
                )
            if self.home_tmpfs_size_bytes is not None:
                if (
                    type(self.home_tmpfs_size_bytes) is not int
                    or not (1 <= self.home_tmpfs_size_bytes <= MAX_TMPFS_HOME_SIZE_BYTES)
                ):
                    raise BwrapIsolationError(
                        "home_tmpfs_size_bytes must be an integer in "
                        f"1..{MAX_TMPFS_HOME_SIZE_BYTES}, got {self.home_tmpfs_size_bytes!r}"
                    )


def _validate_timeout_secs(timeout_secs: Any) -> float:
    if isinstance(timeout_secs, bool) or not isinstance(timeout_secs, (int, float)):
        raise ValueError(
            f"timeout_secs must be a positive finite number <= {MAX_SANDBOX_TIMEOUT_SECS}, "
            f"got {timeout_secs!r}"
        )
    val = float(timeout_secs)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_SANDBOX_TIMEOUT_SECS:
        raise ValueError(
            f"timeout_secs must be finite and in (0, {MAX_SANDBOX_TIMEOUT_SECS}], got {timeout_secs!r}"
        )
    return val


def _validate_cleanup_deadline_secs(cleanup_deadline_secs: Any) -> float:
    if isinstance(cleanup_deadline_secs, bool) or not isinstance(
        cleanup_deadline_secs, (int, float)
    ):
        raise ValueError(
            f"cleanup_deadline_secs must be a positive finite number <= {MAX_CLEANUP_DEADLINE_SECS}, "
            f"got {cleanup_deadline_secs!r}"
        )
    val = float(cleanup_deadline_secs)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_CLEANUP_DEADLINE_SECS:
        raise ValueError(
            f"cleanup_deadline_secs must be finite and in (0, {MAX_CLEANUP_DEADLINE_SECS}], "
            f"got {cleanup_deadline_secs!r}"
        )
    return val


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


def _require_non_root() -> None:
    if os.getuid() == 0 or os.geteuid() == 0:
        raise BwrapIsolationError(
            "refusing to run bwrap sandbox isolation as root (uid/euid 0); "
            "run evaluations under a dedicated unprivileged Linux user."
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


def socket_syscalls(machine: str | None = None) -> tuple[int, int]:
    """Return (socket, socketpair) syscall numbers for a supported Linux architecture."""
    arch_name = os.uname().machine if machine is None else str(machine)
    entry = SECCOMP_SOCKET_SYSCALLS.get(arch_name)
    if entry is None:
        raise BwrapIsolationError(
            f"unsupported machine architecture for socket seccomp filter: {arch_name!r} "
            f"(supported: {sorted(SECCOMP_SOCKET_SYSCALLS)})"
        )
    return entry


def key_filter(machine: str | None = None) -> bytes:
    """Build a 20-instruction seccomp BPF filter.

    Policy:
      - Foreign architecture -> SECCOMP_RET_KILL_PROCESS (blocks 32-bit int 0x80).
      - x32 ABI (>= 0x40000000), add_key, request_key, keyctl, io_uring_setup (425) -> EPERM.
      - clone3 (435) -> ENOSYS (glibc pthread_create falls back to clone).
      - socket / socketpair -> allowlist ONLY AF_UNIX(1), AF_INET(2), AF_INET6(10);
        every other family (including AF_VSOCK(40), AF_NETLINK(16), AF_PACKET(17)) -> EAFNOSUPPORT.
      - All other native syscalls -> ALLOW.
    """
    arch, *key_calls = key_syscalls(machine)
    sys_socket, sys_socketpair = socket_syscalls(machine)
    load, equal, at_least, answer = 0x20, 0x15, 0x35, 0x06
    allow = 0x7FFF0000
    refuse_eperm = 0x00050000 | LINUX_EPERM
    refuse_enosys = 0x00050000 | LINUX_ENOSYS
    refuse_eafnosupport = 0x00050000 | LINUX_EAFNOSUPPORT
    kill = 0x80000000
    # x32 ABI syscall numbers on x86_64 start at 0x40000000.
    eperm_tests = [
        (at_least, 0x40000000),
        *((equal, number) for number in key_calls),
        (equal, LINUX_SYSCALL_IO_URING_SETUP),
    ]
    # Layout (20 instructions, indices 0..19):
    #   0: LD arch [4]; 1: JEQ arch -> 3; 2: RET KILL; 3: LD nr [0]
    #   4..8: EPERM checks -> jump to 19 (RET EPERM)
    #   9: JEQ clone3 -> 18 (RET ENOSYS)
    #   10: JEQ socket -> 12; 11: JEQ socketpair -> 12 else 17 (RET ALLOW)
    #   12: LD args[0] [16] (socket domain)
    #   13..15: JEQ AF_UNIX(1)/AF_INET(2)/AF_INET6(10) -> 17 (RET ALLOW)
    #   16: RET EAFNOSUPPORT; 17: RET ALLOW; 18: RET ENOSYS; 19: RET EPERM
    program: list[tuple[int, int, int, int]] = [
        (load, 0, 0, 4),
        (equal, 1, 0, arch),
        (answer, 0, 0, kill),
        (load, 0, 0, 0),
    ]
    for n, (kind, value) in enumerate(eperm_tests):
        # Current index is 4 + n; target index is 19 -> jt = 19 - (4 + n) - 1 = 14 - n.
        program.append((kind, 14 - n, 0, value))
    program.extend(
        [
            (equal, 8, 0, LINUX_SYSCALL_CLONE3),
            (equal, 1, 0, sys_socket),
            (equal, 0, 5, sys_socketpair),
            (load, 0, 0, 16),
            (equal, 3, 0, LINUX_AF_UNIX),
            (equal, 2, 0, LINUX_AF_INET),
            (equal, 1, 0, LINUX_AF_INET6),
            (answer, 0, 0, refuse_eafnosupport),
            (answer, 0, 0, allow),
            (answer, 0, 0, refuse_enosys),
            (answer, 0, 0, refuse_eperm),
        ]
    )
    return b"".join(struct.pack("=HBBI", *line) for line in program)


def _base_root_entries(root_prefix: Path = Path("/")) -> tuple[tuple[str, str, str], ...]:
    """Return canonical base root mounts as (flag, source_or_target, dest) tuples."""
    entries: list[tuple[str, str, str]] = []
    usr_path = root_prefix / "usr"
    if usr_path.is_dir() and not usr_path.is_symlink():
        entries.append(("--ro-bind", os.path.realpath(usr_path), "/usr"))
    else:
        entries.append(("--ro-bind", "/usr", "/usr"))

    for name in ("bin", "lib", "lib64"):
        entry = root_prefix / name
        if entry.is_symlink():
            target = os.readlink(entry)
            if target in (f"usr/{name}", f"/usr/{name}"):
                entries.append(("--symlink", f"usr/{name}", f"/{name}"))
            else:
                resolved = os.path.realpath(entry)
                if os.path.isdir(resolved):
                    entries.append(("--ro-bind", resolved, f"/{name}"))
                else:
                    entries.append(("--symlink", f"usr/{name}", f"/{name}"))
        elif entry.is_dir():
            entries.append(("--ro-bind", os.path.realpath(entry), f"/{name}"))
        else:
            entries.append(("--symlink", f"usr/{name}", f"/{name}"))
    return tuple(entries)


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
    for flag, src_or_target, dest in _base_root_entries(root_prefix):
        argv.extend([flag, src_or_target, dest])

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
            "--tmpfs",
            "/proc/sys",
            "--remount-ro",
            "/proc/sys",
            "--tmpfs",
            "/proc/irq",
            "--remount-ro",
            "/proc/irq",
            "--tmpfs",
            "/proc/bus",
            "--remount-ro",
            "/proc/bus",
            "--ro-bind-try",
            "/proc/sysrq-trigger",
            "/proc/sysrq-trigger",
            "--dev",
            "/dev",
            "--size",
            str(DEFAULT_TMPFS_TMP_SIZE_BYTES),
            "--tmpfs",
            "/tmp",
            "--size",
            str(DEFAULT_TMPFS_DEV_SHM_SIZE_BYTES),
            "--tmpfs",
            "/dev/shm",
        ]
    )
    return argv


def build_self_check_argv(
    bwrap_path: Path = DEFAULT_BWRAP_PATH,
    *,
    python_executable: Path | None = None,
) -> list[str]:
    """Single canonical bwrap namespace, /proc write-refusal, and AF_VSOCK self-check command."""
    raw_py = python_executable if python_executable is not None else Path("/usr/bin/python3")
    if python_executable is None and not os.path.lexists(str(raw_py)):
        raw_py = Path(sys.executable)
    resolved_py = resolve_sandbox_executable(raw_py)
    argv = build_base_bwrap_args(bwrap_path)
    for ro_path in _detect_python_runtime_ro_binds(
        Path(resolved_py), include_host_base_prefix=False
    ):
        argv.extend(["--ro-bind", str(ro_path), str(ro_path)])
    argv.extend(["--remount-ro", "/", "--", resolved_py, "-I", "-B", "-c", _SELF_CHECK_PROBE_SCRIPT])
    return argv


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
        allowed_spawn_keys = _SUPERVISOR_RESULT_KEYS | _SUPERVISOR_OPTIONAL_KEYS
        if (
            not _SUPERVISOR_RESULT_KEYS.issubset(obj)
            or not set(obj).issubset(allowed_spawn_keys)
            or type(obj["spawn_error"]) is not str
        ):
            raise BwrapCleanupError("bwrap host supervisor spawn_error payload is malformed")
        raise BwrapIsolationError(f"failed to execute bwrap binary: {obj['spawn_error']}")
    extra_keys = set(obj) - _SUPERVISOR_RESULT_KEYS
    if not _SUPERVISOR_RESULT_KEYS.issubset(obj) or not extra_keys.issubset(
        {"bridge_started", "bridge_error", "bridge_spawn_errno"}
    ):
        raise BwrapCleanupError("bwrap host supervisor output keys do not match expected schema")
    if "bridge_started" in obj and type(obj["bridge_started"]) is not bool:
        raise BwrapCleanupError("bwrap host supervisor bridge_started must be bool")
    if "bridge_error" in obj and type(obj["bridge_error"]) is not str:
        raise BwrapCleanupError("bwrap host supervisor bridge_error must be str")
    if "bridge_spawn_errno" in obj and type(obj["bridge_spawn_errno"]) is not int:
        raise BwrapCleanupError("bwrap host supervisor bridge_spawn_errno must be int")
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
    timeout_secs: float = 60.0,
    cleanup_deadline_secs: float = BWRAP_CLEANUP_DEADLINE_SECS,
    seccomp_bpf: bytes | None = None,
    require_bridge_status: bool = False,
) -> BwrapRawResult:
    """Execute a bwrap argv under the Linux PR_SET_CHILD_SUBREAPER + PR_SET_PDEATHSIG supervisor.

    Always spawns ``bwrap`` with an empty environment (``env={}``), stdin bound to
    ``/dev/null``, stdout/stderr attached to pipes (zero host file descriptors leaked),
    and attaches the seccomp BPF filter (default: ``key_filter()``) via
    ``--seccomp <fd>`` + ``pass_fds``.

    Guarantees that:
      - ``timeout_secs`` is a positive finite bounded duration (never None).
      - If the host runner dies abruptly, the supervisor detects parent death
        (``PR_SET_PDEATHSIG`` + watcher pipe) and kills/reaps all sandbox descendants.
      - When ``require_bridge_status=True``, startup failures (bwrap or bridge
        failing before the target command execs) raise ``BwrapIsolationError``
        rather than returning ``returncode=1``.
      - Unconfirmed teardown raises ``BwrapCleanupError`` (infrastructure
        failure); timeout after command launch raises ``BwrapTimeoutError``
        (wall-clock truncation, not ``BwrapIsolationError``).
    """
    _require_linux()
    _require_non_root()
    timeout_val = _validate_timeout_secs(timeout_secs)
    cleanup_val = _validate_cleanup_deadline_secs(cleanup_deadline_secs)
    argv_list = list(bwrap_argv)
    if "--" not in argv_list:
        raise BwrapIsolationError("bwrap_argv must contain '--' separator before command")

    bpf_bytes = key_filter() if seccomp_bpf is None else seccomp_bpf
    if not bpf_bytes:
        raise BwrapIsolationError("seccomp_bpf must be non-empty")

    outer_deadline = timeout_val + cleanup_val + float(_OUTER_GRACE_SECS)
    sup_env = {
        "PATH": DEFAULT_PATH_ENV,
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    with tempfile.TemporaryDirectory(prefix="rsia-bwrap-io-") as io_tmp:
        out_path = Path(io_tmp) / "stdout.bin"
        err_path = Path(io_tmp) / "stderr.bin"
        parent_r_fd, parent_w_fd = os.pipe()
        try:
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
                    "timeout_secs": timeout_val,
                    "cleanup_deadline_secs": cleanup_val,
                    "parent_pid": os.getpid(),
                    "parent_watch_fd": parent_r_fd,
                    "require_bridge_status": bool(require_bridge_status),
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
                pass_fds=(parent_r_fd,),
            ) as sup_proc:
                os.close(parent_r_fd)
                parent_r_fd = -1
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
        finally:
            if parent_r_fd >= 0:
                try:
                    os.close(parent_r_fd)
                except OSError:
                    pass
            try:
                os.close(parent_w_fd)
            except OSError:
                pass

        res = _parse_supervisor_result(sup_rc, sup_stdout)
        stdout_b = b""
        stderr_b = b""
        if out_path.is_file():
            with open(out_path, "rb") as fh_out:
                stdout_b = fh_out.read(MAX_CAPTURE_BYTES)
        if err_path.is_file():
            with open(err_path, "rb") as fh_err:
                stderr_b = fh_err.read(MAX_CAPTURE_BYTES)
        if require_bridge_status and not res.get("bridge_started", False):
            bridge_msg = res.get("bridge_error") or "sandbox failed to start target command"
            if "bridge_spawn_errno" in res:
                raise BwrapCommandSpawnError(
                    f"sandbox command spawn failed: {bridge_msg}",
                    spawn_errno=int(res["bridge_spawn_errno"]),
                    spawn_error=str(bridge_msg),
                    duration_ms=int(res["duration_ms"]),
                )
            stderr_snippet = stderr_b[:512].decode("utf-8", errors="replace").strip()
            detail = f"{bridge_msg}; stderr={stderr_snippet}" if stderr_snippet else bridge_msg
            raise BwrapIsolationError(f"sandbox startup failed: {detail}")
        if res["timed_out"]:
            raise BwrapTimeoutError(
                f"sandboxed command timed out after {timeout_val}s",
                stdout=stdout_b,
                stderr=stderr_b,
                duration_ms=int(res["duration_ms"]),
            )
        raw_rc = int(res["returncode"])
        norm_rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
        return BwrapRawResult(
            returncode=norm_rc,
            stdout=stdout_b,
            stderr=stderr_b,
            duration_ms=int(res["duration_ms"]),
        )


def self_check_bwrap(bwrap_path: Path = DEFAULT_BWRAP_PATH) -> BwrapEnvironmentRecord:
    """Verify Linux non-root host + non-setuid bwrap + namespaces + /proc write-refusal + AF_VSOCK block."""
    _require_linux()
    _require_non_root()
    validated_path, version, sha256 = validate_bwrap_binary(bwrap_path)
    argv = build_self_check_argv(validated_path)
    try:
        res = run_raw_bwrap_supervised(argv, timeout_secs=15.0)
    except BwrapIsolationError:
        raise
    except BwrapTimeoutError as exc:
        raise BwrapIsolationError(f"bwrap self-check timed out: {exc}") from exc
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


def _collect_host_usernames(resolved_host_home: Path | None) -> tuple[str, ...]:
    names: list[str] = []
    for candidate in (
        os.environ.get("USER"),
        os.environ.get("LOGNAME"),
    ):
        if candidate and candidate not in names:
            names.append(candidate)
    if pwd is not None:
        try:
            pw_name = pwd.getpwuid(os.getuid()).pw_name
            if pw_name and pw_name not in names:
                names.append(pw_name)
        except KeyError:
            pass
    if resolved_host_home is not None and resolved_host_home.parent.name in (
        "home",
        "Users",
        "home_root",
    ):
        if resolved_host_home.name and resolved_host_home.name not in names:
            names.append(resolved_host_home.name)
    return tuple(names)


def validate_mount_sources(
    *,
    worktree_dir: Path,
    home_dir: Path | None,
    sock_dir: Path | None,
    ro_bind_paths: Sequence[Path],
    forbidden_paths: Sequence[Path],
    forbidden_ancestors: Sequence[Path] = (),
    forbidden_path_tokens: Sequence[str] = (),
) -> tuple[Path, Path | None, Path | None, tuple[Path, ...]]:
    """Resolve symlinks on every mount source and reject forbidden overlaps or sensitive path segments."""
    res_worktree = _resolve_existing_path(worktree_dir, "worktree_dir")
    if not res_worktree.is_dir():
        raise BwrapIsolationError(f"worktree_dir must be a directory: {res_worktree}")

    res_home: Path | None = None
    if home_dir is not None:
        res_home = _resolve_existing_path(home_dir, "home_dir")
        if not res_home.is_dir():
            raise BwrapIsolationError(f"home_dir must be a directory: {res_home}")
        if _paths_overlap(res_worktree, res_home):
            raise BwrapIsolationError("worktree_dir and home_dir must not overlap")

    res_sock: Path | None = None
    if sock_dir is not None:
        res_sock = _resolve_existing_path(sock_dir, "sock_dir")
        if not res_sock.is_dir():
            raise BwrapIsolationError(f"sock_dir must be a directory: {res_sock}")
        if _paths_overlap(res_worktree, res_sock) or (
            res_home is not None and _paths_overlap(res_home, res_sock)
        ):
            raise BwrapIsolationError("sock_dir must be disjoint from worktree_dir and home_dir")

    resolved_forbidden: list[Path] = [Path(os.path.realpath(Path(p))) for p in forbidden_paths]
    resolved_ancestors: list[Path] = [Path(os.path.realpath(Path(p))) for p in forbidden_ancestors]

    resolved_host_home: Path | None = None
    host_home = os.environ.get("HOME")
    if host_home:
        resolved_host_home = Path(os.path.realpath(host_home))
        for sensitive in (".ssh", ".aws", ".gnupg", ".netrc", ".git-credentials", ".config"):
            resolved_forbidden.append(Path(os.path.realpath(resolved_host_home / sensitive)))

    host_usernames = _collect_host_usernames(resolved_host_home)
    clean_tokens = tuple(t for t in forbidden_path_tokens if isinstance(t, str) and t)

    def _check_against_strict_forbidden(src: Path, label: str, *, check_home_descendant: bool) -> None:
        for forb in resolved_forbidden:
            if _paths_overlap(src, forb):
                raise BwrapIsolationError(
                    f"mount source {label} ({src}) overlaps forbidden path ({forb})"
                )
        if resolved_host_home is not None:
            overlaps_home = (
                _paths_overlap(src, resolved_host_home)
                if check_home_descendant
                else (src == resolved_host_home or src in resolved_host_home.parents)
            )
            if overlaps_home:
                raise BwrapIsolationError(
                    f"mount source {label} ({src}) cannot overlap host HOME ({resolved_host_home})"
                )

    leaf_items: list[tuple[Path, str]] = [(res_worktree, "worktree_dir")]
    if res_home is not None:
        leaf_items.append((res_home, "home_dir"))
    if res_sock is not None:
        leaf_items.append((res_sock, "sock_dir"))

    for leaf, label in leaf_items:
        _check_against_strict_forbidden(leaf, label, check_home_descendant=True)
        for seg in leaf.parts:
            if seg in host_usernames:
                raise BwrapIsolationError(
                    f"mount source {label} ({leaf}) path segment exposes host username"
                )
            for prefix in _SECRET_PATH_PREFIXES:
                if seg.startswith(prefix):
                    raise BwrapIsolationError(
                        f"mount source {label} ({leaf}) path segment exposes token material"
                    )
        leaf_str = str(leaf)
        for tok in clean_tokens:
            if tok in leaf_str:
                raise BwrapIsolationError(
                    f"mount source {label} ({leaf}) path exposes forbidden token material"
                )
        for anc in resolved_ancestors:
            if leaf == anc or leaf in anc.parents:
                raise BwrapIsolationError(
                    f"mount source {label} ({leaf}) cannot be or contain forbidden ancestor ({anc})"
                )

    resolved_ro: list[Path] = []
    seen_ro: set[Path] = set()
    for idx, raw_ro in enumerate(ro_bind_paths):
        r_path = _resolve_existing_path(raw_ro, f"ro_bind_paths[{idx}]")
        _check_against_strict_forbidden(r_path, f"ro_bind_paths[{idx}]", check_home_descendant=False)
        for anc in resolved_ancestors:
            if _paths_overlap(r_path, anc):
                raise BwrapIsolationError(
                    f"ro_bind_paths[{idx}] ({r_path}) overlaps forbidden ancestor ({anc})"
                )
        for leaf_p, leaf_name in leaf_items:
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
    proxy_port: int | None,
    arm_port: int | None,
    extra_env: Mapping[str, str] | None = None,
    enable_network_bridge: bool = True,
) -> dict[str, str]:
    """Build an empty-start sandbox environment containing only allowlisted keys."""
    if type(enable_network_bridge) is not bool:
        raise BwrapIsolationError("enable_network_bridge must be a bool")

    if not enable_network_bridge:
        if proxy_port is not None or arm_port is not None:
            raise BwrapIsolationError(
                "proxy_port and arm_port must be None when enable_network_bridge=False"
            )
        env: dict[str, str] = {
            "PATH": DEFAULT_PATH_ENV,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": CONTAINER_HOME,
            "XDG_CONFIG_HOME": f"{CONTAINER_HOME}/.config",
            "XDG_CACHE_HOME": f"{CONTAINER_HOME}/.cache",
            "XDG_DATA_HOME": f"{CONTAINER_HOME}/.local/share",
            "TMPDIR": "/tmp",
            "RSIA_EVAL_SANDBOX": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        locked_no_bridge = frozenset(
            {
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
                "TMPDIR",
                "RSIA_EVAL_SANDBOX",
            }
        )
        if extra_env:
            for k, v in extra_env.items():
                if type(k) is not str or k not in ALLOWED_NO_BRIDGE_ENV_KEYS:
                    raise BwrapIsolationError(
                        f"environment key not in no-bridge sandbox allowlist: {k!r}"
                    )
                if k in locked_no_bridge:
                    raise BwrapIsolationError(
                        f"cannot override locked sandbox environment key: {k!r}"
                    )
                if type(v) is not str or "\x00" in v:
                    raise BwrapIsolationError(f"invalid environment value for {k!r}")
                env[k] = v
        return env

    if type(proxy_port) is not int or not (1 <= proxy_port <= 65535):
        raise BwrapIsolationError(f"proxy_port must be 1..65535, got {proxy_port!r}")
    if type(arm_port) is not int or not (1 <= arm_port <= 65535):
        raise BwrapIsolationError(f"arm_port must be 1..65535, got {arm_port!r}")
    if proxy_port == arm_port:
        raise BwrapIsolationError("proxy_port and arm_port must be distinct")

    proxy_url = f"http://127.0.0.1:{proxy_port}"
    no_proxy = f"127.0.0.1:{arm_port}"
    env = {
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

    def __init__(
        self,
        *,
        sock_dir: Path,
        proxy_port: int,
        arm_port: int,
        max_conns: int = DEFAULT_BRIDGE_MAX_CONNS,
    ) -> None:
        if type(proxy_port) is not int or not (1 <= proxy_port <= 65535):
            raise BwrapIsolationError(f"proxy_port must be 1..65535, got {proxy_port!r}")
        if type(arm_port) is not int or not (1 <= arm_port <= 65535):
            raise BwrapIsolationError(f"arm_port must be 1..65535, got {arm_port!r}")
        if proxy_port == arm_port:
            raise BwrapIsolationError("proxy_port and arm_port must be distinct")
        if type(max_conns) is not int or not (1 <= max_conns <= MAX_BRIDGE_MAX_CONNS):
            raise BwrapIsolationError(
                f"max_conns must be an integer in 1..{MAX_BRIDGE_MAX_CONNS}, got {max_conns!r}"
            )
        if sock_dir.is_symlink() or not sock_dir.is_dir():
            raise BwrapIsolationError(f"sock_dir must be an existing real directory: {sock_dir}")
        os.chmod(sock_dir, 0o700)

        self.sock_dir = Path(os.path.realpath(sock_dir))
        self.proxy_port = proxy_port
        self.arm_port = arm_port
        self.max_conns = max_conns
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
        self._conn_sem = threading.BoundedSemaphore(max_conns)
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
        upstream: socket.socket | None = None
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            with self._active_lock:
                if self._stop.is_set():
                    return
                self._active_sockets.add(upstream)
            try:
                upstream.settimeout(10.0)
                upstream.connect(("127.0.0.1", target_port))
                upstream.settimeout(None)
                client.settimeout(None)
            except OSError:
                return
            t1 = threading.Thread(target=self._pump, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        finally:
            self._untrack_close(client)
            if upstream is not None:
                self._untrack_close(upstream)
            self._conn_sem.release()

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
                    if not self._conn_sem.acquire(blocking=False):
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                    t = threading.Thread(
                        target=self._handle_client,
                        args=(conn, target_port),
                        daemon=True,
                    )
                    with self._active_lock:
                        if self._stop.is_set():
                            self._conn_sem.release()
                            try:
                                conn.close()
                            except OSError:
                                pass
                            return
                        self._active_sockets.add(conn)
                        self._threads = [th for th in self._threads if th.is_alive()]
                        self._threads.append(t)
                    try:
                        t.start()
                    except Exception:
                        self._untrack_close(conn)
                        self._conn_sem.release()
                        raise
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
    """Return read-only runtime directories required for an executable outside /usr."""
    resolved = Path(os.path.realpath(python_exe))
    if resolved == Path("/usr") or Path("/usr") in resolved.parents:
        return ()
    parent = resolved.parent
    prefix = parent.parent
    excluded_top = (
        Path("/"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/lib"),
        Path("/lib64"),
        Path("/tmp"),
        Path("/private/tmp"),
        Path("/dev"),
        Path("/proc"),
        Path("/run"),
        Path("/etc"),
        Path("/var"),
    )
    candidates: list[Path] = []
    if prefix != Path("/"):
        candidates.append(prefix)
    elif parent not in excluded_top:
        candidates.append(parent)
    if include_host_base_prefix:
        candidates.append(Path(os.path.realpath(sys.base_prefix)))
    mounts: list[Path] = []
    for candidate in candidates:
        if (
            candidate in excluded_top
            or Path("/usr") in candidate.parents
        ):
            continue
        if candidate.is_dir() and candidate not in mounts:
            mounts.append(candidate)
    return tuple(mounts)


def build_bwrap_argv(
    *,
    config: BwrapSandboxConfig,
    command_argv: Sequence[str],
    resolved_worktree: Path,
    resolved_home: Path | None,
    resolved_sock_dir: Path | None,
    resolved_ro_binds: Sequence[Path],
    sandbox_env: Mapping[str, str],
    python_exe: Path,
    root_prefix: Path = Path("/"),
) -> list[str]:
    """Build complete empty-root bwrap argv from the single shared base command builder."""
    if not command_argv or not all(type(x) is str and bool(x) and "\x00" not in x for x in command_argv):
        raise BwrapIsolationError("command_argv must be a non-empty sequence of non-empty strings")

    raw_exe = command_argv[0]
    if config.allow_workspace_command:
        if config.enable_network_bridge:
            raise BwrapIsolationError(
                "allow_workspace_command is forbidden when enable_network_bridge=True"
            )
        if os.path.isabs(raw_exe):
            resolved_exe = resolve_sandbox_executable(raw_exe)
            for forbidden_prefix in (CONTAINER_HOME, CONTAINER_SOCK_DIR, "/dev/shm"):
                if (
                    raw_exe == forbidden_prefix
                    or raw_exe.startswith(forbidden_prefix + "/")
                    or resolved_exe == forbidden_prefix
                    or resolved_exe.startswith(forbidden_prefix + "/")
                ):
                    raise BwrapIsolationError(
                        f"command_argv[0] must not execute from {forbidden_prefix!r}: {raw_exe!r}"
                    )
            if resolved_exe == "/tmp" or (
                resolved_exe.startswith("/tmp/") and not os.path.exists(resolved_exe)
            ):
                raise BwrapIsolationError(
                    f"command_argv[0] must not execute from container /tmp: {raw_exe!r}"
                )
            if raw_exe == CONTAINER_WORKSPACE or raw_exe.startswith(CONTAINER_WORKSPACE + "/"):
                norm_ws = os.path.normpath(raw_exe)
                if not (
                    norm_ws.startswith(CONTAINER_WORKSPACE + "/")
                    and norm_ws != CONTAINER_WORKSPACE
                ):
                    raise BwrapIsolationError(
                        f"workspace command_argv[0] escapes {CONTAINER_WORKSPACE}: {raw_exe!r}"
                    )
                resolved_exe = norm_ws
        else:
            # Bare command name (resolved via sandbox PATH=/usr/bin:/bin) or in-tree relative path.
            if "/" in raw_exe:
                norm_rel = os.path.normpath(raw_exe)
                if (
                    norm_rel in (".", "..")
                    or norm_rel.startswith("../")
                    or os.path.isabs(norm_rel)
                ):
                    raise BwrapIsolationError(
                        f"relative command_argv[0] must stay inside workspace: {raw_exe!r}"
                    )
            elif raw_exe in (".", ".."):
                raise BwrapIsolationError(f"invalid command_argv[0]: {raw_exe!r}")
            resolved_exe = raw_exe
    else:
        if not os.path.isabs(raw_exe):
            raise BwrapIsolationError(
                f"command_argv[0] must be an absolute runner-fixed executable path, got {raw_exe!r}"
            )
        resolved_exe = resolve_sandbox_executable(raw_exe)
        for forbidden_prefix in (
            CONTAINER_WORKSPACE,
            CONTAINER_HOME,
            CONTAINER_SOCK_DIR,
            "/dev/shm",
        ):
            if (
                raw_exe == forbidden_prefix
                or raw_exe.startswith(forbidden_prefix + "/")
                or resolved_exe == forbidden_prefix
                or resolved_exe.startswith(forbidden_prefix + "/")
            ):
                raise BwrapIsolationError(
                    f"command_argv[0] must not execute from sandbox-writable path {forbidden_prefix!r}: {raw_exe!r}"
                )
        if resolved_exe == "/tmp" or (
            resolved_exe.startswith("/tmp/") and not os.path.exists(resolved_exe)
        ):
            raise BwrapIsolationError(
                f"command_argv[0] must not execute from container /tmp: {raw_exe!r}"
            )
        resolved_exe_path = Path(resolved_exe)
        for leaf_label, leaf_dir in (
            ("worktree_dir", resolved_worktree),
            ("home_dir", resolved_home),
            ("sock_dir", resolved_sock_dir),
        ):
            if leaf_dir is not None and _paths_overlap(resolved_exe_path, leaf_dir):
                raise BwrapIsolationError(
                    f"command_argv[0] ({resolved_exe}) must not reside inside {leaf_label} ({leaf_dir})"
                )

    resolved_cmd = [resolved_exe, *command_argv[1:]]
    resolved_python = resolve_sandbox_executable(python_exe)

    argv: list[str] = build_base_bwrap_args(config.bwrap_path, root_prefix=root_prefix)
    for k in sorted(sandbox_env):
        argv.extend(["--setenv", k, sandbox_env[k]])
    for ro_path in resolved_ro_binds:
        argv.extend(["--ro-bind", str(ro_path), str(ro_path)])

    if config.enable_network_bridge:
        if resolved_sock_dir is None or resolved_home is None:
            raise BwrapIsolationError(
                "resolved_sock_dir and resolved_home are required when enable_network_bridge=True"
            )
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
                "max_conns": DEFAULT_BRIDGE_MAX_CONNS,
                "status_fd": None,
            },
            separators=(",", ":"),
        )
        argv.extend(
            ["--", resolved_python, "-I", "-B", "-c", _SANDBOX_PID1_BRIDGE_SCRIPT, bridge_cfg]
        )
        return argv

    if resolved_sock_dir is not None or resolved_home is not None:
        raise BwrapIsolationError(
            "resolved_sock_dir and resolved_home must be None when enable_network_bridge=False"
        )
    home_size = (
        config.home_tmpfs_size_bytes
        if config.home_tmpfs_size_bytes is not None
        else DEFAULT_TMPFS_HOME_SIZE_BYTES
    )
    argv.extend(
        [
            "--bind",
            str(resolved_worktree),
            CONTAINER_WORKSPACE,
            "--size",
            str(home_size),
            "--tmpfs",
            CONTAINER_HOME,
            "--chdir",
            CONTAINER_WORKSPACE,
            "--remount-ro",
            "/",
        ]
    )
    no_bridge_cfg = json.dumps(
        {
            "argv": resolved_cmd,
            "cwd": CONTAINER_WORKSPACE,
            "discard_output": bool(config.discard_output),
            "status_fd": None,
        },
        separators=(",", ":"),
    )
    argv.extend(
        ["--", resolved_python, "-I", "-B", "-c", _SANDBOX_PID1_NO_BRIDGE_SCRIPT, no_bridge_cfg]
    )
    return argv


def collect_effective_ro_bind_paths(
    ro_bind_paths: Sequence[Path] = (),
    *,
    python_executable: Path | None = None,
    command_argv: Sequence[str] | None = None,
) -> tuple[Path, ...]:
    """Single source of truth for non-base ro-bind mounts (explicit + non-/usr runtime prefixes)."""
    python_exe = Path(resolve_sandbox_executable(python_executable or Path(sys.executable)))
    extra_cmd_ro: tuple[Path, ...] = ()
    if command_argv and isinstance(command_argv[0], str):
        cmd0 = command_argv[0]
        resolved_cmd0: str | None = None
        if os.path.isabs(cmd0):
            resolved_cmd0 = resolve_sandbox_executable(cmd0)
        elif "/" not in cmd0 and cmd0 not in (".", ".."):
            found = shutil.which(cmd0, path=DEFAULT_PATH_ENV)
            if found:
                resolved_cmd0 = resolve_sandbox_executable(found)
        if resolved_cmd0 and os.path.exists(resolved_cmd0):
            extra_cmd_ro = _detect_python_runtime_ro_binds(Path(resolved_cmd0))
    dedup: list[Path] = []
    for p in (
        tuple(Path(p) for p in ro_bind_paths)
        + _detect_python_runtime_ro_binds(
            python_exe,
            include_host_base_prefix=(python_executable is None),
        )
        + extra_cmd_ro
    ):
        if p not in dedup:
            dedup.append(p)
    return tuple(dedup)


def collect_sandbox_ro_mount_sources(
    ro_bind_paths: Sequence[Path] = (),
    *,
    python_executable: Path | None = None,
    command_argv: Sequence[str] | None = None,
    root_prefix: Path = Path("/"),
) -> tuple[tuple[str, Path], ...]:
    """Return every host read-only mount source exposed inside bwrap (base root + effective ro-binds)."""
    sources: list[tuple[str, Path]] = []
    for flag, src, dest in _base_root_entries(root_prefix):
        if flag == "--ro-bind":
            sources.append((f"bwrap_base({dest})", Path(src)))
    for idx, ro_path in enumerate(
        collect_effective_ro_bind_paths(
            ro_bind_paths,
            python_executable=python_executable,
            command_argv=command_argv,
        )
    ):
        sources.append((f"bwrap_ro_bind[{idx}]", ro_path))
    return tuple(sources)


def run_in_bwrap_sandbox(
    config: BwrapSandboxConfig,
    command_argv: Sequence[str],
) -> BwrapRunResult:
    """Run command_argv inside a kernel-isolated Linux bwrap sandbox and confirm ECHILD teardown."""
    _require_non_root()
    timeout_val = _validate_timeout_secs(config.timeout_secs)
    cleanup_val = _validate_cleanup_deadline_secs(config.cleanup_deadline_secs)
    env_record = self_check_bwrap(config.bwrap_path)
    python_exe = Path(resolve_sandbox_executable(config.python_executable or Path(sys.executable)))
    all_ro_binds = collect_effective_ro_bind_paths(
        config.ro_bind_paths,
        python_executable=config.python_executable,
        command_argv=command_argv,
    )

    if not config.enable_network_bridge:
        res_worktree, res_home, res_sock, res_ro = validate_mount_sources(
            worktree_dir=config.worktree_dir,
            home_dir=None,
            sock_dir=None,
            ro_bind_paths=all_ro_binds,
            forbidden_paths=config.forbidden_paths,
            forbidden_ancestors=config.forbidden_ancestors,
            forbidden_path_tokens=config.forbidden_path_tokens,
        )
        sandbox_env = validate_sandbox_env(
            proxy_port=None,
            arm_port=None,
            extra_env=config.env,
            enable_network_bridge=False,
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
        raw = run_raw_bwrap_supervised(
            bwrap_argv,
            timeout_secs=timeout_val,
            cleanup_deadline_secs=cleanup_val,
            require_bridge_status=True,
        )
        return BwrapRunResult(
            returncode=raw.returncode,
            stdout=raw.stdout,
            stderr=raw.stderr,
            duration_ms=raw.duration_ms,
            bwrap_env=env_record,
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
            forbidden_path_tokens=config.forbidden_path_tokens,
        )
        assert res_sock is not None
        assert config.proxy_port is not None and config.arm_port is not None
        sandbox_env = validate_sandbox_env(
            proxy_port=config.proxy_port,
            arm_port=config.arm_port,
            extra_env=config.env,
            enable_network_bridge=True,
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
                timeout_secs=timeout_val,
                cleanup_deadline_secs=cleanup_val,
                require_bridge_status=True,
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
