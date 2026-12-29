"""The kernel isolation a paid evaluation needs, tried from inside the sandbox (plan2:P0-5, plan2:D-80).

Linux only. A machine without bwrap, or one that forbids user namespaces, fails
here; nothing is skipped. The `sandbox-bwrap` job prepares such a machine.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BWRAP = "/usr/bin/bwrap"
# An empty root: only what is named here exists inside.
SANDBOX = (
    BWRAP,
    "--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
    "--disable-userns", "--new-session", "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
    "--ro-bind", "/usr", "/usr",
    "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
)  # fmt: skip
PYTHON = os.path.realpath("/usr/bin/python3")  # The link may pass through /etc, which is not inside.
HINT = (
    "bwrap cannot create its namespaces. On Ubuntu 24.04 an AppArmor profile must allow `userns` for "
    "/usr/bin/bwrap; see the sandbox-bwrap job in .github/workflows/non-rust-delivery.yml"
)


def start(*command: str) -> subprocess.CompletedProcess[str]:
    # `--clearenv` clears what the command gets. bwrap itself is process 1 inside, and its own
    # environment can be read there in /proc/1/environ, so bwrap must be started without one.
    return subprocess.run(
        [*SANDBOX, "--", *command],
        capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env={},
    )  # fmt: skip


def inside(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    return start(PYTHON, "-I", "-c", code, *args)


class SandboxBwrapTests(unittest.TestCase):
    def report(self, code: str, *args: str) -> object:
        done = inside(code, *args)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def marked(self, mark: str) -> list[str]:
        """Host processes with `mark` on their command line."""
        found = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    line = (entry / "cmdline").read_bytes()
                except OSError:
                    continue
                if mark.encode() in line:
                    found.append(entry.name)
        return found

    def test_the_program_is_the_system_one_and_not_setuid(self) -> None:
        info = os.stat(BWRAP)
        self.assertEqual(info.st_uid, 0)
        self.assertFalse(info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWGRP | stat.S_IWOTH))

    def test_the_sandbox_starts(self) -> None:
        done = start("/usr/bin/true")
        self.assertEqual(done.returncode, 0, f"{HINT}\n{done.stderr}")

    def test_there_is_no_way_out_over_the_network(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                pass  # The host itself reaches it.
            code = """
import errno, json, socket, sys
def reach(address, port):
    try:
        socket.create_connection((address, port), timeout=5).close()
        return "connected"
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error))
print(json.dumps({"devices": [l.split(":")[0].strip() for l in open("/proc/net/dev") if ":" in l],
  "documentation": reach("192.0.2.1", 80), "metadata": reach("169.254.169.254", 80),
  "host": reach("127.0.0.1", int(sys.argv[1]))}))
"""
            seen = self.report(code, str(port))
        self.assertEqual(seen["devices"], ["lo"])
        self.assertEqual(seen["documentation"], "ENETUNREACH")
        self.assertEqual(seen["metadata"], "ENETUNREACH")
        self.assertEqual(seen["host"], "ECONNREFUSED")

    def test_host_files_and_variables_are_not_there(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "secret"
            secret.write_text("x")
            code = """
import json, os, sys
print(json.dumps({"root": sorted(os.listdir("/")), "seen": [os.path.exists(p) for p in sys.argv[1:]],
  "environment": sorted(k for k in os.environ if k not in ("PWD", "LC_CTYPE"))}))
"""
            seen = self.report(code, str(secret), str(Path.home()), "/etc/passwd", "/var", "/run")
        self.assertEqual(seen["root"], ["bin", "dev", "lib", "lib64", "proc", "tmp", "usr"])
        self.assertEqual(seen["seen"], [False] * 5)
        self.assertEqual(seen["environment"], [])

    def test_no_process_inside_shows_a_variable_of_the_host(self) -> None:
        code = """
import json, os
print(json.dumps({pid: open(f"/proc/{pid}/environ").read() for pid in os.listdir("/proc") if pid.isdigit()}))
"""
        with mock.patch.dict(os.environ, {"RSIA_HOST_MARK": "host-value"}):
            seen = self.report(code)
        self.assertEqual(sorted(seen), ["1", "2"])
        self.assertEqual(seen["1"], "")
        self.assertNotIn("RSIA_HOST_MARK", seen["2"])

    def test_every_namespace_and_mount_is_its_own(self) -> None:
        code = """
import json, os
kinds = ("user", "pid", "net", "ipc", "uts", "mnt")
print(json.dumps({"namespaces": {k: os.readlink(f"/proc/self/ns/{k}") for k in kinds},
  "pids": sorted(int(p) for p in os.listdir("/proc") if p.isdigit()), "self": os.getpid(), "session": os.getsid(0),
  "mounts": [l.split()[4:6] for l in open("/proc/self/mountinfo")]}))
"""
        seen = self.report(code)
        for kind, name in seen["namespaces"].items():
            self.assertNotEqual(name, os.readlink(f"/proc/self/ns/{kind}"), kind)
        # Process 1 is bwrap. The session would read 0 if its leader were outside.
        self.assertEqual((seen["pids"], seen["self"]), ([1, 2], 2))
        self.assertGreater(seen["session"], 0)
        mounts = dict(seen["mounts"])
        for point in [p for p in mounts if p == "/usr" or p.startswith("/usr/")]:
            self.assertIn("ro", mounts.pop(point).split(","), point)
        devices = {f"/dev/{name}" for name in ("null", "zero", "full", "random", "urandom", "tty", "pts")}
        self.assertEqual(set(mounts) - devices, {"/", "/proc", "/dev", "/tmp"})

    def test_no_capability_no_new_privileges_and_no_further_namespace(self) -> None:
        code = """
import json, os, subprocess
status = {k: v.strip() for k, _, v in (l.partition(":") for l in open("/proc/self/status"))}
nested = subprocess.run(["/usr/bin/unshare", "--user", "--map-root-user", "/usr/bin/true"], capture_output=True, text=True)
print(json.dumps({"caps": [status[k] for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")],
  "locked": status["NoNewPrivs"], "nested": [nested.returncode, nested.stderr]}))
"""
        seen = self.report(code)
        self.assertEqual(set(seen["caps"]), {"0" * 16})
        self.assertEqual(seen["locked"], "1")
        # The limit of zero further namespaces, not some other failure of the program.
        self.assertEqual(seen["nested"], [1, "unshare: unshare failed: No space left on device\n"])

    def test_a_detached_descendant_ends_with_the_sandbox(self) -> None:
        mark = f"rsia-sandbox-{os.getpid()}-{os.urandom(8).hex()}"
        code = """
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
time.sleep(0.5)
alive = 0
for pid in os.listdir("/proc"):
    if pid.isdigit() and int(pid) != os.getpid():
        try:
            line = open(f"/proc/{pid}/cmdline").read()
        except OSError:
            continue
        alive += "time.sleep(120)" in line and "os.fork" not in line
print(json.dumps(alive))
"""
        self.assertEqual(self.report(code, mark), 1, "the descendant did not start")
        # bwrap returns when its command ends; the kernel ends the rest a moment later.
        # It would sleep for two minutes, so gone within ten seconds means it was ended.
        deadline = time.monotonic() + 10
        while (left := self.marked(mark)) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
