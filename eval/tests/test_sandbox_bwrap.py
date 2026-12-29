"""The kernel isolation a paid evaluation needs, tried from inside the sandbox (plan2:P0-5, plan2:D-80).

Linux only. A machine without bwrap, or one that forbids user namespaces, fails
here. The `sandbox-bwrap` job prepares such a machine.
"""
from __future__ import annotations

import ctypes
import json
import os
import signal
import socket
import stat
import struct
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
    "--unshare-cgroup", "--hostname", "sandbox",
    "--disable-userns", "--new-session", "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
    "--ro-bind", "/usr", "/usr",
    "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
    "--proc", "/proc", "--ro-bind", "/dev/null", "/proc/keys", "--ro-bind", "/dev/null", "/proc/key-users",
    "--dev", "/dev", "--tmpfs", "/tmp",
)  # fmt: skip
# add_key, request_key, keyctl. The keys of a user are in no namespace: without this filter the
# command reads what is in the session keyring of whoever started bwrap.
MACHINES = {"x86_64": (0xC000003E, 248, 249, 250), "aarch64": (0xC00000B7, 217, 218, 219)}
ARCH, *KEY_CALLS = MACHINES[os.uname().machine]
PYTHON = os.path.realpath("/usr/bin/python3")  # The link may pass through /etc, which is not inside.
HINT = (
    "bwrap cannot create its namespaces. On Ubuntu 24.04 an AppArmor profile must allow `userns` for "
    "/usr/bin/bwrap; see the sandbox-bwrap job in .github/workflows/non-rust-delivery.yml"
)


def key_filter() -> bytes:
    """A seccomp program: the key calls fail with EPERM, another architecture is killed."""
    load, equal, at_least, answer = 0x20, 0x15, 0x35, 0x06
    allow, refuse, kill = 0x7FFF0000, 0x00050001, 0x80000000
    # The numbers of the x32 calls of x86_64 start at 0x40000000.
    tests = [(at_least, 0x40000000), *((equal, number) for number in KEY_CALLS)]
    program = [(load, 0, 0, 4), (equal, 1, 0, ARCH), (answer, 0, 0, kill), (load, 0, 0, 0)]
    program += [(kind, len(tests) - n, 0, value) for n, (kind, value) in enumerate(tests)]
    program += [(answer, 0, 0, allow), (answer, 0, 0, refuse)]
    return b"".join(struct.pack("=HBBI", *line) for line in program)


def start(*command: str) -> subprocess.CompletedProcess[str]:
    # `--clearenv` clears what the command gets. bwrap itself is process 1 inside, and its own
    # environment can be read there in /proc/1/environ, so bwrap must be started without one.
    with tempfile.TemporaryFile() as rules:
        rules.write(key_filter())
        rules.seek(0)
        return subprocess.run(
            [*SANDBOX, "--seccomp", str(rules.fileno()), "--", *command],
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env={},
            pass_fds=[rules.fileno()],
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

    def test_every_namespace_is_its_own(self) -> None:
        # The time namespace is shared; it holds only clock offsets.
        code = """
import json, os
kinds = ("user", "pid", "net", "ipc", "uts", "mnt", "cgroup")
print(json.dumps({"namespaces": {k: os.readlink(f"/proc/self/ns/{k}") for k in kinds},
  "pids": sorted(int(p) for p in os.listdir("/proc") if p.isdigit()), "self": os.getpid(), "session": os.getsid(0),
  "name": os.uname().nodename}))
"""
        seen = self.report(code)
        for kind, name in seen["namespaces"].items():
            self.assertNotEqual(name, os.readlink(f"/proc/self/ns/{kind}"), kind)
        # Process 1 is bwrap. The session would read 0 if its leader were outside.
        self.assertEqual((seen["pids"], seen["self"]), ([1, 2], 2))
        self.assertGreater(seen["session"], 0)
        self.assertEqual(seen["name"], "sandbox")

    def test_only_the_named_mounts_are_there(self) -> None:
        """/usr of the host, read-only; device nodes; and file systems made for this sandbox."""
        nodes = ("null", "zero", "full", "random", "urandom", "tty")
        code = """
import json, os, sys
def node(path):
    info = os.stat(path)
    return [info.st_mode & 0o170000, info.st_rdev]
print(json.dumps({"mounts": open("/proc/self/mountinfo").read(), "tmp": os.listdir("/tmp"),
  "nodes": {path: node(path) for path in sys.argv[1:] if os.path.exists(path)}}))
"""
        seen = self.report(code, *(f"/dev/{name}" for name in nodes), "/proc/keys", "/proc/key-users")
        self.assertEqual(seen["tmp"], [])

        def mounts(text: str) -> dict[str, dict[str, str]]:
            found = {}
            for line in text.splitlines():
                if line:
                    left, right = line.split(" - ")
                    _, _, device, root, point, options, *_ = left.split()
                    found[point] = {"device": device, "root": root, "ro": "ro" in options.split(","),
                                    "type": right.split()[0]}  # fmt: skip
            return found

        here = mounts(Path("/proc/self/mountinfo").read_text())
        there = mounts(seen["mounts"])
        # Mounts below /usr come along with it, from the same place of the host.
        for point in [p for p in there if p == "/usr" or p.startswith("/usr/")]:
            mount = there.pop(point)
            self.assertTrue(mount["ro"], point)
            info = os.stat(point)
            self.assertEqual(mount["device"], f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}", point)
            if point in here:
                self.assertEqual(mount["root"], here[point]["root"])
            else:
                self.assertEqual((point, mount["root"][-4:]), ("/usr", "/usr"))
        # A file of another content could be mounted under such a name: the node itself is compared.
        for point, node in seen["nodes"].items():
            info = os.stat("/dev/null" if point.startswith("/proc/") else point)
            self.assertEqual(node, [stat.S_IFCHR, info.st_rdev], point)
            there.pop(point, None)
        self.assertLessEqual({"/dev/null", "/dev/zero", "/proc/keys", "/proc/key-users"}, set(seen["nodes"]))
        self.assertEqual({point: mount["type"] for point, mount in there.items()},
                         {"/": "tmpfs", "/tmp": "tmpfs", "/dev": "tmpfs", "/dev/pts": "devpts", "/proc": "proc"})  # fmt: skip
        devices = {mount["device"] for mount in here.values()}
        for point, mount in there.items():
            self.assertNotIn(mount["device"], devices, f"{point} is a file system of the host")

    def test_no_open_file_of_the_host_comes_along(self) -> None:
        code = """
import json, os
print(json.dumps({"stdin": os.readlink("/proc/self/fd/0"), "open": {
  pid: sorted(os.readlink(f"/proc/{pid}/fd/{n}").split(":")[0] for n in os.listdir(f"/proc/{pid}/fd")
              if os.path.lexists(f"/proc/{pid}/fd/{n}")) for pid in ("self", "1")}}))
"""
        with tempfile.NamedTemporaryFile() as secret:
            os.set_inheritable(secret.fileno(), True)
            seen = self.report(code)
        self.assertEqual(seen["stdin"], "/dev/null")
        self.assertEqual(seen["open"]["self"], ["/dev/null", "pipe", "pipe"])
        self.assertLessEqual(set(seen["open"]["1"]), {"/dev/null", "pipe", "anon_inode"})

    def test_the_keys_of_the_host_user_cannot_be_used(self) -> None:
        code = """
import ctypes, json, sys
add, request, control = map(int, sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
def call(*args):
    ctypes.set_errno(0)
    answer = libc.syscall(*args)
    return ["refused", ctypes.get_errno()] if answer < 0 else ["done", 0]
mark = (b"user", b"rsia-host-mark")
try:
    listed = "rsia-host-mark" in open("/proc/keys").read()
except PermissionError:
    listed = "unreadable"  # A device node on a mount without devices.
print(json.dumps({"search": call(control, 10, -3, *mark, 0), "request": call(request, *mark, None, 0),
  "add": call(add, *mark, b"x", 1, -3), "listed": listed}))
"""
        add, _, control = KEY_CALLS
        libc = ctypes.CDLL(None, use_errno=True)
        self.assertGreater(libc.syscall(control, 1, None), 0)  # A session keyring for this process.
        self.assertGreater(libc.syscall(add, b"user", b"rsia-host-mark", b"value", 5, -3), 0)
        numbers = [str(number) for number in KEY_CALLS]
        outside = subprocess.run([PYTHON, "-I", "-c", code, *numbers], capture_output=True, text=True, timeout=60)
        self.assertEqual(json.loads(outside.stdout), {"search": ["done", 0], "request": ["done", 0],
                                                      "add": ["done", 0], "listed": True})  # fmt: skip
        self.assertEqual(self.report(code, *numbers), {"search": ["refused", 1], "request": ["refused", 1],
                                                       "add": ["refused", 1], "listed": "unreadable"})  # fmt: skip

    def test_the_key_filter_holds_for_the_other_ways_to_call_the_kernel(self) -> None:
        if os.uname().machine != "x86_64":
            return self.assertEqual(os.uname().machine, "aarch64")  # It has neither of the two.
        x32 = "import ctypes; l = ctypes.CDLL(None, use_errno=True); print([l.syscall(0x40000000 + 39), ctypes.get_errno()])"
        self.assertEqual(self.report(x32), [-1, 1])
        # getpid through the 32-bit entry: mov eax, 20; int 0x80; ret.
        entry = """
import ctypes, mmap
page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
page.write(bytes.fromhex("b814000000cd80c3"))
print(ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))())
"""
        outside = subprocess.run([PYTHON, "-I", "-c", entry], capture_output=True, text=True, timeout=60)
        self.assertEqual(outside.returncode, 0, "this machine has no 32-bit entry to try")
        self.assertEqual(inside(entry).returncode, 128 + signal.SIGSYS)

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
