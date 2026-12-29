# Evaluation Runner Isolation Setup (`bwrap`)

Kernel-enforced sandbox isolation (`eval/runner/bwrap_isolation.py`) is **Linux-only** and **fails closed** whenever `bwrap` or unprivileged Linux namespaces are unavailable.

## Platform Scope

- **Linux (authoritative evaluation host, e.g. Ubuntu 24.04)**: Required for isolated evaluation runs and for any paid evaluation run.
- **macOS**: Supported for **offline unit tests only**. Paid or isolated evaluation runs are not supported on macOS and fail closed if invoked.

## Ubuntu 24.04 Host Setup

1. Install the non-setuid system `bubblewrap` package from the Ubuntu archive:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends bubblewrap
test -x /usr/bin/bwrap
test ! -u /usr/bin/bwrap
bwrap --version
sha256sum /usr/bin/bwrap
```

2. Ubuntu 24.04 enables `kernel.apparmor_restrict_unprivileged_userns=1` by default. Keep that global restriction enabled and install a scoped AppArmor profile permitting `userns` only for `/usr/bin/bwrap`:

```bash
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
PROFILE
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

3. Verify with the single canonical self-check command shared by runtime and CI:

```bash
python3 eval/runner/bwrap_isolation.py --self-check
```

A healthy host exits `0` and prints a `rsia.bwrap_env.v1` JSON record containing `bwrap_path`, `bwrap_version`, `bwrap_sha256`, and `"self_check_ok": true`.

## Isolation Guarantees

- **Single canonical empty-root command builder (`build_base_bwrap_args`)**: Shared by startup self-check, runtime execution, and inside-sandbox Linux tests (`eval/tests/test_bwrap_isolation_linux.py`, matching the baseline kernel checks in `eval/tests/test_sandbox_bwrap.py`). Mounts only read-only `/usr` plus usr-merge symlinks (`/bin`, `/lib`, `/lib64`), fresh `/proc` with `/proc/keys` and `/proc/key-users` masked by `/dev/null`, minimal `/dev`, and ephemeral `/tmp` (never `/` or `/etc`). Runtime execution adds only explicit read-only tool binaries, read-only `/run/rsia-sock`, writable `/workspace`, and writable `/home/sandbox`. `moved-out/`, grader directories, credentials, ledger directories, arm data directories, and host `$HOME` are never mounted.
- **Symlink-resolved executables (`resolve_sandbox_executable`)**: Host executable paths are resolved with `os.path.realpath` before launching `bwrap` so symlinks routed through `/etc` (such as `/etc/alternatives`) land directly under `/usr`. The in-sandbox bridge runs under `python -I -B -c` so `/workspace` files cannot shadow stdlib modules.
- **Kernel keyring blocked (`key_filter()`)**: Kernel keyrings are not namespaced. Every `bwrap` launch passes a seccomp BPF filter (`--seccomp <fd>` via `pass_fds=(fd,)`) that refuses `add_key`, `request_key`, and `keyctl` (plus x32 ABI syscalls) with `EPERM`, kills foreign architectures, and masks `/proc/keys` and `/proc/key-users` with `/dev/null`.
- **No leaked host environment, file descriptors, or cmdline secrets**: `bwrap` is always spawned with an empty host environment (`env={}`, keeping `/proc/1/environ` empty), stdin connected to `/dev/null`, stdout/stderr connected to pipes, and `close_fds=True` passing only the unlinked seccomp rule descriptor. Because `/proc/1/cmdline` is readable inside the sandbox, callers must never pass real model API keys or secrets in `command_argv` or `env`.
- **Isolated network namespace (`--unshare-net`)**: Only private `lo` exists inside the sandbox. Exactly two hardcoded host loopback ports (metering proxy and arm service) are exposed via `/run/rsia-sock/proxy.sock` and `/run/rsia-sock/arm.sock`; the host forwarder never accepts target addresses from inside the sandbox.
- **Isolated namespaces, capabilities, & confirmed teardown**: `bwrap` runs with `--unshare-user --unshare-pid --unshare-net --unshare-ipc --unshare-uts --unshare-cgroup --hostname sandbox --disable-userns --new-session --die-with-parent --cap-drop ALL --clearenv`. Every `bwrap` invocation runs under an isolated host `PR_SET_CHILD_SUBREAPER` supervisor (`python -I -B -c`) that kills and reaps all remaining sandbox/namespace descendants until `waitpid(-1, WNOHANG)` raises `ECHILD` and a second confirmation pass verifies zero remaining children. If teardown cannot be confirmed within `cleanup_deadline_secs`, `BwrapCleanupError` is raised; callers must treat it as an infrastructure failure and halt subsequent arm runs before grading, rolling back, or reading the worktree.
- **Allowlisted environment (`--clearenv`)**: Starts empty and exports only explicit allowlisted variables via `--setenv`.
