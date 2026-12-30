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

- **Non-root enforcement**: Refuses to run as `uid 0` or `euid 0` (`BwrapIsolationError`); evaluations must run under a dedicated unprivileged Linux user.
- **Single canonical empty-root command builder (`build_base_bwrap_args`)**: Shared by startup self-check, runtime execution, and inside-sandbox Linux tests (`eval/tests/test_bwrap_isolation_linux.py`, matching the baseline kernel checks in `eval/tests/test_sandbox_bwrap.py`). Mounts only read-only `/usr` plus usr-merge symlinks (`/bin`, `/lib`, `/lib64`), fresh `/proc` with `/proc/keys` and `/proc/key-users` masked by `/dev/null`, `/proc/sys`, `/proc/irq`, and `/proc/bus` covered by read-only empty `tmpfs`, `/proc/sysrq-trigger` read-only bound (`--ro-bind-try`), minimal `/dev`, and size-bounded ephemeral `tmpfs` mounts on `/tmp` (512 MiB) and `/dev/shm` (64 MiB) (never `/` or `/etc`), then remounts `/` read-only (`--remount-ro /`). Runtime execution adds only explicit read-only tool binaries, read-only `/run/rsia-sock`, writable `/workspace`, and writable `/home/sandbox`. `moved-out/`, grader directories, credentials, ledger directories, arm data directories, host `$HOME`, and sensitive host dotfiles (`.ssh`, `.aws`, `.gnupg`, `.netrc`, `.git-credentials`, `.config`) are never mounted.
- **Symlink-resolved executables (`resolve_sandbox_executable`)**: Host executable paths (including existing host symlinks under `/tmp/...`) are resolved with `os.path.realpath` before launching `bwrap` so symlinks routed through `/etc` (such as `/etc/alternatives`) land directly under `/usr`. The in-sandbox bridge runs under `python -I -B -c` so `/workspace` files cannot shadow stdlib modules.
- **Seccomp BPF filter (`key_filter()`)**: Every `bwrap` launch passes a 20-instruction seccomp BPF filter (`--seccomp <fd>`) that kills foreign architectures, refuses x32 ABI syscalls, keyring syscalls (`add_key`, `request_key`, `keyctl`), and `io_uring_setup` (`425`) with `EPERM`, refuses `clone3` (`435`) with `ENOSYS` (so glibc `pthread_create` falls back cleanly to `clone`), and restricts `socket` / `socketpair` to an explicit address-family allowlist (`AF_UNIX`, `AF_INET`, `AF_INET6`; all other families including `AF_VSOCK`, `AF_NETLINK`, and `AF_PACKET` fail with `EAFNOSUPPORT`). Startup `--self-check` verifies both `/proc/sys`/`/proc/sysrq-trigger`/`/proc/irq`/`/proc/bus` write refusal and `AF_VSOCK` `EAFNOSUPPORT` live inside the sandbox.
- **No leaked host environment, file descriptors, or cmdline secrets**: `bwrap` is always spawned with an empty host environment (`env={}`, keeping `/proc/1/environ` empty), stdin connected to `/dev/null`, stdout/stderr connected to pipes, and `close_fds=True`. The bridge startup status pipe is marked non-inheritable and closed before spawning/waiting on the target command so it never leaks into the command's open fds. Because `/proc/1/cmdline` is readable inside the sandbox, callers must never pass real model API keys or secrets in `command_argv` or `env`.
- **Isolated network namespace (`--unshare-net`)**: Only private `lo` exists inside the sandbox, and `AF_VSOCK` is blocked by seccomp (`EAFNOSUPPORT`). Exactly two hardcoded host loopback ports (metering proxy and arm service) are exposed via `/run/rsia-sock/proxy.sock` and `/run/rsia-sock/arm.sock` (`0700` socket directory, `0600` socket files); both host and in-sandbox bridge forwarders enforce bounded concurrent connection caps (`max_conns=64`, ceiling `256`), immediately close excess connections without spawning unbounded worker threads, shut down active connections on bridge teardown, and never accept target addresses from inside the sandbox.
- **Startup failure vs command exit and timeout semantics**: `run_in_bwrap_sandbox` uses a dedicated status pipe between the in-sandbox bridge and the host supervisor. If `bwrap`, the bridge, or target `execve` fails to start before the target command executes, `BwrapIsolationError` is raised as an infrastructure failure rather than returning `returncode=1`. Once the target command starts, its exit code (or POSIX `128 + sig` for signal termination) is returned in `BwrapRunResult` strictly as a self-reported value (never treated by the runner as pass/fail grading or as an infrastructure failure signal). If the started command exceeds `timeout_secs` and descendant cleanup is confirmed (`ECHILD`), `BwrapTimeoutError` is raised (carrying captured `stdout`, `stderr`, and `duration_ms`): timeout is a wall-clock truncation outcome (`truncated_wall_clock`, scored as `y = 0` per `plan2:D-116` and `plan2:RV-104`), **not** an infrastructure failure (`BwrapTimeoutError` does not inherit from `BwrapIsolationError`, and callers must not treat it as an infrastructure failure or invalid cluster).
- **Isolated namespaces, parent-death coupling, bounded timeout, & confirmed teardown**: `bwrap` runs with `--unshare-user --unshare-pid --unshare-net --unshare-ipc --unshare-uts --unshare-cgroup --hostname sandbox --disable-userns --new-session --die-with-parent --cap-drop ALL --clearenv`. `timeout_secs` is mandatory, positive, finite, and bounded (`<= 3600s`; never `None`). Every `bwrap` invocation runs under an isolated host supervisor (`python -I -B -c`) with `PR_SET_CHILD_SUBREAPER`, `PR_SET_PDEATHSIG(SIGTERM)` + `getppid()` race check, and an OS parent-death watcher pipe so killing the runner terminates the supervisor and every sandbox descendant immediately. Teardown confirms `ECHILD` twice within `cleanup_deadline_secs` or raises `BwrapCleanupError` (an infrastructure failure); callers must halt subsequent arm runs on `BwrapCleanupError` before grading, rolling back, or reading the worktree. On confirmed teardown after a wall-clock timeout, `BwrapTimeoutError` is raised as truncation rather than an infrastructure failure.
- **Non-dumpable bridge and supervisor (`PR_SET_DUMPABLE=0`)**: Both the in-sandbox bridge process (`_SANDBOX_PID1_BRIDGE_SCRIPT`) and the host supervisor (`_HOST_BWRAP_SUPERVISOR_SCRIPT`) call `prctl(PR_SET_DUMPABLE, 0)` on Linux before starting listeners or launching the target command, preventing the sandboxed target from attaching via `ptrace` or reading `/proc/<bridge_pid>/mem` or `/proc/<bridge_pid>/fd`.
- **Runner-fixed executor command (`bwrap_executor_argv`)**: `TwoArmRunner.run_in_bwrap` executes only the runner-pinned host executable (`bwrap_executor_argv`), never a candidate-supplied or sandbox-writable binary; both `validate_fixed_executor_argv` and `build_bwrap_argv` refuse relative paths, hook-skipping flags, and executables residing under `/workspace`, `/home/sandbox`, `/tmp`, `/dev/shm`, `/run/rsia-sock`, `eval_root`, `worktree_dir`, `home_dir`, or `sock_dir`.
- **Mount-path segment hygiene & `/proc/self/mountinfo`**: `validate_mount_sources` rejects bind-mount sources that overlap host `$HOME`, contain the host username in any path segment, or contain token/credential material. Column 4 of `/proc/self/mountinfo` still reflects the host bind-mount source path segments (`registration_id`, candidate ID if present, `arm_run_id`) as documented in `docs/known-limits.md`.
- **Allowlisted environment (`--clearenv`)**: Starts empty and exports only explicit allowlisted variables via `--setenv`.

## Runner Interlocks & Current Scope Boundaries

- **Non-loopback interlock (`TwoArmRunner`)**: Whenever the bound metering proxy does not target a loopback IP literal (including any proxy omitting `upstream_is_loopback`), `TwoArmRunner` closes the proxy and refuses with `PreDispatchCheckError` (zero dispatches) unless `require_bwrap_isolation=True`, the executor is the runner's own `run_bwrap_session` with a pinned host `bwrap_executor_argv`, and either the plan contains no `test_command` subtasks or grader `bwrap` isolation is enabled.
- **Hidden-test path separation & command preflight**: Before launching any arm or sending any upstream request, `run_all` inspects every distinct `test_command[0]` in the plan using the exact same mount-source collector (`bwrap_isolation.collect_sandbox_ro_mount_sources`) used at runtime. Absolute `test_command[0]` paths missing on the host and bare commands missing from sandbox `PATH` (`/usr/bin:/bin`) fail immediately with `PreDispatchCheckError` (zero dispatches); in-tree relative scripts are skipped during host preflight because they reside in the submission or hidden tests. `run_all` also refuses execution if any subtask `hidden_test_file`, `hidden_tests_dir`, or `expected_answer_path` overlaps (equal, ancestor, or descendant, resolved lexically and via `realpath`) any sandbox mount source (`eval_root`, `shared_host_config_dir`, `repo_source`, `bwrap_executor_argv[0]`, and every read-only mount source collected for runtime or any planned `test_command[0]`, including `/usr`, `bwrap_extra_ro_paths`, and non-`/usr` runtime prefix directories).
- **Pre-gate request caps (`MeteringProxyServer`)**: Before invoking `dispatch_gate.before_forward`, requests declaring `max_tokens`/`max_output_tokens`/`max_completion_tokens` above `profile_max_output_tokens` fail with HTTP `400` (`declared_output_exceeds_profile`), and request bodies exceeding `max_request_body_bytes` (default `MAX_REQUEST_BODY_BYTES = 2 MiB`) fail with HTTP `413` (`payload_too_large`), without recording a gate refusal or stopping the dispatch ledger.
- **Authorized proxy construction**: Only `make_verified_bound_proxy_factory` is public for non-loopback endpoints (and rejects non-`None` `validator_script` or non-default `main_ref` overrides on non-loopback endpoints). `make_loopback_test_proxy_factory` is restricted strictly to loopback IP endpoints for offline testing.
- **Grader `bwrap` isolation (`grade_worktree_copy(..., use_bwrap=True)`)**: Building the fresh baseline grading tree, copying the submission, and overlaying hidden tests remain outside the sandbox in trusted host code. Only the untrusted `test_command` runs inside `run_in_bwrap_sandbox` (`enable_network_bridge=False`): read-write access is restricted strictly to the grading copy (`/workspace`), `/tmp` and `/home/sandbox` (`HOME`) are bounded `tmpfs` mounts, networking is unshared with zero bridges, zero tokens/secrets, and zero mounts of `eval_root`, ledgers, `outcomes.jsonl`, or other tasks' hidden directories. Grading verdicts rely strictly on the outer host supervisor's single-line JSON pipe output (`test_command` stdout/stderr are discarded to `/dev/null`).
  - **Shared-sandbox verdict residual**: Grading verdicts are derived solely from the test command's exit code. Because submission code and hidden tests execute inside the same sandbox under the same user account, submission code can cause the test command to exit `0` (for example via early process exit such as `os._exit(0)`, monkey-patching the test framework, placing a root `conftest.py` or shadowing module with the same name, modifying build/test configuration, or replacing an in-tree test script). The grader does not defend against this tampering class; manual spot-checks serve as the fallback control.
  - **Task-authoring constraints**: Use a bare command on sandbox `PATH` (`/usr/bin:/bin`) or a script stored inside the hidden-tests directory as `test_command`; place every file whose content must remain trusted (such as top-level `__init__.py`, `conftest.py`, `pytest.ini`, and test scripts) inside the hidden-tests directory so trusted host code overlays it before sandbox execution.
  - **Grader resource and outcome limits**: (1) The grading copy's filesystem disk space, memory, and process count are uncapped (a submission can exhaust host resources and stall or crash the runner, wasting that arm run's spend); (2) grader timeouts (`GraderTimeoutError`) are recorded as `infra_failure` (`y = null`) after up to 2 in-place retries on the preserved worktree, so a failing submission can deliberately hang to convert a fail into an invalidated arm/cluster (`plan2:D-44`); (3) signal termination (for example `SIGKILL`, exit code `128 + sig = 137`) and filling the bounded `/tmp` or `/home/sandbox` `tmpfs` mounts exit non-zero and are recorded as test failure (`passed = False`, `y = 0`).
- **Current known limits prior to paid execution**:
  - Resume/checkpoint continuation is not enabled yet (deferred to the interim/resume follow-up; `run_all` fails closed with zero deletions if `outcomes.jsonl` is non-empty or has duplicate keys, any planned `arm_run_id` attempt `0..2` directory exists, or the dispatch ledger already holds rows for a planned `arm_run_id`).
  - Online budget authorization verification currently runs once prior to first dispatch rather than re-verifying before every arm run (deferred to the interim/resume follow-up).
  - Full live-kernel end-to-end loopback smoke execution (running both agent session and grader inside `bwrap`) is deferred to the loopback smoke follow-up.
