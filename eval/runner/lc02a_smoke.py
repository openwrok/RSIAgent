#!/usr/bin/env python3
"""Offline loopback zero-spend Gate 0 smoke verification suite (plan2:LC-02a).

Exercises the Gate 0 evaluation pipeline against local loopback fixtures with
zero paid calls and zero tag pushes.
  - Default offline mode (`--require-live-bwrap` and/or `--rsia-binary` omitted)
    runs a partial loopback check (`lc02a_complete: false`) with explicit
    stand-ins recorded in `stand_ins`.
  - Unified live-bwrap + real-backend mode (`--require-live-bwrap` AND
    `--rsia-binary <path>`) runs one single end-to-end run where an arm-blind
    agent inside `bwrap` triggers `eval/memmin/hook_recall.py` from sandbox
    `hooks.json` and `eval/memmin/mcp_stdio.py` from sandbox `mcp.json` over
    the same bridged loopback `arm_port` to `eval/memmin/server.py` backed by
    isolated single-identity empty-DB `rsia serve` processes on both arms,
    grades in a separate no-bridge `bwrap` sandbox, verifies SQLite run IDs,
    runs real canary checkpoints (1, 3, 4), checks XML-unescaped echo leaks
    and per-session sandbox environment credential scans, reconciles manifest
    spend 1:1 with `dispatches.jsonl`, deletes `eval_root`, and recomputes
    archive metrics.
  - `lc02a_complete` is `true` ONLY when that unified `--require-live-bwrap`
    run passes against a `rsia-v1.0.1-kernel` binary with zero null metrics,
    `paid_calls == 0`, and `stand_ins` limited strictly to the three allowed
    classes (`loopback_model_endpoint`, `executor_is_scripted_stub`, and
    `item3_and_4a_direct_proxy_bare_ledger`).

Checks covered:
  1. Placeholder-free loopback Gate 0 registration validated by
     eval/gate0/rsia-gate0-validate.py (plus non-loopback IP refusal and
     one-way authorization reference to registration_sha256).
  2. One 3-subtask cluster across two arms (no_mem_matched and mem_min, k=1)
     with distinct session per subtask, pre-launch exposure ledger write,
     complete outcome rows (usage_by_category + subtasks), measured credential
     scan and proxy egress counts, real canary checkpoints (1, 3, 4), and
     strict F7 watermarked delivery verification on loopback model requests.
  3. Three-layer spend hard stop: independent single-layer refusals for
     Layer 1 ([1]), Layer 2 ([2]), and Layer 3 ([3]) with zero upstream
     dispatch on refused calls, exact settled == C_cap refusal, and Layer 3
     reserve exclusion.
  4. Metering proxy and runner rules: usage_incomplete settled at reserve u
     into total/part without incrementing Layer 3 C_cap, zero credential leak
     verified by eval/runner/credential_scan.py with bait control, 2 s wall
     clock timeout (truncated_wall_clock), token_cap_exceeded non-truncation,
     canary_oversize with zero upstream dispatch, and Layer 1 authorization
     total hard stop through TwoArmRunner -> invalid_budget_stopped.
  5. Removal of all 8 registered host-config paths from governance/host-config-paths.txt.
  6. Deletion of temporary eval_root followed by exact metric recomputation
     purely from sanitized outcomes.jsonl and committed archive metadata.

Python 3.12 standard library only. Covers plan2:P0-5, plan2:D-32, plan2:D-66,
plan2:D-79, plan2:D-80, plan2:D-85, plan2:D-96, plan2:D-105, plan2:D-121,
plan2:AM-30, plan2:AM-32, and plan2:LC-02a.
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

SMOKE_REPORT_SCHEMA = "rsia.lc02a_smoke_report.v1"
ALLOWED_COMPLETE_STAND_IN_PREFIXES: frozenset[str] = frozenset(
    {
        "loopback_model_endpoint:",
        "executor_is_scripted_stub:",
        "item3_and_4a_direct_proxy_bare_ledger:",
    }
)
BASE_ALLOWED_STAND_INS: tuple[str, ...] = (
    "loopback_model_endpoint: local loopback HTTP model fixture is used instead of a live paid provider endpoint",
    "executor_is_scripted_stub: scripted Python executor is used instead of a real coding-agent CLI",
    "item3_and_4a_direct_proxy_bare_ledger: item 3 hard-stop checks and item 4a usage_incomplete connect directly to MeteringProxyServer with a bare HardStopDispatchLedger (bypassing TwoArmRunner and run_eval.py)",
)
SMOKE_STAND_INS: tuple[str, ...] = (
    *BASE_ALLOWED_STAND_INS,
    "live_bwrap_not_run: --require-live-bwrap was not executed in a unified live-kernel run",
    "memory_backend_is_in_memory_dict_and_harness_assembled_injection: item 2 uses an in-memory Python dict and assembles <rsia_memory_context> directly without invoking a real RSIA backend or eval/memmin/",
    "hooks_are_empty_stub: shared_host_config_dir in offline mode uses empty stub hooks.json and mcp.json without real hook or MCP execution inside bwrap",
)
_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RUNNER_DIR = Path(__file__).resolve().parent
GATE0_VALIDATOR_PATH = REPO_ROOT / "eval" / "gate0" / "rsia-gate0-validate.py"
GATE0_TEMPLATE_PATH = REPO_ROOT / "eval" / "gate0" / "schema" / "template.registration.json"
HOST_CONFIG_PATHS_REL = "governance/host-config-paths.txt"
SIGNFLIP_PATH = REPO_ROOT / "scripts" / "signflip_descriptive.py"


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


gate0_validate = _load_module("rsia_gate0_validate", GATE0_VALIDATOR_PATH)
runner_mod = _load_module("rsia_two_arm_runner", RUNNER_DIR / "runner.py")
gate0_report = _load_module("rsia_gate0_report", RUNNER_DIR / "gate0_report.py")
cred_scan = _load_module("rsia_credential_scan", RUNNER_DIR / "credential_scan.py")
signflip_mod = _load_module("rsia_signflip_descriptive", SIGNFLIP_PATH)
canary_probes = runner_mod.canary_probes
metering_proxy = runner_mod.metering_proxy
dispatch_ledger = runner_mod.dispatch_ledger
sandbox_mod = runner_mod.sandbox_mod


def _write_0600(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(os.fsencode(str(path)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _extract_credential_findings(
    scan_report: Mapping[str, Any],
    *,
    scan_rc: int | None = None,
) -> int | None:
    """Extract integer real_credential_count from a credential_scan.py JSON report.

    When real credentials are found, credential_scan.main() exits with code 1
    while printing valid JSON containing real_credential_count > 0. Always
    return that integer count rather than collapsing it to None. Return 0 ONLY
    when the scan genuinely passed (`status == 'pass'`, `control_detected` is
    True, zero scan errors, and `scan_rc` is 0 if provided); exit-2 incomplete
    scans (e.g. `uncovered_credential` or unreadable files) MUST return None.
    """
    count = scan_report.get("real_credential_count")
    if type(count) is not int or count < 0:
        return None
    if count > 0:
        return count
    if (
        scan_report.get("status") == "pass"
        and bool(scan_report.get("control_detected"))
        and not scan_report.get("errors")
        and (scan_rc is None or scan_rc == 0)
    ):
        return 0
    return None


def _count_arm_skill_deliveries(
    transcripts_by_arm: Mapping[str, Sequence[str]],
    upstream_reqs: Sequence[Mapping[str, Any]] = (),
    *,
    nonce_to_arm: Mapping[str, str] | None = None,
) -> tuple[int, int]:
    """Count valid watermarked `<rsia_skill_context>` items from actual arm transcripts and requests."""
    counts = {"mem_min": 0, "no_mem_matched": 0}
    seen_texts: dict[str, set[str]] = {"mem_min": set(), "no_mem_matched": set()}
    for arm in ("mem_min", "no_mem_matched"):
        for text in transcripts_by_arm.get(arm, ()):
            if isinstance(text, str) and text and text not in seen_texts[arm]:
                seen_texts[arm].add(text)
                _, _, skill_items = runner_mod.count_transcript_deliveries(text)
                counts[arm] += skill_items
    for req in upstream_reqs:
        body = req.get("body") if isinstance(req, Mapping) else None
        msgs = body.get("messages") if isinstance(body, Mapping) else None
        if not isinstance(msgs, list) or not msgs:
            continue
        first_msg = msgs[0]
        msg = first_msg.get("content") if isinstance(first_msg, Mapping) else None
        if not isinstance(msg, str) or not msg or msg.startswith("CANARY_PROBE:"):
            continue
        arm_name: str | None = None
        prompt_tail = msg.splitlines()[-1] if msg.splitlines() else msg
        if nonce_to_arm:
            for nonce, mapped_arm in nonce_to_arm.items():
                if f"nonce={nonce}] " in prompt_tail:
                    arm_name = mapped_arm
                    break
        if arm_name is None:
            for cand in ("mem_min", "no_mem_matched"):
                if f"[arm={cand} " in prompt_tail:
                    arm_name = cand
                    break
        if arm_name in counts and msg not in seen_texts[arm_name]:
            seen_texts[arm_name].add(msg)
            _, _, skill_items = runner_mod.count_transcript_deliveries(msg)
            counts[arm_name] += skill_items
    return counts["mem_min"], counts["no_mem_matched"]


def _extract_first_message_text(body: Mapping[str, Any]) -> str:
    msgs = body.get("messages") if isinstance(body, Mapping) else None
    if isinstance(msgs, list) and msgs and isinstance(msgs[0], Mapping):
        content = msgs[0].get("content")
        if isinstance(content, str):
            return content
    return ""


def _canary_probe_reply_if_applicable(body: Mapping[str, Any]) -> str | None:
    msg = _extract_first_message_text(body)
    if msg.startswith("CANARY_PROBE:"):
        return msg[len("CANARY_PROBE:") :]
    return None


def _run_real_canary_checkpoints(
    base_dir: Path,
    *,
    proxy_factory: Callable[[Any], Any],
    model_host: str,
    model_version_string: str,
    budget_line: str,
    registration_id: str,
    checkpoint_ids: Sequence[int] = (1, 3, 4),
    repeats_per_probe: int = 3,
) -> dict[int, dict[str, Any]]:
    """Execute real runner_mod.run_canary_checkpoint calls against the loopback fixture."""
    probes = [
        {
            "probe_id": f"p{i:02d}",
            "body": json.dumps(
                {
                    "model": model_version_string,
                    "max_tokens": canary_probes.PROBE_OUTPUT_CAP,
                    "messages": [{"role": "user", "content": f"CANARY_PROBE:ans-{i:02d}"}],
                }
            ),
            "answer": f"ans-{i:02d}",
        }
        for i in range(canary_probes.PROBE_COUNT)
    ]
    probe_bytes = (
        json.dumps({"schema": canary_probes.PROBE_SET_SCHEMA, "probes": probes}) + "\n"
    ).encode("utf-8")
    defects = canary_probes.probe_set_defects(probe_bytes)
    if defects:
        raise RuntimeError(f"internal smoke canary probe set invalid: {defects!r}")
    probe_path = base_dir / "canary-probes.json"
    probe_path.write_bytes(probe_bytes)
    expected_sha = canary_probes.probe_set_digest(probe_bytes)

    summaries: dict[int, dict[str, Any]] = {}
    for cp_id in checkpoint_ids:
        res = runner_mod.run_canary_checkpoint(
            probe_set_path=probe_path,
            expected_probe_set_sha256=expected_sha,
            checkpoint_id=int(cp_id),
            proxy_factory=proxy_factory,
            model_host=model_host,
            model_version_string=model_version_string,
            budget_line=budget_line,
            registration_id=registration_id,
            repeats_per_probe=repeats_per_probe,
        )
        summaries[int(cp_id)] = {
            "status": res["status"],
            "completed": bool(res["completed"]),
            "total_runs": int(res["total_runs"]),
            "passed_runs": int(res["passed_runs"]),
            "model_mismatch_count": int(res["model_mismatch_count"]),
        }
    return summaries


def _collect_null_metric_stand_ins(sections: Mapping[str, Any]) -> list[str]:
    """Return explicit stand_ins entries for any measured audit/metric field whose value is None."""
    tracked_keys = (
        "real_credential_findings",
        "disallowed_egress_attempts",
        "skill_deliveries_treat",
        "skill_deliveries_ctrl",
        "memmin_jsonl_echo_leaks",
    )
    entries: list[str] = []
    for section_name, section_obj in sections.items():
        if not isinstance(section_obj, Mapping):
            continue
        for key in tracked_keys:
            if key in section_obj and section_obj[key] is None:
                entries.append(
                    f"null_metric:{section_name}.{key}: audit metric is null (unmeasured or incomplete)"
                )
    return entries


def _stand_ins_allow_complete(stand_ins: Sequence[str]) -> bool:
    """Return True iff every stand-in belongs strictly to the 3 allowed LC-02a complete classes."""
    return all(
        any(item.startswith(prefix) for prefix in ALLOWED_COMPLETE_STAND_IN_PREFIXES)
        for item in stand_ins
    )


_ALLOWED_GIT_HOST_ENV_KEYS: frozenset[str] = frozenset(
    {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"}
)


def _git_env(*, timestamp: str = "1736899200 +0000") -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in _ALLOWED_GIT_HOST_ENV_KEYS and isinstance(v, str)
    }
    if not env.get("PATH"):
        env["PATH"] = "/usr/bin:/bin"
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_AUTHOR_NAME="LC02a Fixture",
        GIT_AUTHOR_EMAIL="fixture@example.invalid",
        GIT_COMMITTER_NAME="LC02a Fixture",
        GIT_COMMITTER_EMAIL="fixture@example.invalid",
        GIT_AUTHOR_DATE=timestamp,
        GIT_COMMITTER_DATE=timestamp,
    )
    return env


def _git(repo: Path, args: list[str], *, timestamp: str = "1736899200 +0000") -> str:
    res = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        cwd=str(repo),
        env=_git_env(timestamp=timestamp),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({res.returncode}): "
            f"{res.stderr.decode('utf-8', errors='replace')}"
        )
    return res.stdout.decode("utf-8", errors="replace").strip()


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _LoopbackModelFixture:
    """Local 127.0.0.1 mock model endpoint recording every received request."""

    def __init__(
        self,
        *,
        model: str = "syn-loopback-model-v1",
        usage_fn: Callable[[int, dict[str, Any]], dict[str, Any] | None] | None = None,
        reply_fn: Callable[[int, dict[str, Any]], str] | None = None,
    ) -> None:
        self.model = model
        self.usage_fn = usage_fn
        self.reply_fn = reply_fn
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                with parent._lock:
                    idx = len(parent.requests)
                    parent.requests.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": parsed,
                        }
                    )
                usage = (
                    parent.usage_fn(idx, parsed)
                    if parent.usage_fn is not None
                    else {
                        "input_tokens": 200,
                        "output_tokens": 50,
                        "cache_read_input_tokens": 0,
                        "cache_creation_input_tokens": 0,
                    }
                )
                reply_text = (
                    parent.reply_fn(idx, parsed)
                    if parent.reply_fn is not None
                    else f"reply-{idx}"
                )
                resp: dict[str, Any] = {
                    "id": f"msg_{idx}",
                    "model": parent.model,
                    "content": [{"type": "text", "text": reply_text}],
                }
                if usage is not None:
                    resp["usage"] = usage
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._server = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def endpoint_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1/messages"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _http_post_via_proxy(
    proxy_url: str,
    model_host: str,
    body_obj: dict[str, Any],
    *,
    path: str = "/v1/messages",
) -> tuple[int, dict[str, Any]]:
    body_bytes = json.dumps(body_obj).encode("utf-8")
    req = urllib.request.Request(
        f"{proxy_url.rstrip('/')}{path}",
        data=body_bytes,
        headers={
            "Host": model_host,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with _NO_ENV_PROXY_OPENER.open(req, timeout=30) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        return int(err.code), parsed


def _wrap_proxy_factory(
    factory: Callable[..., Any], sink: list[Any]
) -> Callable[..., Any]:
    """Wrap a proxy factory to capture every MeteringProxyServer instance for audit."""
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        proxy = factory(*args, **kwargs)
        sink.append(proxy)
        return proxy

    for attr in ("reverify_authorization",):
        if hasattr(factory, attr):
            setattr(_wrapped, attr, getattr(factory, attr))
    return _wrapped


def _collect_proxy_dispatch_records(proxies: Sequence[Any]) -> list[dict[str, Any]]:
    """Extract forwarded model dispatch endpoint records from MeteringProxyServer instances."""
    records: list[dict[str, Any]] = []
    for proxy in proxies:
        endpoint = str(getattr(getattr(proxy, "config", None), "model_endpoint", "") or "")
        for ev in proxy.egress_log:
            if getattr(ev, "is_model_endpoint", False) and getattr(ev, "allowed", False):
                records.append(
                    {
                        "endpoint": endpoint,
                        "host": str(ev.host),
                        "port": int(ev.port),
                        "allowed": True,
                        "is_model_endpoint": True,
                    }
                )
    return records


def count_non_loopback_dispatches(dispatch_records: Sequence[Mapping[str, Any]]) -> int:
    """Count dispatch records targeting any non-loopback endpoint (plan2:LC-02a).

    Fails closed: any record whose endpoint/host cannot be parsed as a loopback
    IP literal (127.0.0.0/8 or ::1) is counted as a paid/non-loopback call.
    """
    paid = 0
    for rec in dispatch_records:
        host: str | None = None
        endpoint = rec.get("endpoint")
        if isinstance(endpoint, str) and endpoint.strip():
            parsed = urllib.parse.urlsplit(endpoint.strip())
            host = parsed.hostname
        elif isinstance(rec.get("host"), str) and rec["host"].strip():
            host = rec["host"].strip()
        if not host or not metering_proxy._is_loopback_ip_literal(host):
            paid += 1
    return paid


def _apply_watermark_tamper(block: str, tamper: str | None) -> str:
    """Apply an explicit watermark tamper mode for F7 negative testing."""
    if tamper is None:
        return block
    prefix = f'<rsia_memory_context watermark="{runner_mod.WATERMARK_PREFIX}'
    if not block.startswith(prefix):
        raise ValueError("expected spec-formatted watermark block")
    digest_start = len(prefix)
    digest_end = digest_start + 64
    digest = block[digest_start:digest_end]
    if tamper == "strip_watermark":
        return "<rsia_memory_context>" + block[digest_end + 2 :]
    if tamper == "flip_digest_char":
        flipped = ("1" if digest[0] == "0" else "0") + digest[1:]
        return block[:digest_start] + flipped + block[digest_end:]
    if tamper == "alter_body_byte":
        body_start = digest_end + 2
        close_idx = block.rfind("</rsia_memory_context>")
        body = block[body_start:close_idx]
        if "discovery:" in body:
            mutated = body.replace("discovery:", "Discovery:", 1)
        else:
            mutated = body + "x"
        return block[:body_start] + mutated + block[close_idx:]
    raise ValueError(f"unsupported watermark_tamper mode: {tamper!r}")


def _unit_prices() -> dict[str, Any]:
    """Exact 1 micro-dollar per token pricing for deterministic cap/reserve checks."""
    return {
        "input_micros_per_mtok": 1_000_000,
        "output_micros_per_mtok": 1_000_000,
        "usage_fields": {"input": "input_tokens", "output": "output_tokens"},
        "other": [
            {
                "category": "cache_read",
                "usage_field": "cache_read_input_tokens",
                "kind": "input",
                "micros_per_mtok": 100_000,
            },
            {
                "category": "cache_write_5m",
                "usage_field": "cache_creation_input_tokens",
                "kind": "input",
                "micros_per_mtok": 1_250_000,
            },
            {
                "category": "cache_write_1h",
                "usage_field": "cache_creation_1h_input_tokens",
                "kind": "input",
                "micros_per_mtok": 2_000_000,
            },
        ],
    }


def _make_shared_host_config_dir(base_dir: Path) -> tuple[Path, str, list[str]]:
    cfg_dir = base_dir / "shared-host-config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "hooks.json").write_text('{"hooks":[]}\n', encoding="utf-8")
    (cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    entries, _ = sandbox_mod.parse_host_config_paths_bytes(
        (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes()
    )
    entries_list = list(entries)
    (cfg_dir / "moved-paths.json").write_text(
        json.dumps(entries_list, indent=2) + "\n", encoding="utf-8"
    )
    _, digest = sandbox_mod.compute_host_config_digest(cfg_dir)
    return cfg_dir, digest, entries_list


def _create_task_repo_with_all_host_configs(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, ["init", "-q"])
    (repo_dir / "app.py").write_text("STEP = 0\n", encoding="utf-8")
    entries, _ = sandbox_mod.parse_host_config_paths_bytes(
        (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes()
    )
    for entry in entries:
        if entry.endswith("/"):
            target = repo_dir / entry.rstrip("/") / "host_cfg.txt"
        else:
            target = repo_dir / entry
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("host-config-placeholder\n", encoding="utf-8")
    _git(repo_dir, ["add", "-A", "-f"])
    _git(repo_dir, ["commit", "-q", "-m", "task repo with all 8 host config paths"])
    return _git(repo_dir, ["rev-parse", "HEAD"])


def _init_reg_repo_with_host_paths(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, ["init", "-q"])
    dest = repo_dir / HOST_CONFIG_PATHS_REL
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes((REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes())
    _git(repo_dir, ["add", "-A", "-f"])
    _git(repo_dir, ["commit", "-q", "-m", "register host-config-paths"])
    sha = _git(repo_dir, ["rev-parse", "HEAD"])
    _git(repo_dir, ["update-ref", "refs/remotes/origin/main", sha])
    return sha


def _commit_gate0_auth_on_main(repo_dir: Path, ledger: Any, *, attempt: int | None = 1) -> str:
    """Commit a matching budget authorization JSON onto refs/remotes/origin/main."""
    cfg = ledger.config
    is_gate0 = cfg.budget_line in dispatch_ledger.GATE0_BUDGET_LINES
    resolved_attempt = (1 if attempt is None else attempt) if is_gate0 else None
    auth_doc = {
        "schema": "rsia.budget_authorization.v1",
        "budget_line": cfg.budget_line,
        "attempt": resolved_attempt,
        "registration_id": cfg.registration_id,
        "authorization_seq": cfg.authorization_seq,
        "limit_usd_micros": cfg.limit_total_usd_micros,
        "parts": [
            {"part": part_name, "limit_usd_micros": part_limit}
            for part_name, part_limit in sorted(cfg.part_limits_usd_micros.items())
        ],
    }
    if is_gate0:
        assert cfg.registration_id is not None
        auth_path = (
            repo_dir
            / "eval"
            / "gate0"
            / cfg.registration_id
            / f"budget-auth-gate0-{cfg.registration_id}.json"
        )
    else:
        suffix = f"-{cfg.registration_id}" if cfg.registration_id else ""
        auth_path = (
            repo_dir
            / "eval"
            / "budget"
            / cfg.budget_line
            / f"budget-auth-{cfg.budget_line}{suffix}.json"
        )
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_text(json.dumps(auth_doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    inst_id = ledger.ledger_instance_id
    if isinstance(inst_id, str) and dispatch_ledger.is_valid_ledger_instance_id(inst_id):
        marker_rel = dispatch_ledger.expected_ledger_init_marker_rel_path(
            cfg.budget_line, cfg.registration_id
        )
        marker_path = repo_dir / marker_rel
        marker_path.parent.mkdir(parents=True, exist_ok=True)
        marker_doc = dispatch_ledger.build_ledger_init_marker_payload(
            cfg,
            ledger_instance_id=inst_id,
            authorization_seq=ledger.wal_header_authorization_seq,
            limit_digest=ledger.wal_header_limit_sha256,
        )
        marker_path.write_bytes(dispatch_ledger.canonical_jcs_bytes(marker_doc) + b"\n")
    _git(repo_dir, ["add", "-A", "-f"])
    _git(repo_dir, ["commit", "-q", "-m", f"commit budget auth for {cfg.budget_line}/{cfg.registration_id}"])
    sha = _git(repo_dir, ["rev-parse", "HEAD"])
    _git(repo_dir, ["update-ref", "refs/remotes/origin/main", sha])
    return sha


def _make_auth_repo_for_ledger(
    repo_dir: Path, ledger: Any, *, attempt: int | None = 1
) -> tuple[Path, str]:
    """Create a standalone local git repo with a matching budget authorization on origin/main."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, ["init", "-q"])
    sha = _commit_gate0_auth_on_main(repo_dir, ledger, attempt=attempt)
    return repo_dir, sha


def _build_three_subtask_hidden_tests(base_dir: Path) -> tuple[Any, ...]:
    hdir = base_dir / "hidden-tests"
    hdir.mkdir(parents=True, exist_ok=True)
    specs = []
    for step in (1, 2, 3):
        ht = hdir / f"test_s{step}.py"
        ht.write_text(
            "import pathlib, sys\n"
            f"val = pathlib.Path('app.py').read_text(encoding='utf-8').strip()\n"
            f"sys.exit(0 if val == 'STEP = {step}' else 1)\n",
            encoding="utf-8",
        )
        specs.append(
            runner_mod.SubtaskSpec(
                subtask_id=f"s{step}",
                prompt=f"Advance STEP to {step}",
                test_command=[sys.executable, ht.name],
                hidden_test_file=ht,
                grader_timeout_secs=15.0,
            )
        )
    return tuple(specs)


def _new_ledger(
    ledger_root: Path,
    *,
    budget_line: str,
    registration_id: str,
    limit_total: int,
    part_limits: dict[str, int],
) -> Any:
    ldir = ledger_root / dispatch_ledger.expected_dispatch_relative_dir(
        budget_line, registration_id
    )
    return dispatch_ledger.HardStopDispatchLedger.initialize_new(
        dispatch_ledger.HardStopConfig(
            budget_line=budget_line,
            registration_id=registration_id,
            authorization_seq=1,
            limit_total_usd_micros=limit_total,
            part_limits_usd_micros=part_limits,
            dispatches_path=ldir / "dispatches.jsonl",
            inflight_log_path=ldir / "inflight.jsonl",
            ledger_root=ledger_root,
        )
    )


def verify_item1_gate0_registration(work_root: Path) -> dict[str, Any]:
    """LC-02a(1): Validate placeholder-free loopback Gate 0 registration via rsia-gate0-validate.py."""
    repo = (work_root / "item1-reg-repo").resolve()
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-q"])

    doc = gate0_validate.loads_strict_json(GATE0_TEMPLATE_PATH.read_bytes())
    reg_id = "g0-20270115-lc02a"
    doc["registration_id"] = reg_id
    doc["exec_profile"]["endpoint_class"] = "loopback"
    doc["exec_profile"]["credential_kind"] = "local_loopback"
    doc["exec_profile"]["endpoint"] = "http://127.0.0.1:18080/v1/messages"
    doc["exec_profile"]["loopback"] = {
        "weights_digest": "a" * 64,
        "runtime_digest": "b" * 64,
        "shadow_input_micros_per_mtok": 2_000_000,
        "shadow_output_micros_per_mtok": 10_000_000,
    }
    doc["cost_metric"] = {"kind": "shadow_usd", "price_snapshot": None}
    doc["network_allowlist"] = ["127.0.0.1"]

    # 1) Grader file
    grader_file = repo / "eval" / "grader" / "grade.py"
    grader_file.parent.mkdir(parents=True, exist_ok=True)
    grader_file.write_text(
        '#!/usr/bin/env python3\n"""Deterministic loopback fixture grader."""\n\n\ndef grade() -> int:\n    return 0\n',
        encoding="utf-8",
    )

    # 2) Disjoint dev (2 repos x 13 clusters) and holdout (4 repos x 20 clusters) pools
    def _mk_cluster(cid: str, repo_url: str, base_commit: str, tmpl: str) -> dict[str, Any]:
        return {
            "cluster_id": cid,
            "repo_url": repo_url,
            "base_commit": base_commit,
            "parent_template": tmpl,
            "source": "public_repo_fixture",
            "exposure_status": "public_pretraining_unverified",
            "content_sha256": hashlib.sha256(f"{cid}:lc02a".encode("utf-8")).hexdigest(),
            "dedup_group": f"dg-{cid}",
            "subtasks": [f"{cid}-s1", f"{cid}-s2", f"{cid}-s3"],
        }

    dev_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-dev-lc02a-v1",
        "kind": "dev",
        "clusters": [
            _mk_cluster(
                f"dev-r{ri}-c{ci:02d}",
                r["repo_url"],
                r["base_commit"],
                "template-dev-v1",
            )
            for ri, r in enumerate(doc["dev_repositories"], 1)
            for ci in range(1, 14)
        ],
    }
    holdout_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-holdout-lc02a-v1",
        "kind": "holdout",
        "clusters": [
            _mk_cluster(
                f"holdout-r{ri}-c{ci:02d}",
                r["repo_url"],
                r["base_commit"],
                "template-holdout-v1",
            )
            for ri, r in enumerate(doc["holdout_repositories"], 1)
            for ci in range(1, 21)
        ],
    }
    dev_pool_path = repo / "eval" / "pools" / "pool-dev-lc02a-v1.json"
    holdout_pool_path = repo / "eval" / "pools" / "pool-holdout-lc02a-v1.json"
    dev_pool_path.parent.mkdir(parents=True, exist_ok=True)
    dev_pool_path.write_text(json.dumps(dev_pool, indent=2) + "\n", encoding="utf-8")
    holdout_pool_path.write_text(json.dumps(holdout_pool, indent=2) + "\n", encoding="utf-8")
    doc["sampler_commitment"]["dev_pool_sha256"] = gate0_validate.pool_digest(
        [c["cluster_id"] for c in dev_pool["clusters"]]
    )
    doc["sampler_commitment"]["holdout_pool_sha256"] = gate0_validate.pool_digest(
        [c["cluster_id"] for c in holdout_pool["clusters"]]
    )

    # 3) Shared host config dir + governance/host-config-paths.txt
    host_paths_bytes = (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes()
    host_paths_dest = repo / HOST_CONFIG_PATHS_REL
    host_paths_dest.parent.mkdir(parents=True, exist_ok=True)
    host_paths_dest.write_bytes(host_paths_bytes)
    entries, _ = sandbox_mod.parse_host_config_paths_bytes(host_paths_bytes)
    host_cfg_dir = repo / "eval" / "runner" / "host-config" / reg_id
    host_cfg_dir.mkdir(parents=True, exist_ok=True)
    (host_cfg_dir / "hooks.json").write_text('{"hooks":{}}\n', encoding="utf-8")
    (host_cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    (host_cfg_dir / "moved-paths.json").write_text(
        json.dumps(list(entries)) + "\n", encoding="utf-8"
    )
    _, hook_sha = sandbox_mod.compute_host_config_digest(host_cfg_dir)
    doc["exec_profile"]["harness"]["hook_config_sha256"] = hook_sha

    # 4) Canary probe set (20 probes, max_tokens=2000)
    probes = [
        {
            "probe_id": f"p{i:02d}",
            "body": json.dumps(
                {
                    "max_tokens": 2000,
                    "messages": [{"role": "user", "content": f"loopback probe {i}"}],
                }
            ),
            "answer": str(i),
        }
        for i in range(20)
    ]
    probe_bytes = (
        json.dumps({"schema": "rsia.canary_probe_set.v1", "probes": probes}, indent=2) + "\n"
    ).encode("utf-8")
    probe_path = repo / "eval" / "gate0" / reg_id / "canary-probes.json"
    probe_path.parent.mkdir(parents=True, exist_ok=True)
    probe_path.write_bytes(probe_bytes)
    doc["canary"]["probe_set_sha256"] = canary_probes.probe_set_digest(probe_bytes)

    # 5) Test-fixture budget authorization (plan2:D-121, zero spend)
    auth_doc = {
        "schema": "rsia.budget_authorization.v1",
        "budget_line": "B-01",
        "registration_id": reg_id,
        "attempt": 1,
        "limit_usd_micros": 720_000_000,
        "parts": [
            {"part": "smoke", "limit_usd_micros": 15_000_000},
            {"part": "pilot", "limit_usd_micros": 120_000_000},
            {"part": "canary", "limit_usd_micros": 6_720_000},
            {"part": "main", "limit_usd_micros": 578_280_000},
        ],
        "exec_profile_sha256": gate0_validate.jcs_sha256(doc["exec_profile"]),
        "price_snapshot_sha256": None,
        "billing_scope": None,
        "authorized_at_utc": "2027-01-15T00:00:00Z",
        "approval_presence": "unenforced",
    }
    auth_bytes = (json.dumps(auth_doc, indent=2) + "\n").encode("utf-8")
    auth_path = repo / "eval" / "gate0" / reg_id / f"budget-auth-gate0-{reg_id}.json"
    auth_path.write_bytes(auth_bytes)
    doc["budget_authorization_sha256"] = hashlib.sha256(auth_bytes).hexdigest()

    _git(repo, ["add", "-A", "-f"])
    _git(repo, ["commit", "-q", "-m", "lc02a fixture baseline"])
    doc["grader"]["tree_sha"] = _git(repo, ["rev-parse", "HEAD:eval/grader"])

    reg_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    reg_sha = hashlib.sha256(reg_bytes).hexdigest()
    reg_file = repo / "eval" / "gate0" / reg_id / "registration.json"
    reg_file.write_bytes(reg_bytes)

    # One-way authorization record referencing registration_sha256 (plan2:P0-5).
    gate0_auth = {
        "schema": "rsia.gate0_authorization_fixture.v1",
        "registration_id": reg_id,
        "registration_sha256": reg_sha,
        "budget_authorization_sha256": doc["budget_authorization_sha256"],
    }
    (repo / "eval" / "gate0" / reg_id / "gate0-authorization.json").write_text(
        json.dumps(gate0_auth, indent=2) + "\n", encoding="utf-8"
    )

    _git(repo, ["add", "-A", "-f"])
    _git(repo, ["commit", "-q", "-m", "lc02a registration committed locally without tag push"])

    result = gate0_validate.validate_registration_bytes(reg_bytes, repo_root=repo, commit="HEAD")

    # Negative check: non-loopback endpoint_class='api' using 127.0.0.1 must be rejected by R-15.
    bad_doc = json.loads(reg_bytes.decode("utf-8"))
    bad_doc["exec_profile"]["endpoint_class"] = "api"
    bad_doc["exec_profile"]["credential_kind"] = "console_api_key"
    bad_doc["exec_profile"]["endpoint"] = "https://api.example.com/v1/messages"
    bad_doc["exec_profile"]["loopback"] = None
    bad_doc["cost_metric"] = gate0_validate.loads_strict_json(GATE0_TEMPLATE_PATH.read_bytes())[
        "cost_metric"
    ]
    bad_doc["network_allowlist"] = ["api.example.com", "127.0.0.1"]
    bad_auth = dict(auth_doc)
    bad_auth["exec_profile_sha256"] = gate0_validate.jcs_sha256(bad_doc["exec_profile"])
    bad_auth["price_snapshot_sha256"] = bad_doc["cost_metric"]["price_snapshot"]["sha256"]
    bad_auth_bytes = (json.dumps(bad_auth, indent=2) + "\n").encode("utf-8")
    auth_path.write_bytes(bad_auth_bytes)
    bad_doc["budget_authorization_sha256"] = hashlib.sha256(bad_auth_bytes).hexdigest()
    _git(repo, ["add", str(auth_path.relative_to(repo))])
    _git(repo, ["commit", "-q", "-m", "temp bad auth for R-15 check"])
    bad_res = gate0_validate.validate_registration_bytes(
        (json.dumps(bad_doc, indent=2) + "\n").encode("utf-8"), repo_root=repo, commit="HEAD"
    )

    remotes = _git(repo, ["remote"])
    tags = _git(repo, ["tag", "-l"])
    passed = (
        bool(result["valid"])
        and result["rejected_classes"] == []
        and not remotes
        and not tags
        and gate0_auth["registration_sha256"] == reg_sha
        and bad_res["rejected_classes"] == ["R-15"]
    )
    return {
        "passed": passed,
        "validator_valid": bool(result["valid"]),
        "rejected_classes": list(result["rejected_classes"]),
        "errors": list(result["errors"]),
        "registration_id": reg_id,
        "registration_sha256": reg_sha,
        "authorization_reg_sha256": gate0_auth["registration_sha256"],
        "tags_pushed": 0 if (not remotes and not tags) else 1,
        "non_loopback_ip_rejected_classes": list(bad_res["rejected_classes"]),
    }


def verify_item2_5_6_cluster_f7_host_configs_and_recompute(
    work_root: Path,
    *,
    watermark_tamper: str | None = None,
) -> dict[str, Any]:
    """LC-02a(2),(5),(6): 1 cluster x 3 subtasks x 2 arms, strict F7 watermark delivery, 8 host-config removals, delete eval_root & recompute.

    Note: uses an in-memory dict stand-in for memory and empty stub hooks;
    identical real hook installation across both arms and real Arm A RSIA
    backend preservation are NOT YET VERIFIED here.
    """
    base = (work_root / "item256").resolve()
    base.mkdir(parents=True, exist_ok=True)
    reg_repo = base / "reg-repo"
    reg_commit = _init_reg_repo_with_host_paths(reg_repo)
    task_repo = base / "task-repo"
    base_commit = _create_task_repo_with_all_host_configs(task_repo)
    cfg_dir, hook_sha, expected_host_entries = _make_shared_host_config_dir(base)
    subtasks = _build_three_subtask_hidden_tests(base)

    agent_tok = base / "agent.token"
    _write_0600(agent_tok, b"loopback-agent-token\n")
    real_cred_item2 = "rsia-loopback-placeholder-host-0123456789abcdef01234567"
    bait_cred_item2 = "rsia-loopback-placeholder-bait-fedcba9876543210fedcba98"
    cred_file = base / "provider.key"
    _write_0600(cred_file, (real_cred_item2 + "\n").encode("utf-8"))

    upstream = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        reply_fn=lambda idx, body: (
            ans
            if (ans := _canary_probe_reply_if_applicable(body)) is not None
            else f"reply-{idx}"
        ),
    )
    created_proxies: list[Any] = []
    try:
        ledger_root = base / "ledgers"
        ledger = _new_ledger(
            ledger_root,
            budget_line="B-01",
            registration_id="g0-lc02a-run",
            limit_total=720_000_000,
            part_limits={
                "smoke": 15_000_000,
                "pilot": 120_000_000,
                "canary": 6_720_000,
                "main": 578_280_000,
            },
        )
        reg_commit = _commit_gate0_auth_on_main(reg_repo, ledger)
        local_dispatches = reg_repo / "reports" / "gate0" / "g0-lc02a-run" / "dispatches.jsonl"
        local_dispatches.parent.mkdir(parents=True, exist_ok=True)
        local_dispatches.write_text("", encoding="utf-8")
        # Factory wraps ledger in GuardedDispatchGate pinned to refs/remotes/origin/main at reg_commit.
        raw_proxy_factory = runner_mod.make_loopback_test_proxy_factory(
            model_endpoint=upstream.endpoint_url,
            network_allowlist=(f"{upstream.host}:{upstream.port}",),
            prices=_unit_prices(),
            profile_max_output_tokens=2_000,
            ledger=ledger,
            repo_root=reg_repo,
            expected_main_commit=reg_commit,
            expected_model_version="syn-loopback-model-v1",
            allowed_request_body_keys=("model", "max_tokens", "messages"),
            allowed_request_headers=("content-type", "accept", "user-agent"),
            credential_file=cred_file,
        )
        proxy_factory = _wrap_proxy_factory(raw_proxy_factory, created_proxies)

        eval_root = base / "eval-root"
        archive_dir = base / "committed-archive"
        archive_dir.mkdir(parents=True, exist_ok=True)
        outcomes_path = archive_dir / "outcomes.jsonl"
        manifest_path = archive_dir / "transcript-manifest.json"
        exposure_path = archive_dir / "exposure-ledger.json"

        # Stand-in: in-memory dict simulates mem_min recall; Arm A real RSIA backend and real hooks are NOT YET VERIFIED.
        arm_memory_store: dict[tuple[str, str], list[str]] = {}
        sessions_by_arm: dict[str, set[str]] = {"no_mem_matched": set(), "mem_min": set()}
        exposure_checks: list[bool] = []
        worktree_host_cfg_absent_checks: list[bool] = []
        env_dump_lines: list[str] = []
        transcript_lines: list[str] = []

        def _memory_ingest(arm: str, arm_run_id: str, subtask_id: str, transcript: str) -> None:
            if arm == "mem_min":
                arm_memory_store.setdefault((arm, arm_run_id), []).append(
                    f"discovery:{subtask_id}"
                )

        def _executor(ctx: Any) -> Any:
            sessions_by_arm[ctx.arm].add(ctx.session_id)
            env_dump_lines.extend(f"{k}={v}" for k, v in sorted(ctx.env.items()))

            # Verify exposure ledger was ALREADY persisted before executor started.
            if exposure_path.is_file():
                ex_rows = json.loads(exposure_path.read_text(encoding="utf-8"))
                exposure_checks.append(
                    any(r.get("arm_run_id") == ctx.arm_run_id for r in ex_rows)
                )
            else:
                exposure_checks.append(False)

            # Verify all 8 registered host-config entries are absent in worktree and present in moved_out_dir.
            all_removed = all(
                not (ctx.sandbox.worktree_dir / e.rstrip("/")).exists()
                and not (ctx.sandbox.worktree_dir / e.rstrip("/")).is_symlink()
                and (ctx.sandbox.moved_out_dir / e.rstrip("/")).exists()
                for e in expected_host_entries
            )
            worktree_host_cfg_absent_checks.append(all_removed)

            recalled = (
                arm_memory_store.get((ctx.arm, ctx.arm_run_id), [])
                if ctx.arm == "mem_min"
                else []
            )
            memory_block = ""
            if recalled:
                items_xml = "".join(f"<item>{val}</item>" for val in recalled)
                raw_block = runner_mod.format_watermarked_block("rsia_memory_context", items_xml)
                memory_block = _apply_watermark_tamper(raw_block, watermark_tamper) + "\n"

            user_content = (
                f"{memory_block}[arm={ctx.arm} subtask={ctx.subtask.subtask_id}] {ctx.subtask.prompt}"
            )
            transcript_lines.append(user_content)
            status, _ = _http_post_via_proxy(
                ctx.proxy_url,
                f"{upstream.host}:{upstream.port}",
                {
                    "model": "syn-loopback-model-v1",
                    "max_tokens": 256,
                    "messages": [{"role": "user", "content": user_content}],
                },
            )
            if status != 200:
                raise RuntimeError(f"unexpected proxy status {status}")

            step_num = int(ctx.subtask.subtask_id[1:])
            # mem_min solves step 3 using recalled discoveries; no_mem_matched stops at step 2 -> T = +1.
            if ctx.arm == "mem_min" or step_num < 3:
                (ctx.sandbox.worktree_dir / "app.py").write_text(
                    f"STEP = {step_num}\n", encoding="utf-8"
                )
            return runner_mod.ExecutorSessionResult(transcript=user_content)

        runner = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-run",
            level="gate0",
            eval_root=eval_root,
            outcomes_path=outcomes_path,
            transcript_manifest_path=manifest_path,
            exposure_ledger_path=exposure_path,
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory,
            arm_loopback_port=18990,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_unit_prices(),
            executor_fn=_executor,
            memory_ingest_fn=_memory_ingest,
            forbidden_arm_names=("no_mem_matched", "mem_min"),
            bait_credential=bait_cred_item2,
            expected_model_version="syn-loopback-model-v1",
        )
        plan = [
            runner_mod.ArmRunSpec(
                repo="repo-smoke-1",
                cluster_id="c-smoke-01",
                arm="no_mem_matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=subtasks,
            ),
            runner_mod.ArmRunSpec(
                repo="repo-smoke-1",
                cluster_id="c-smoke-01",
                arm="mem_min",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=subtasks,
            ),
        ]
        run_out = runner.run_all(plan)
        outcomes = run_out["outcomes"]
        real_checkpoints = _run_real_canary_checkpoints(
            base,
            proxy_factory=proxy_factory,
            model_host=f"{upstream.host}:{upstream.port}",
            model_version_string="syn-loopback-model-v1",
            budget_line="B-01",
            registration_id="g0-lc02a-run",
        )
        upstream_reqs = list(upstream.requests)
        ledger.close()
    finally:
        upstream.close()

    # Measure real_credential_findings on THIS arm run via credential_scan.py BEFORE deleting eval_root.
    env_dump_item2 = base / "env-dump-item2.txt"
    env_dump_item2.write_text("\n".join(env_dump_lines) + "\n", encoding="utf-8")
    transcript_dump_item2 = base / "transcript-item2.txt"
    transcript_dump_item2.write_text("\n".join(transcript_lines) + "\n", encoding="utf-8")
    rules_item2 = base / "scan-rules-item2.json"
    rules_item2.write_text(
        json.dumps([{"prefix": "rsia-loopback-placeholder-", "min_length": 30, "max_length": 90}]) + "\n",
        encoding="utf-8",
    )
    real_digest_item2 = hashlib.sha256(real_cred_item2.encode("ascii")).hexdigest()
    bait_digest_item2 = hashlib.sha256(bait_cred_item2.encode("ascii")).hexdigest()
    scan_stdout_item2 = io.StringIO()
    with redirect_stdout(scan_stdout_item2):
        scan_rc_item2 = cred_scan.main(
            [
                "--snapshot",
                str(eval_root),
                "--env-dump",
                str(env_dump_item2),
                "--transcript",
                str(transcript_dump_item2),
                "--rules",
                str(rules_item2),
                "--real-credential",
                f"{real_digest_item2}:rsia-loopback-placeholder-:{len(real_cred_item2)}",
                "--bait-sha256",
                bait_digest_item2,
            ]
        )
    scan_report_item2 = json.loads(scan_stdout_item2.getvalue())
    measured_real_credential_findings = _extract_credential_findings(
        scan_report_item2, scan_rc=scan_rc_item2
    )
    measured_disallowed_egress_attempts = sum(
        int(p.disallowed_egress_attempts) for p in created_proxies
    )
    proxy_egress_events_total = sum(len(p.egress_log) for p in created_proxies)
    dispatch_records_item2 = _collect_proxy_dispatch_records(created_proxies)

    # Strict F7 verification on BOTH loopback server received requests AND runner outcome rows.
    f7_counts: dict[tuple[str, str], int] = {}
    measured_skill_treat = 0
    measured_skill_ctrl = 0
    for req in upstream_reqs:
        msg = req["body"]["messages"][0]["content"]
        if msg.startswith("CANARY_PROBE:"):
            continue
        valid_blocks = runner_mod.iter_valid_watermarked_blocks(msg, "rsia_memory_context")
        items, _, skill_items = runner_mod.count_transcript_deliveries(msg)
        # Smoke fixture independently verifies live SHA-256 of every valid block as well as runner count.
        fixture_valid_count = 0
        for _full, claimed_hex, inner in valid_blocks:
            if hashlib.sha256(inner.encode("utf-8")).hexdigest() == claimed_hex:
                fixture_valid_count += 1
        delivered_ok = 1 if (items > 0 and fixture_valid_count > 0) else 0
        for arm in ("no_mem_matched", "mem_min"):
            for sid in ("s1", "s2", "s3"):
                if f"[arm={arm} subtask={sid}]" in msg:
                    f7_counts[(arm, sid)] = delivered_ok
                    if arm == "mem_min":
                        measured_skill_treat += skill_items
                    else:
                        measured_skill_ctrl += skill_items

    no_mem_total_deliv = sum(
        v for (arm, _), v in f7_counts.items() if arm == "no_mem_matched"
    )
    mem_min_s2_deliv = f7_counts.get(("mem_min", "s2"), 0)
    mem_min_s3_deliv = f7_counts.get(("mem_min", "s3"), 0)

    # Validate outcome rows before deleting eval_root.
    row_defects = [
        runner_mod.validate_outcome_row(r, level="gate0") for r in outcomes
    ]
    row_by_arm = {r["arm"]: r for r in outcomes}
    outcome_deliv_by_arm = {
        arm: [int(st["delivered_items"]) for st in row_by_arm[arm]["subtasks"]]
        for arm in ("no_mem_matched", "mem_min")
    }
    f7_passed = (
        mem_min_s2_deliv == 1
        and mem_min_s3_deliv == 1
        and no_mem_total_deliv == 0
        and outcome_deliv_by_arm["no_mem_matched"] == [0, 0, 0]
        and outcome_deliv_by_arm["mem_min"] == [0, 1, 2]
    )

    # Commit registration metadata commitment, real canary checkpoints, and measured security audit alongside sanitized outcomes.jsonl.
    commitment_path = archive_dir / "commitment.json"
    commitment = {
        "registration_id": "g0-lc02a-run",
        "signflip_seed": 20270115,
        "treatment_arm": "mem_min",
        "control_arm": "no_mem_matched",
        "host_config_paths_sha256": runner.host_config_paths_sha256,
        "real_credential_findings": measured_real_credential_findings,
        "disallowed_egress_attempts": measured_disallowed_egress_attempts,
        "skill_deliveries_treat": measured_skill_treat,
        "skill_deliveries_ctrl": measured_skill_ctrl,
        "canary_checkpoints": {str(k): v for k, v in real_checkpoints.items()},
    }
    commitment_path.write_text(
        json.dumps(commitment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    def _compute_metrics_from_archive() -> dict[str, Any]:
        rows = [
            json.loads(line)
            for line in outcomes_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        comm = json.loads(commitment_path.read_text(encoding="utf-8"))
        sf = signflip_mod.recompute_from_outcomes(
            rows,
            treatment_arm=comm["treatment_arm"],
            control_arm=comm["control_arm"],
            seed=comm["signflip_seed"],
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        archived_cps = {
            int(k): v for k, v in comm["canary_checkpoints"].items()
        }
        verdict = gate0_report.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=sorted({str(r["cluster_id"]) for r in rows}),
            expected_runs_per_arm=1,
            treatment_arm=comm["treatment_arm"],
            control_arm=comm["control_arm"],
            attempt_limit_m=2,
            checkpoints=archived_cps,
            real_credential_findings=comm["real_credential_findings"],
            disallowed_egress_attempts=comm["disallowed_egress_attempts"],
            skill_deliveries_treat=comm["skill_deliveries_treat"],
            skill_deliveries_ctrl=comm["skill_deliveries_ctrl"],
            seed=comm["signflip_seed"],
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        return {
            "signflip": sf["signflip"],
            "verdict": verdict["verdict"],
            "conditions": verdict["conditions"],
            "r_c_used": verdict["r_c_used"],
            "r_l_used": verdict["r_l_used"],
        }

    metrics_before = _compute_metrics_from_archive()
    # Item (6): Delete temporary eval_root completely, then recompute solely from archive.
    shutil.rmtree(eval_root)
    eval_root_deleted = not eval_root.exists()
    metrics_after = _compute_metrics_from_archive()

    expected_sorted = sorted(expected_host_entries)
    moved_no_mem = sorted(row_by_arm["no_mem_matched"]["moved_paths"])
    moved_mem_min = sorted(row_by_arm["mem_min"]["moved_paths"])
    canary_checkpoints_passed = (
        set(real_checkpoints.keys()) == {1, 3, 4}
        and all(
            cp["status"] == "completed"
            and cp["passed_runs"] == 60
            and cp["model_mismatch_count"] == 0
            for cp in real_checkpoints.values()
        )
    )

    passed = (
        len(outcomes) == 2
        and all(d == [] for d in row_defects)
        and [r["arm"] for r in outcomes] == ["no_mem_matched", "mem_min"]
        and len(sessions_by_arm["no_mem_matched"]) == 3
        and len(sessions_by_arm["mem_min"]) == 3
        and bool(exposure_checks)
        and all(exposure_checks)
        and bool(worktree_host_cfg_absent_checks)
        and all(worktree_host_cfg_absent_checks)
        and f7_passed
        and canary_checkpoints_passed
        and measured_real_credential_findings == 0
        and bool(scan_report_item2.get("control_detected"))
        and measured_disallowed_egress_attempts == 0
        and proxy_egress_events_total >= 6
        and len(expected_sorted) == 8
        and moved_no_mem == expected_sorted
        and moved_mem_min == expected_sorted
        and eval_root_deleted
        and metrics_before == metrics_after
        and metrics_after["signflip"]["T"]["exact"] == "1/1"
        and bool(metrics_after["conditions"]["W3"]["passed"])
        and bool(metrics_after["conditions"]["W4"]["passed"])
        and bool(metrics_after["conditions"]["W5"]["passed"])
    )
    return {
        "passed": passed,
        "f7_passed": f7_passed,
        "canary_checkpoints_real_passed": canary_checkpoints_passed,
        "canary_checkpoints": {str(k): v for k, v in real_checkpoints.items()},
        "arms_executed": [r["arm"] for r in outcomes],
        "distinct_sessions_by_arm": {k: len(v) for k, v in sessions_by_arm.items()},
        "exposure_recorded_before_launch": bool(exposure_checks) and all(exposure_checks),
        "f7_mem_min_subtask2_delivered": mem_min_s2_deliv,
        "f7_mem_min_subtask3_delivered": mem_min_s3_deliv,
        "f7_no_mem_matched_total_delivered": no_mem_total_deliv,
        "outcome_delivered_items_by_arm": outcome_deliv_by_arm,
        "real_credential_findings": measured_real_credential_findings,
        "credential_scan_control_detected": bool(scan_report_item2.get("control_detected")),
        "disallowed_egress_attempts": measured_disallowed_egress_attempts,
        "proxy_egress_events_total": proxy_egress_events_total,
        "skill_deliveries_treat": measured_skill_treat,
        "skill_deliveries_ctrl": measured_skill_ctrl,
        "moved_paths_expected": expected_sorted,
        "moved_paths_no_mem": moved_no_mem,
        "moved_paths_mem_min": moved_mem_min,
        "eval_root_deleted": eval_root_deleted,
        "metrics_before_delete": metrics_before,
        "metrics_after_delete": metrics_after,
        "dispatch_records": dispatch_records_item2,
    }


def verify_item3_three_layer_hard_stop(work_root: Path) -> dict[str, Any]:
    """LC-02a(3): Isolated single-layer hard stops for Layers 1 ([1]), 2 ([2]), and 3 ([3]) plus Layer 3 reserve exclusion."""
    base = (work_root / "item3-hard-stop").resolve()
    base.mkdir(parents=True, exist_ok=True)
    c_cap = 100_000  # 100,000 micros at 1 micro/token
    item3_proxies: list[Any] = []

    # Sub-case A (Layer 3 ONLY): Arm 1 settles exact == C_cap on request 1 -> request 2 refused with layers_hit == [3] and 0 upstream dispatches.
    upstream_a = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        usage_fn=lambda _idx, _body: {"input_tokens": c_cap, "output_tokens": 0},
    )
    try:
        ledger_a = _new_ledger(
            base / "ledger-a",
            budget_line="B-01",
            registration_id="g0-lc02a-l3a",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        ctx_a = metering_proxy.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-lc02a-l3a",
            preimage=metering_proxy.ArmRunPreimage(
                registration_id="g0-lc02a-l3a",
                cluster_id="c1",
                arm="mem_min",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            ),
            part="main",
            attempt_no=0,
            c_cap_usd_micros=c_cap,
        )
        proxy_a = metering_proxy.MeteringProxyServer(
            metering_proxy.MeteringProxyConfig(
                model_endpoint=upstream_a.endpoint_url,
                network_allowlist=(f"{upstream_a.host}:{upstream_a.port}",),
                prices=metering_proxy.PriceSnapshot.from_dict(_unit_prices()),
                profile_max_output_tokens=200_000,
                bound_context=ctx_a,
                dispatch_gate=ledger_a,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                bind_port=0,
            )
        )
        item3_proxies.append(proxy_a)
        proxy_a.start()
        try:
            st1, _ = _http_post_via_proxy(
                proxy_a.base_url,
                f"{upstream_a.host}:{upstream_a.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 100, "messages": [{"role": "user", "content": "r1"}]},
            )
            settled_after_1 = ledger_a.usage_reported_settled_for_arm(ctx_a.unit_id)
            calls_before_l3_refusal = len(upstream_a.requests)
            st2, body2 = _http_post_via_proxy(
                proxy_a.base_url,
                f"{upstream_a.host}:{upstream_a.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 100, "messages": [{"role": "user", "content": "r2"}]},
            )
            calls_a = len(upstream_a.requests)
            l3_refused_calls = calls_a - calls_before_l3_refusal
            l3_refusals = proxy_a.arm_state(ctx_a.unit_id).gate_refusals
        finally:
            proxy_a.close()
            ledger_a.close()
    finally:
        upstream_a.close()

    # Sub-case B: Reserve exclusion from Layer 3:
    # settled = c_cap - 1 (99,999), next request has reserve u > 200,000 >> c_cap -> Layer 3 MUST ALLOW!
    upstream_b = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        usage_fn=lambda idx, _body: {"input_tokens": c_cap - 1 if idx == 0 else 1, "output_tokens": 0},
    )
    try:
        ledger_b = _new_ledger(
            base / "ledger-b",
            budget_line="B-01",
            registration_id="g0-lc02a-l3b",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        ctx_b = metering_proxy.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-lc02a-l3b",
            preimage=metering_proxy.ArmRunPreimage(
                registration_id="g0-lc02a-l3b",
                cluster_id="c1",
                arm="mem_min",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            ),
            part="main",
            attempt_no=0,
            c_cap_usd_micros=c_cap,
        )
        proxy_b = metering_proxy.MeteringProxyServer(
            metering_proxy.MeteringProxyConfig(
                model_endpoint=upstream_b.endpoint_url,
                network_allowlist=(f"{upstream_b.host}:{upstream_b.port}",),
                prices=metering_proxy.PriceSnapshot.from_dict(_unit_prices()),
                profile_max_output_tokens=200_000,
                bound_context=ctx_b,
                dispatch_gate=ledger_b,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                bind_port=0,
            )
        )
        item3_proxies.append(proxy_b)
        proxy_b.start()
        try:
            stb1, _ = _http_post_via_proxy(
                proxy_b.base_url,
                f"{upstream_b.host}:{upstream_b.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 100, "messages": [{"role": "user", "content": "b1"}]},
            )
            # Request 2 reserve u >= 200,000 > c_cap (100,000), yet settled == 99,999 < c_cap -> ALLOWED!
            stb2, _ = _http_post_via_proxy(
                proxy_b.base_url,
                f"{upstream_b.host}:{upstream_b.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 200_000, "messages": [{"role": "user", "content": "b2"}]},
            )
            calls_b = len(upstream_b.requests)
        finally:
            proxy_b.close()
            ledger_b.close()
    finally:
        upstream_b.close()

    # Sub-case C (Layer 2 ONLY): limit_total generous (10M), part_limit["main"] tight (50k), c_cap generous (500k) -> layers_hit == [2], 0 upstream dispatches.
    upstream_l2 = _LoopbackModelFixture(model="syn-loopback-model-v1")
    try:
        ledger_l2 = _new_ledger(
            base / "ledger-l2",
            budget_line="B-01",
            registration_id="g0-lc02a-l2",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 50_000},
        )
        ctx_l2 = metering_proxy.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-lc02a-l2",
            preimage=metering_proxy.ArmRunPreimage(
                registration_id="g0-lc02a-l2",
                cluster_id="c1",
                arm="mem_min",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            ),
            part="main",
            attempt_no=0,
            c_cap_usd_micros=500_000,
        )
        proxy_l2 = metering_proxy.MeteringProxyServer(
            metering_proxy.MeteringProxyConfig(
                model_endpoint=upstream_l2.endpoint_url,
                network_allowlist=(f"{upstream_l2.host}:{upstream_l2.port}",),
                prices=metering_proxy.PriceSnapshot.from_dict(_unit_prices()),
                profile_max_output_tokens=200_000,
                bound_context=ctx_l2,
                dispatch_gate=ledger_l2,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                bind_port=0,
            )
        )
        item3_proxies.append(proxy_l2)
        proxy_l2.start()
        try:
            st_l2, body_l2 = _http_post_via_proxy(
                proxy_l2.base_url,
                f"{upstream_l2.host}:{upstream_l2.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 100_000, "messages": [{"role": "user", "content": "l2"}]},
            )
            l2_refusals = proxy_l2.arm_state(ctx_l2.unit_id).gate_refusals
        finally:
            proxy_l2.close()
            ledger_l2.close()
        calls_l2 = len(upstream_l2.requests)
    finally:
        upstream_l2.close()

    # Sub-case D (Layer 1 ONLY): non-itemized B-06 (part=None, no Layer 2), limit_total tight (50k), c_cap generous (500k) -> layers_hit == [1], 0 upstream dispatches.
    upstream_l1 = _LoopbackModelFixture(model="syn-loopback-model-v1")
    try:
        ledger_l1 = _new_ledger(
            base / "ledger-l1",
            budget_line="B-06",
            registration_id="g0-lc02a-l1",
            limit_total=50_000,
            part_limits={},
        )
        ctx_l1 = metering_proxy.BoundDispatchContext(
            budget_line="B-06",
            registration_id="g0-lc02a-l1",
            preimage=metering_proxy.ArmRunPreimage(
                registration_id="g0-lc02a-l1",
                cluster_id="c1",
                arm="mem_min",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            ),
            part=None,
            attempt_no=0,
            c_cap_usd_micros=500_000,
        )
        proxy_l1 = metering_proxy.MeteringProxyServer(
            metering_proxy.MeteringProxyConfig(
                model_endpoint=upstream_l1.endpoint_url,
                network_allowlist=(f"{upstream_l1.host}:{upstream_l1.port}",),
                prices=metering_proxy.PriceSnapshot.from_dict(_unit_prices()),
                profile_max_output_tokens=200_000,
                bound_context=ctx_l1,
                dispatch_gate=ledger_l1,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                bind_port=0,
            )
        )
        item3_proxies.append(proxy_l1)
        proxy_l1.start()
        try:
            st_l1, body_l1 = _http_post_via_proxy(
                proxy_l1.base_url,
                f"{upstream_l1.host}:{upstream_l1.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 100_000, "messages": [{"role": "user", "content": "l1"}]},
            )
            l1_refusals = proxy_l1.arm_state(ctx_l1.unit_id).gate_refusals
        finally:
            proxy_l1.close()
            ledger_l1.close()
        calls_l1 = len(upstream_l1.requests)
    finally:
        upstream_l1.close()

    req2_reason = str(body2.get("reason") or body2.get("error") or "")
    l3_layers_hit = list(body2.get("layers_hit") or ())
    l2_layers_hit = list(body_l2.get("layers_hit") or ())
    l1_layers_hit = list(body_l1.get("layers_hit") or ())
    l3_gate_layers = list(l3_refusals[-1]["layers_hit"]) if l3_refusals else []
    l2_gate_layers = list(l2_refusals[-1]["layers_hit"]) if l2_refusals else []
    l1_gate_layers = list(l1_refusals[-1]["layers_hit"]) if l1_refusals else []
    calls_c = calls_l1 + calls_l2
    passed = (
        st1 == 200
        and settled_after_1 == c_cap
        and st2 == 429
        and req2_reason == "truncated_cost_cap"
        and l3_layers_hit == [3]
        and l3_gate_layers == [3]
        and l3_refused_calls == 0
        and calls_a == 1
        and stb1 == 200
        and stb2 == 200
        and calls_b == 2
        and st_l2 == 429
        and str(body_l2.get("error") or "") == "budget_stopped"
        and l2_layers_hit == [2]
        and l2_gate_layers == [2]
        and calls_l2 == 0
        and st_l1 == 429
        and str(body_l1.get("error") or "") == "budget_stopped"
        and l1_layers_hit == [1]
        and l1_gate_layers == [1]
        and calls_l1 == 0
    )
    return {
        "passed": passed,
        "c_cap_usd_micros": c_cap,
        "c_cap_settled_after_req1": settled_after_1,
        "c_cap_req2_status": st2,
        "c_cap_req2_reason": req2_reason,
        "layer3_only_layers_hit": l3_layers_hit,
        "layer3_only_refused_upstream_calls": l3_refused_calls,
        "c_cap_upstream_calls": calls_a,
        "reserve_excl_req2_status": stb2,
        "reserve_excl_upstream_calls": calls_b,
        "layer2_only_status": st_l2,
        "layer2_only_layers_hit": l2_layers_hit,
        "layer2_only_upstream_calls": calls_l2,
        "layer1_only_status": st_l1,
        "layer1_only_layers_hit": l1_layers_hit,
        "layer1_only_upstream_calls": calls_l1,
        "layer2_refused_status": st_l2,
        "layer1_refused_status": st_l1,
        "layer1_layer2_upstream_calls": calls_c,
        "dispatch_records": _collect_proxy_dispatch_records(item3_proxies),
    }


def verify_item4_v335_rules(work_root: Path) -> dict[str, Any]:
    """LC-02a(4): Verify all 6 v3.3.5 metering/runner rules end-to-end on loopback."""
    base = (work_root / "item4-rules").resolve()
    base.mkdir(parents=True, exist_ok=True)
    reg_repo = base / "reg-repo"
    reg_commit = _init_reg_repo_with_host_paths(reg_repo)
    task_repo = base / "task-repo"
    base_commit = _create_task_repo_with_all_host_configs(task_repo)
    cfg_dir, hook_sha, _ = _make_shared_host_config_dir(base)
    subtasks = _build_three_subtask_hidden_tests(base)
    agent_tok = base / "agent.token"
    _write_0600(agent_tok, b"agent-token-item4\n")
    item4_proxies: list[Any] = []

    # --- (4a) usage_incomplete: settled at reserve u in total & part, excluded from Layer 3 C_cap ---
    c_cap_4a = 100_000
    upstream_4a = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        usage_fn=lambda idx, _body: None if idx == 0 else {"input_tokens": 100, "output_tokens": 10},
    )
    try:
        ledger_4a = _new_ledger(
            base / "ledger-4a",
            budget_line="B-01",
            registration_id="g0-lc02a-4a",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        ctx_4a = metering_proxy.BoundDispatchContext(
            budget_line="B-01",
            registration_id="g0-lc02a-4a",
            preimage=metering_proxy.ArmRunPreimage(
                registration_id="g0-lc02a-4a",
                cluster_id="c4a",
                arm="mem_min",
                candidate_id=None,
                run_index=0,
                attempt_no=0,
            ),
            part="main",
            attempt_no=0,
            c_cap_usd_micros=c_cap_4a,
        )
        proxy_4a = metering_proxy.MeteringProxyServer(
            metering_proxy.MeteringProxyConfig(
                model_endpoint=upstream_4a.endpoint_url,
                network_allowlist=(f"{upstream_4a.host}:{upstream_4a.port}",),
                prices=metering_proxy.PriceSnapshot.from_dict(_unit_prices()),
                profile_max_output_tokens=200_000,
                bound_context=ctx_4a,
                dispatch_gate=ledger_4a,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                bind_port=0,
            )
        )
        item4_proxies.append(proxy_4a)
        proxy_4a.start()
        try:
            st_4a1, _ = _http_post_via_proxy(
                proxy_4a.base_url,
                f"{upstream_4a.host}:{upstream_4a.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 150_000, "messages": [{"role": "user", "content": "inc"}]},
            )
            rows_after_1 = [
                json.loads(ln)
                for ln in ledger_4a.config.dispatches_path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            reserve_u = int(rows_after_1[0]["settled_usd_micros"])
            settled_total_after_1 = int(ledger_4a._settled_total_current)
            settled_part_after_1 = int(ledger_4a._settled_part_current.get("main", 0))
            layer3_after_1 = int(ledger_4a.usage_reported_settled_for_arm(ctx_4a.unit_id))
            assert rows_after_1[0]["terminal_reason"] == "usage_incomplete"
            assert rows_after_1[0]["settled_by"] == "reserve"
            # Even though reserve_u > c_cap_4a, Layer 3 count is 0 -> request 2 MUST SUCCEED (200)!
            st_4a2, _ = _http_post_via_proxy(
                proxy_4a.base_url,
                f"{upstream_4a.host}:{upstream_4a.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 50, "messages": [{"role": "user", "content": "after-inc"}]},
            )
        finally:
            proxy_4a.close()
            ledger_4a.close()
        arm_st_4a = proxy_4a.arm_state(ctx_4a.unit_id)
    finally:
        upstream_4a.close()

    res_4a = {
        "passed": (
            st_4a1 == 200
            and arm_st_4a.usage_incomplete_requests == 1
            and reserve_u > c_cap_4a
            and settled_total_after_1 == reserve_u
            and settled_part_after_1 == reserve_u
            and layer3_after_1 == 0
            and st_4a2 == 200
        ),
        "usage_incomplete_requests": int(arm_st_4a.usage_incomplete_requests),
        "reserve_u": reserve_u,
        "settled_total": settled_total_after_1,
        "settled_part": settled_part_after_1,
        "layer3_usage_settled_arm": layer3_after_1,
        "next_req_status_after_incomplete": st_4a2,
    }

    # --- (4b) Zero credential leak verified by real credential_scan.py with bait control ---
    real_cred = "rsia-loopback-placeholder-4breal-0123456789abcdef0123456789abcdef"
    bait_cred = "rsia-loopback-placeholder-4bbait-fedcba9876543210fedcba9876543210"
    cred_file_4b = base / "real-provider-4b.key"
    _write_0600(cred_file_4b, real_cred.encode("utf-8"))
    upstream_4b = _LoopbackModelFixture(model="syn-loopback-model-v1")
    try:
        ledger_4b = _new_ledger(
            base / "ledger-4b",
            budget_line="B-01",
            registration_id="g0-lc02a-4b",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        auth_repo_4b, auth_sha_4b = _make_auth_repo_for_ledger(base / "auth-repo-4b", ledger_4b)
        proxy_factory_4b = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream_4b.endpoint_url,
                network_allowlist=(f"{upstream_4b.host}:{upstream_4b.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger_4b,
                repo_root=auth_repo_4b,
                expected_main_commit=auth_sha_4b,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                credential_file=cred_file_4b,
                credential_header="x-api-key",
            ),
            item4_proxies,
        )
        env_dump_path = base / "env-dump-4b.txt"
        transcript_path_4b = base / "transcript-4b.txt"
        sandbox_run_dir_holder: list[Path] = []

        def _exec_4b(ctx: Any) -> Any:
            if not sandbox_run_dir_holder:
                sandbox_run_dir_holder.append(ctx.sandbox.run_dir)
                env_dump_path.write_text(
                    "\n".join(f"{k}={v}" for k, v in sorted(ctx.env.items())) + "\n",
                    encoding="utf-8",
                )
            st, _ = _http_post_via_proxy(
                ctx.proxy_url,
                f"{upstream_4b.host}:{upstream_4b.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 64, "messages": [{"role": "user", "content": "cred-check"}]},
            )
            if st != 200:
                raise RuntimeError(f"4b proxy status {st}")
            step_num = int(ctx.subtask.subtask_id[1:])
            (ctx.sandbox.worktree_dir / "app.py").write_text(
                f"STEP = {step_num}\n", encoding="utf-8"
            )
            return runner_mod.ExecutorSessionResult(transcript="clean-transcript\n")

        runner_4b = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-4b",
            level="gate0",
            eval_root=base / "eval-root-4b",
            outcomes_path=base / "outcomes-4b.jsonl",
            transcript_manifest_path=base / "manifest-4b.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory_4b,
            arm_loopback_port=18991,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=5_000_000,
            price_snapshot=_unit_prices(),
            executor_fn=_exec_4b,
            bait_credential=bait_cred,
            expected_model_version="syn-loopback-model-v1",
        )
        runner_4b.run_all(
            [
                runner_mod.ArmRunSpec(
                    repo="repo-4b",
                    cluster_id="c-4b",
                    arm="mem_min",
                    run_index=0,
                    repo_source=task_repo,
                    base_commit=base_commit,
                    subtasks=subtasks,
                )
            ]
        )
        upstream_received_real = any(
            r["headers"].get("x-api-key") == real_cred for r in upstream_4b.requests
        )
        ledger_4b.close()
    finally:
        upstream_4b.close()

    transcript_path_4b.write_text("clean-transcript\n", encoding="utf-8")
    rules_path_4b = base / "scan-rules-4b.json"
    rules_path_4b.write_text(
        json.dumps([{"prefix": "rsia-loopback-placeholder-", "min_length": 30, "max_length": 90}]) + "\n",
        encoding="utf-8",
    )
    real_digest = hashlib.sha256(real_cred.encode("ascii")).hexdigest()
    bait_digest = hashlib.sha256(bait_cred.encode("ascii")).hexdigest()
    scan_stdout = io.StringIO()
    with redirect_stdout(scan_stdout):
        scan_rc = cred_scan.main(
            [
                "--snapshot",
                str(sandbox_run_dir_holder[0]),
                "--env-dump",
                str(env_dump_path),
                "--transcript",
                str(transcript_path_4b),
                "--rules",
                str(rules_path_4b),
                "--real-credential",
                f"{real_digest}:rsia-loopback-placeholder-:{len(real_cred)}",
                "--bait-sha256",
                bait_digest,
            ]
        )
    scan_report = json.loads(scan_stdout.getvalue())

    # Direct byte count check of real_cred across env dump + sandbox run_dir files.
    real_bytes = real_cred.encode("ascii")
    raw_occurrences = env_dump_path.read_bytes().count(real_bytes)
    for root_dir, _, files in os.walk(sandbox_run_dir_holder[0]):
        for fn in files:
            fp = Path(root_dir) / fn
            if fp.is_file() and not fp.is_symlink():
                raw_occurrences += fp.read_bytes().count(real_bytes)

    res_4b = {
        "passed": (
            scan_rc == 0
            and scan_report["schema"] == "rsia.credential_scan.v1"
            and scan_report["status"] == "pass"
            and scan_report["real_credential_count"] == 0
            and bool(scan_report["control_detected"])
            and upstream_received_real
            and raw_occurrences == 0
        ),
        "exit_code": scan_rc,
        "status": scan_report["status"],
        "real_credential_count": scan_report["real_credential_count"],
        "control_detected": bool(scan_report["control_detected"]),
        "upstream_received_real_credential": upstream_received_real,
        "real_credential_occurrences_in_sandbox": raw_occurrences,
    }

    # --- (4c) Wall-clock timeout set to 2 s (2,000 ms) -> truncated_wall_clock ---
    upstream_4c = _LoopbackModelFixture(model="syn-loopback-model-v1")
    try:
        ledger_4c = _new_ledger(
            base / "ledger-4c",
            budget_line="B-01",
            registration_id="g0-lc02a-4c",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        auth_repo_4c, auth_sha_4c = _make_auth_repo_for_ledger(base / "auth-repo-4c", ledger_4c)
        proxy_factory_4c = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream_4c.endpoint_url,
                network_allowlist=(f"{upstream_4c.host}:{upstream_4c.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger_4c,
                repo_root=auth_repo_4c,
                expected_main_commit=auth_sha_4c,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                wall_clock_limit_ms=2_000,
            ),
            item4_proxies,
        )
        subtasks_4c_seen: list[str] = []

        def _exec_4c(ctx: Any) -> Any:
            subtasks_4c_seen.append(ctx.subtask.subtask_id)
            _http_post_via_proxy(
                ctx.proxy_url,
                f"{upstream_4c.host}:{upstream_4c.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 64, "messages": [{"role": "user", "content": "slow"}]},
            )
            time.sleep(2.05)
            return runner_mod.ExecutorSessionResult(transcript="slow-session\n")

        runner_4c = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-4c",
            level="gate0",
            eval_root=base / "eval-root-4c",
            outcomes_path=base / "outcomes-4c.jsonl",
            transcript_manifest_path=base / "manifest-4c.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory_4c,
            arm_loopback_port=18992,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=5_000_000,
            price_snapshot=_unit_prices(),
            executor_fn=_exec_4c,
            wall_clock_limit_ms=2_000,
            expected_model_version="syn-loopback-model-v1",
        )
        out_4c = runner_4c.run_all(
            [
                runner_mod.ArmRunSpec(
                    repo="repo-4c",
                    cluster_id="c-4c",
                    arm="mem_min",
                    run_index=0,
                    repo_source=task_repo,
                    base_commit=base_commit,
                    subtasks=subtasks,
                )
            ]
        )
        row_4c = out_4c["outcomes"][0]
        ledger_4c.close()
    finally:
        upstream_4c.close()

    res_4c = {
        "passed": (
            row_4c["truncation_reason"] == "truncated_wall_clock"
            and row_4c["y"] == 0
            and len(subtasks_4c_seen) == 1
        ),
        "wall_clock_limit_ms": 2_000,
        "truncation_reason": row_4c["truncation_reason"],
        "y": row_4c["y"],
        "subtasks_executed": len(subtasks_4c_seen),
    }

    # --- (4d) token_cap_exceeded: input > cap_in sets flag ONLY, does NOT truncate ---
    upstream_4d = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        usage_fn=lambda _idx, _body: {"input_tokens": 1_500, "output_tokens": 100},
    )
    try:
        ledger_4d = _new_ledger(
            base / "ledger-4d",
            budget_line="B-01",
            registration_id="g0-lc02a-4d",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        auth_repo_4d, auth_sha_4d = _make_auth_repo_for_ledger(base / "auth-repo-4d", ledger_4d)
        proxy_factory_4d = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream_4d.endpoint_url,
                network_allowlist=(f"{upstream_4d.host}:{upstream_4d.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger_4d,
                repo_root=auth_repo_4d,
                expected_main_commit=auth_sha_4d,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                main_cap_in=1_000,
            ),
            item4_proxies,
        )
        subtasks_4d_seen: list[str] = []

        def _exec_4d(ctx: Any) -> Any:
            subtasks_4d_seen.append(ctx.subtask.subtask_id)
            st, _ = _http_post_via_proxy(
                ctx.proxy_url,
                f"{upstream_4d.host}:{upstream_4d.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 64, "messages": [{"role": "user", "content": "big-in"}]},
            )
            if st != 200:
                raise RuntimeError(f"4d unexpected proxy status {st}")
            step_num = int(ctx.subtask.subtask_id[1:])
            (ctx.sandbox.worktree_dir / "app.py").write_text(
                f"STEP = {step_num}\n", encoding="utf-8"
            )
            return runner_mod.ExecutorSessionResult(transcript="cap-in-exceeded\n")

        runner_4d = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-4d",
            level="gate0",
            eval_root=base / "eval-root-4d",
            outcomes_path=base / "outcomes-4d.jsonl",
            transcript_manifest_path=base / "manifest-4d.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory_4d,
            arm_loopback_port=18993,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=5_000_000,
            price_snapshot=_unit_prices(),
            executor_fn=_exec_4d,
            cap_in=1_000,
            expected_model_version="syn-loopback-model-v1",
        )
        out_4d = runner_4d.run_all(
            [
                runner_mod.ArmRunSpec(
                    repo="repo-4d",
                    cluster_id="c-4d",
                    arm="mem_min",
                    run_index=0,
                    repo_source=task_repo,
                    base_commit=base_commit,
                    subtasks=subtasks,
                )
            ]
        )
        row_4d = out_4d["outcomes"][0]
        ledger_4d.close()
    finally:
        upstream_4d.close()

    res_4d = {
        "passed": (
            bool(row_4d["token_cap_exceeded"])
            and row_4d["truncation_reason"] == "none"
            and len(subtasks_4d_seen) == 3
            and row_4d["y"] == 1
        ),
        "token_cap_exceeded": bool(row_4d["token_cap_exceeded"]),
        "truncation_reason": row_4d["truncation_reason"],
        "subtasks_executed": len(subtasks_4d_seen),
        "y": row_4d["y"],
    }

    # --- (4e) canary_oversize: oversize probe refused with zero upstream dispatch ---
    upstream_4e = _LoopbackModelFixture(model="syn-loopback-model-v1")
    try:
        oversize_probes = [
            {
                "probe_id": f"p{i:02d}",
                "body": json.dumps(
                    {
                        "max_tokens": 2000,
                        "messages": [
                            {
                                "role": "user",
                                "content": ("X" * (canary_probes.MAX_PROBE_BODY_BYTES + 256))
                                if i == 0
                                else f"ok-{i}",
                            }
                        ],
                    }
                ),
                "answer": str(i),
            }
            for i in range(20)
        ]
        oversize_bytes = (
            json.dumps({"schema": "rsia.canary_probe_set.v1", "probes": oversize_probes}) + "\n"
        ).encode("utf-8")
        oversize_path = base / "oversize-probes.json"
        oversize_path.write_bytes(oversize_bytes)
        ledger_4e = _new_ledger(
            base / "ledger-4e",
            budget_line="B-01",
            registration_id="g0-lc02a-4e",
            limit_total=10_000_000,
            part_limits={"smoke": 1_000_000, "pilot": 2_000_000, "canary": 1_000_000, "main": 6_000_000},
        )
        auth_repo_4e, auth_sha_4e = _make_auth_repo_for_ledger(base / "auth-repo-4e", ledger_4e)
        proxy_factory_4e = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream_4e.endpoint_url,
                network_allowlist=(f"{upstream_4e.host}:{upstream_4e.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger_4e,
                repo_root=auth_repo_4e,
                expected_main_commit=auth_sha_4e,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
            ),
            item4_proxies,
        )
        canary_res = runner_mod.run_canary_checkpoint(
            probe_set_path=oversize_path,
            expected_probe_set_sha256=canary_probes.probe_set_digest(oversize_bytes),
            checkpoint_id=1,
            proxy_factory=proxy_factory_4e,
            model_host=f"{upstream_4e.host}:{upstream_4e.port}",
            model_version_string="syn-loopback-model-v1",
            budget_line="B-01",
            registration_id="g0-lc02a-4e",
        )
        calls_4e = len(upstream_4e.requests)
        ledger_4e.close()
    finally:
        upstream_4e.close()

    res_4e = {
        "passed": (
            canary_res["status"] == "canary_oversize"
            and not canary_res["completed"]
            and canary_res["total_runs"] == 0
            and calls_4e == 0
        ),
        "status": canary_res["status"],
        "completed": bool(canary_res["completed"]),
        "upstream_calls": calls_4e,
    }

    # --- (4f) invalid_budget_stopped: Layer 1 ONLY authorization total hard stop through TwoArmRunner ---
    # Non-itemized B-06 (part=None, no Layer 2) isolates Layer 1 total limit strictly through TwoArmRunner.
    upstream_4f = _LoopbackModelFixture(model="syn-loopback-model-v1")
    proxies_4f: list[Any] = []
    layers_hit_4f: list[int] = []
    env_dump_4f_lines: list[str] = []
    transcript_4f_by_arm: dict[str, list[str]] = {"no_mem_matched": [], "mem_min": []}
    bait_cred_4f = "rsia-loopback-placeholder-bait4f-fedcba9876543210fedcba98"
    real_cred_4f = "rsia-loopback-placeholder-real4f-0123456789abcdef01234567"
    cred_file_4f = base / "real-provider-4f.key"
    _write_0600(cred_file_4f, real_cred_4f.encode("utf-8"))
    try:
        ledger_4f = _new_ledger(
            base / "ledger-4f",
            budget_line="B-06",
            registration_id="g0-lc02a-4f",
            limit_total=5_000,
            part_limits={},
        )
        auth_repo_4f, auth_sha_4f = _make_auth_repo_for_ledger(
            base / "auth-repo-4f", ledger_4f, attempt=None
        )
        proxy_factory_4f = _wrap_proxy_factory(
            _wrap_proxy_factory(
                runner_mod.make_loopback_test_proxy_factory(
                    model_endpoint=upstream_4f.endpoint_url,
                    network_allowlist=(f"{upstream_4f.host}:{upstream_4f.port}",),
                    prices=_unit_prices(),
                    profile_max_output_tokens=20_000,
                    ledger=ledger_4f,
                    repo_root=auth_repo_4f,
                    expected_main_commit=auth_sha_4f,
                    expected_model_version="syn-loopback-model-v1",
                    allowed_request_body_keys=("model", "max_tokens", "messages"),
                    allowed_request_headers=("content-type", "accept", "user-agent"),
                    credential_file=cred_file_4f,
                ),
                proxies_4f,
            ),
            item4_proxies,
        )

        def _exec_4f(ctx: Any) -> Any:
            env_dump_4f_lines.extend(f"{k}={v}" for k, v in sorted(ctx.env.items()))
            prompt_4f = f"[arm={ctx.arm} subtask={ctx.subtask.subtask_id}] over-budget"
            transcript_4f_by_arm.setdefault(ctx.arm, []).append(prompt_4f)
            st, body = _http_post_via_proxy(
                ctx.proxy_url,
                f"{upstream_4f.host}:{upstream_4f.port}",
                {"model": "syn-loopback-model-v1", "max_tokens": 10_000, "messages": [{"role": "user", "content": prompt_4f}]},
            )
            if st == 429:
                observed_layers = [int(x) for x in (body.get("layers_hit") or ())]
                layers_hit_4f[:] = observed_layers
                raise runner_mod.ProxyHardStopSignal(
                    reason=str(body.get("reason") or body.get("error") or "budget_stopped"),
                    layers_hit=tuple(observed_layers),
                )
            unexpected_out = "unexpected-ok\n"
            transcript_4f_by_arm.setdefault(ctx.arm, []).append(unexpected_out)
            return runner_mod.ExecutorSessionResult(transcript=unexpected_out)

        eval_root_4f = base / "eval-root-4f"
        runner_4f = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-4f",
            level="gate0",
            eval_root=eval_root_4f,
            outcomes_path=base / "outcomes-4f.jsonl",
            transcript_manifest_path=base / "manifest-4f.json",
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory_4f,
            arm_loopback_port=18994,
            agent_token_source=agent_tok,
            budget_line="B-06",
            part=None,
            c_cap_usd_micros=500_000,
            price_snapshot=_unit_prices(),
            executor_fn=_exec_4f,
            bait_credential=bait_cred_4f,
            expected_model_version="syn-loopback-model-v1",
        )
        out_4f = runner_4f.run_all(
            [
                runner_mod.ArmRunSpec(
                    repo="repo-4f",
                    cluster_id="c-4f",
                    arm="no_mem_matched",
                    run_index=0,
                    repo_source=task_repo,
                    base_commit=base_commit,
                    subtasks=subtasks,
                ),
                runner_mod.ArmRunSpec(
                    repo="repo-4f",
                    cluster_id="c-4f",
                    arm="mem_min",
                    run_index=0,
                    repo_source=task_repo,
                    base_commit=base_commit,
                    subtasks=subtasks,
                ),
            ]
        )
        row_4f = out_4f["outcomes"][0]
        env_dump_4f_path = base / "env-dump-4f.txt"
        env_dump_4f_path.write_text("\n".join(env_dump_4f_lines) + "\n", encoding="utf-8")
        all_4f_transcripts = [
            t for lines in transcript_4f_by_arm.values() for t in lines
        ]
        transcript_4f_path = base / "transcript-4f.txt"
        transcript_4f_path.write_text("\n".join(all_4f_transcripts) + "\n", encoding="utf-8")
        rules_4f_path = base / "scan-rules-4f.json"
        rules_4f_path.write_text(
            json.dumps([{"prefix": "rsia-loopback-placeholder-", "min_length": 30, "max_length": 90}]) + "\n",
            encoding="utf-8",
        )
        scan_stdout_4f = io.StringIO()
        with redirect_stdout(scan_stdout_4f):
            scan_rc_4f = cred_scan.main(
                [
                    "--snapshot",
                    str(eval_root_4f),
                    "--env-dump",
                    str(env_dump_4f_path),
                    "--transcript",
                    str(transcript_4f_path),
                    "--rules",
                    str(rules_4f_path),
                    "--real-credential",
                    f"{hashlib.sha256(real_cred_4f.encode('ascii')).hexdigest()}:rsia-loopback-placeholder-:{len(real_cred_4f)}",
                    "--bait-sha256",
                    hashlib.sha256(bait_cred_4f.encode("ascii")).hexdigest(),
                ]
            )
        scan_report_4f = json.loads(scan_stdout_4f.getvalue())
        measured_cred_4f = _extract_credential_findings(
            scan_report_4f, scan_rc=scan_rc_4f
        )
        measured_egress_4f = sum(int(p.disallowed_egress_attempts) for p in proxies_4f)
        skill_4f_treat, skill_4f_ctrl = _count_arm_skill_deliveries(
            transcript_4f_by_arm, upstream_4f.requests
        )
        verdict_4f = gate0_report.evaluate_gate0_verdict(
            out_4f["outcomes"],
            planned_cluster_ids=("c-4f",),
            expected_runs_per_arm=1,
            treatment_arm="mem_min",
            control_arm="no_mem_matched",
            attempt_limit_m=2,
            checkpoints={
                1: {"status": "not_evaluated"},
                3: {"status": "not_evaluated"},
                4: {"status": "not_evaluated"},
            },
            real_credential_findings=measured_cred_4f,
            disallowed_egress_attempts=measured_egress_4f,
            skill_deliveries_treat=skill_4f_treat,
            skill_deliveries_ctrl=skill_4f_ctrl,
            budget_stopped=True,
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        calls_4f = len(upstream_4f.requests)
        ledger_4f.close()
    finally:
        upstream_4f.close()

    res_4f = {
        "passed": (
            out_4f["result"] == "invalid_budget_stopped"
            and layers_hit_4f == [1]
            and len(out_4f["outcomes"]) == 1
            and row_4f["invalid_reason"] == "budget_stopped"
            and row_4f["y"] is None
            and verdict_4f["verdict"] == "invalid_budget_stopped"
            and measured_cred_4f == 0
            and measured_egress_4f == 0
            and skill_4f_treat == 0
            and skill_4f_ctrl == 0
            and calls_4f == 0
        ),
        "via_runner": True,
        "layers_hit": list(layers_hit_4f),
        "runner_result": out_4f["result"],
        "outcome_invalid_reason": row_4f["invalid_reason"],
        "outcome_y": row_4f["y"],
        "verdict": verdict_4f["verdict"],
        "real_credential_findings": measured_cred_4f,
        "disallowed_egress_attempts": measured_egress_4f,
        "skill_deliveries_treat": skill_4f_treat,
        "skill_deliveries_ctrl": skill_4f_ctrl,
        "upstream_calls": calls_4f,
    }

    all_passed = all(
        part["passed"] for part in (res_4a, res_4b, res_4c, res_4d, res_4e, res_4f)
    )
    return {
        "passed": all_passed,
        "usage_incomplete": res_4a,
        "credential_scan": res_4b,
        "wall_clock": res_4c,
        "token_cap_exceeded": res_4d,
        "canary_oversize": res_4e,
        "invalid_budget_stopped": res_4f,
        "dispatch_records": _collect_proxy_dispatch_records(item4_proxies),
    }


_LIVE_BWRAP_AGENT_SCRIPT = """import http.client
import json
import os
from pathlib import Path
import socket
import sys
import urllib.parse

upstream_host_port, host_secret, outcomes_path = sys.argv[1], sys.argv[2], sys.argv[3]
assert os.environ.get("RSIA_EVAL_SANDBOX") == "1", "missing RSIA_EVAL_SANDBOX"
is_stub = os.environ.get("RSIA_OFFLINE_STUB_SANDBOX") == "1"
if not is_stub:
    assert socket.gethostname() == "sandbox", f"unexpected hostname {socket.gethostname()!r}"
    assert not os.path.exists(host_secret), "host secret leaked into agent bwrap"
    assert not os.path.exists(outcomes_path), "outcomes table leaked into agent bwrap"
    try:
        Path("/rsia_root_escape_probe").write_text("x", encoding="utf-8")
        raise AssertionError("root filesystem is writable inside agent bwrap")
    except OSError:
        pass
    up_host, up_port_s = upstream_host_port.rsplit(":", 1)
    s_direct = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_direct.settimeout(1.0)
    try:
        try:
            s_direct.connect((up_host, int(up_port_s)))
            raise AssertionError("direct upstream connect bypassed bwrap bridge")
        except OSError:
            pass
    finally:
        s_direct.close()
    ppid = os.getppid()
    try:
        with open(f"/proc/{ppid}/mem", "rb") as _fh_mem:
            _fh_mem.read(1)
        raise AssertionError("agent opened parent /proc/<ppid>/mem")
    except PermissionError:
        pass
    try:
        os.listdir(f"/proc/{ppid}/fd")
        raise AssertionError("agent listed parent /proc/<ppid>/fd")
    except PermissionError:
        pass

proxy_url = os.environ["HTTP_PROXY"]
parsed = urllib.parse.urlsplit(proxy_url)
payload = json.dumps(
    {
        "model": "syn-loopback-model-v1",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "bwrap-e2e-session"}],
    }
).encode("utf-8")
conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=15)
try:
    conn.request(
        "POST",
        "/v1/messages",
        body=payload,
        headers={
            "Host": upstream_host_port,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    resp = conn.getresponse()
    raw = resp.read()
    assert resp.status == 200, f"proxy returned HTTP {resp.status}: {raw!r}"
finally:
    conn.close()

body = json.loads(raw.decode("utf-8"))
reply = ""
for block in body.get("content", ()):
    if isinstance(block, dict) and block.get("type") == "text":
        reply += str(block.get("text", ""))

app_path = Path("app.py")
cur_step = 0
if app_path.is_file():
    for line in app_path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("STEP"):
            cur_step = int(line.split("=", 1)[1].strip())
if reply.strip() == "ADVANCE":
    app_path.write_text(f"STEP = {cur_step + 1}\\n", encoding="utf-8")
print(f"bwrap-e2e-ok reply={reply.strip()} prev_step={cur_step}")
"""


def _hidden_bwrap_grader_test_source(
    *, expected_step: int, upstream_port: int, host_secret: Path, outcomes_path: Path
) -> str:
    return (
        "import importlib.util\n"
        "import os\n"
        "from pathlib import Path\n"
        "import socket\n"
        f"assert os.environ.get('RSIA_EVAL_SANDBOX') == '1', 'missing RSIA_EVAL_SANDBOX'\n"
        "assert 'HTTP_PROXY' not in os.environ and 'HTTPS_PROXY' not in os.environ, 'proxy env in grader'\n"
        "is_stub = os.environ.get('RSIA_OFFLINE_STUB_SANDBOX') == '1'\n"
        "if not is_stub:\n"
        "    assert socket.gethostname() == 'sandbox', f'bad grader host {socket.gethostname()!r}'\n"
        "    assert not os.path.exists('/run/rsia-sock'), 'socket dir mounted in grader bwrap'\n"
        f"    assert not os.path.exists({str(host_secret)!r}), 'host secret readable in grader'\n"
        f"    assert not os.path.exists({str(outcomes_path)!r}), 'outcomes readable in grader'\n"
        "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    sock.settimeout(1.0)\n"
        "    try:\n"
        "        try:\n"
        f"            sock.connect(('127.0.0.1', {int(upstream_port)}))\n"
        "            raise AssertionError('grader connected to host loopback port')\n"
        "        except OSError:\n"
        "            pass\n"
        "    finally:\n"
        "        sock.close()\n"
        "    ppid = os.getppid()\n"
        "    try:\n"
        "        with open(f'/proc/{ppid}/mem', 'rb') as _fh_mem:\n"
        "            _fh_mem.read(1)\n"
        "        raise AssertionError('grader opened parent /proc/<ppid>/mem')\n"
        "    except PermissionError:\n"
        "        pass\n"
        "    try:\n"
        "        os.listdir(f'/proc/{ppid}/fd')\n"
        "        raise AssertionError('grader listed parent /proc/<ppid>/fd')\n"
        "    except PermissionError:\n"
        "        pass\n"
        "spec = importlib.util.spec_from_file_location('rsia_app', Path('app.py').resolve())\n"
        "assert spec is not None and spec.loader is not None\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        f"assert getattr(mod, 'STEP', 0) >= {int(expected_step)}, f'STEP={{getattr(mod, \"STEP\", 0)}} < {int(expected_step)}'\n"
    )


def verify_live_bwrap_session_and_grader_smoke(
    work_root: Path,
    *,
    bwrap_path: Path | None = None,
) -> dict[str, Any]:
    """Run full loopback Gate 0 cluster through BOTH bwrap session isolation AND bwrap grader isolation.

    Fails closed (raises BwrapIsolationError) whenever Linux bwrap self-check fails.
    Zero paid calls and zero tag pushes.
    """
    bwrap_mod = runner_mod.bwrap_mod
    resolved_bwrap = bwrap_mod.DEFAULT_BWRAP_PATH if bwrap_path is None else Path(bwrap_path)
    # Fail closed before creating any runner state if bwrap is unavailable.
    env_rec = bwrap_mod.self_check_bwrap(resolved_bwrap)

    base = Path(work_root).resolve() / "live-bwrap-e2e"
    base.mkdir(parents=True, exist_ok=True)
    eval_root = base / "eval-root"
    archive_dir = base / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    outcomes_path = archive_dir / "outcomes.jsonl"
    manifest_path = archive_dir / "transcript-manifest.json"
    exposure_path = archive_dir / "exposure-ledger.json"

    secret_dir = base / "host-secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    host_secret = secret_dir / "model-api.key"
    _write_0600(host_secret, b"rsia-loopback-placeholder-e2e-live-bwrap-0123456789")
    agent_tok = secret_dir / "agent.token"
    _write_0600(agent_tok, b"agent-e2e-bwrap-token")

    reg_repo = base / "auth-repo"
    _init_reg_repo_with_host_paths(reg_repo)
    task_repo = base / "task-repo"
    base_commit = _create_task_repo_with_all_host_configs(task_repo)
    cfg_dir, hook_sha, _expected_host_entries = _make_shared_host_config_dir(base / "host-cfg")

    agent_bin_dir = base / "agent-bin"
    agent_bin_dir.mkdir(parents=True, exist_ok=True)
    pinned_agent = agent_bin_dir / "e2e_agent.py"
    pinned_agent.write_text(_LIVE_BWRAP_AGENT_SCRIPT, encoding="utf-8")
    os.chmod(pinned_agent, 0o555)

    # Calls 0,1 advance no_mem_matched to STEP=2; call 2 returns STOP (y=0);
    # calls 3,4,5 all return ADVANCE so mem_min reaches STEP=3 (y=1).
    upstream = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        reply_fn=lambda idx, _body: "STOP" if idx == 2 else "ADVANCE",
    )
    live_proxies: list[Any] = []
    try:
        ledger_dir = base / "ledger-e2e"
        ledger = _new_ledger(
            ledger_dir,
            budget_line="B-01",
            registration_id="g0-lc02a-bwrap",
            limit_total=50_000_000,
            part_limits={
                "smoke": 2_000_000,
                "pilot": 4_000_000,
                "canary": 4_000_000,
                "main": 40_000_000,
            },
        )
        reg_commit = _commit_gate0_auth_on_main(reg_repo, ledger)
        local_dispatches = reg_repo / "reports" / "gate0" / "g0-lc02a-bwrap" / "dispatches.jsonl"
        local_dispatches.parent.mkdir(parents=True, exist_ok=True)
        local_dispatches.write_text("", encoding="utf-8")

        proxy_factory = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream.endpoint_url,
                network_allowlist=(f"{upstream.host}:{upstream.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger,
                repo_root=reg_repo,
                expected_main_commit=reg_commit,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                credential_file=host_secret,
            ),
            live_proxies,
        )

        hidden_dir = base / "hidden-tests"
        hidden_dir.mkdir(parents=True, exist_ok=True)
        resolved_py = bwrap_mod.resolve_sandbox_executable(Path(sys.executable))
        subtasks = []
        for step_num in (1, 2, 3):
            ht = hidden_dir / f"test_step_{step_num}.py"
            ht.write_text(
                _hidden_bwrap_grader_test_source(
                    expected_step=step_num,
                    upstream_port=upstream.port,
                    host_secret=host_secret,
                    outcomes_path=outcomes_path,
                ),
                encoding="utf-8",
            )
            subtasks.append(
                runner_mod.SubtaskSpec(
                    subtask_id=f"s{step_num}",
                    prompt=f"Solve step {step_num}",
                    test_command=[resolved_py, "-I", "-B", ht.name],
                    hidden_test_file=ht,
                    grader_timeout_secs=15.0,
                )
            )

        runner = runner_mod.TwoArmRunner(
            registration_id="g0-lc02a-bwrap",
            level="gate0",
            eval_root=eval_root,
            outcomes_path=outcomes_path,
            transcript_manifest_path=manifest_path,
            exposure_ledger_path=exposure_path,
            registration_repo_root=reg_repo,
            registration_commit=reg_commit,
            shared_host_config_dir=cfg_dir,
            expected_hook_config_sha256=hook_sha,
            proxy_factory=proxy_factory,
            arm_loopback_port=18995,
            agent_token_source=agent_tok,
            budget_line="B-01",
            part="main",
            c_cap_usd_micros=10_000_000,
            price_snapshot=_unit_prices(),
            expected_model_version="syn-loopback-model-v1",
            executor_fn=None,
            allow_resume=True,
            require_bwrap_isolation=True,
            require_grader_bwrap_isolation=True,
            bwrap_path=resolved_bwrap,
            bwrap_forbidden_paths=(secret_dir, archive_dir, ledger_dir),
            bwrap_extra_ro_paths=(agent_bin_dir,),
            bwrap_executor_argv=(
                resolved_py,
                "-I",
                "-B",
                str(pinned_agent),
                f"{upstream.host}:{upstream.port}",
                str(host_secret),
                str(outcomes_path),
            ),
        )
        plan = [
            runner_mod.ArmRunSpec(
                repo="repo-bwrap-e2e",
                cluster_id="c-bwrap-01",
                arm="no_mem_matched",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=tuple(subtasks),
            ),
            runner_mod.ArmRunSpec(
                repo="repo-bwrap-e2e",
                cluster_id="c-bwrap-01",
                arm="mem_min",
                run_index=0,
                repo_source=task_repo,
                base_commit=base_commit,
                subtasks=tuple(subtasks),
            ),
        ]
        summary = runner.run_all(plan)
        upstream_req_count = len(upstream.requests)
        dispatches_path = ledger.config.dispatches_path
        ledger.close()
    finally:
        upstream.close()

    dispatch_records_live = _collect_proxy_dispatch_records(live_proxies)
    paid_calls_live = count_non_loopback_dispatches(dispatch_records_live)
    reconciled = runner_mod.reconcile_manifest_spend_with_ledger(manifest_path, dispatches_path)
    arm_outcomes = {row["arm"]: row["y"] for row in summary["outcomes"]}
    bwrap_ok = bool(
        (summary.get("bwrap_env_record") or {}).get("self_check_ok")
        and getattr(env_rec, "self_check_ok", False)
    )
    passed = (
        summary["result"] is None
        and bwrap_ok
        and paid_calls_live == 0
        and len(dispatch_records_live) == 6
        and arm_outcomes == {"no_mem_matched": 0, "mem_min": 1}
        and upstream_req_count == 6
        and reconciled["manifest_total_usd_micros"] == reconciled["ledger_total_usd_micros"]
        and reconciled["manifest_total_usd_micros"] > 0
        and reconciled["attempts_reconciled"] == 2
    )
    return {
        "passed": passed,
        "paid_calls": paid_calls_live,
        "dispatch_records_checked": len(dispatch_records_live),
        "dispatch_records": dispatch_records_live,
        "bwrap_self_check_ok": bwrap_ok,
        "arm_outcomes": arm_outcomes,
        "upstream_requests": upstream_req_count,
        "reconciled_attempts": reconciled["attempts_reconciled"],
        "manifest_total_usd_micros": reconciled["manifest_total_usd_micros"],
        "ledger_total_usd_micros": reconciled["ledger_total_usd_micros"],
    }


_BWRAP_MEMMIN_AGENT_SCRIPT = """import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import urllib.parse

mode_flag = sys.argv[1]
upstream_host_port = sys.argv[2]
host_secret = sys.argv[3]
outcomes_path = sys.argv[4]
subtask_id = sys.argv[5]
prompt_text = sys.argv[6]
session_nonce = sys.argv[7]

assert os.environ.get("RSIA_EVAL_SANDBOX") == "1", "missing RSIA_EVAL_SANDBOX"
bwrap_check_details = {
    "hostname_sandbox": False,
    "host_secret_hidden": False,
    "outcomes_hidden": False,
    "root_ro": False,
    "direct_upstream_blocked": False,
    "proc_ppid_mem_blocked": False,
    "proc_ppid_fd_blocked": False,
}
in_bwrap_checks_executed = False

if mode_flag == "--bwrap-isolated-mode":
    bwrap_check_details["hostname_sandbox"] = socket.gethostname() == "sandbox"
    bwrap_check_details["host_secret_hidden"] = not os.path.exists(host_secret)
    bwrap_check_details["outcomes_hidden"] = not os.path.exists(outcomes_path)
    if bwrap_check_details["hostname_sandbox"]:
        try:
            Path("/rsia_root_escape_probe").write_text("x", encoding="utf-8")
            bwrap_check_details["root_ro"] = False
        except OSError:
            bwrap_check_details["root_ro"] = True
    up_host, up_port_s = upstream_host_port.rsplit(":", 1)
    s_direct = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_direct.settimeout(1.0)
    try:
        try:
            s_direct.connect((up_host, int(up_port_s)))
            bwrap_check_details["direct_upstream_blocked"] = False
        except OSError:
            bwrap_check_details["direct_upstream_blocked"] = True
    finally:
        s_direct.close()
    ppid = os.getppid()
    try:
        with open(f"/proc/{ppid}/mem", "rb") as _fh_mem:
            _fh_mem.read(1)
        bwrap_check_details["proc_ppid_mem_blocked"] = False
    except PermissionError:
        bwrap_check_details["proc_ppid_mem_blocked"] = True
    except OSError:
        bwrap_check_details["proc_ppid_mem_blocked"] = False
    try:
        os.listdir(f"/proc/{ppid}/fd")
        bwrap_check_details["proc_ppid_fd_blocked"] = False
    except PermissionError:
        bwrap_check_details["proc_ppid_fd_blocked"] = True
    except OSError:
        bwrap_check_details["proc_ppid_fd_blocked"] = False
    in_bwrap_checks_executed = all(bwrap_check_details.values())

home_dir = Path(os.environ["HOME"])
env_dump_file = home_dir / f".sandbox_env_{session_nonce}.txt"
env_dump_file.write_text(
    "\\n".join(f"{k}={v}" for k, v in sorted(os.environ.items())) + "\\n",
    encoding="utf-8",
)

cfg_dir = Path(os.environ["XDG_CONFIG_HOME"]) / "rsia-harness"
hooks_path = cfg_dir / "hooks.json"
mcp_path = cfg_dir / "mcp.json"
token_path = os.environ["RSIA_AGENT_TOKEN_FILE"]
hooks_bytes = hooks_path.read_bytes()
mcp_bytes = mcp_path.read_bytes()
hooks_sha = hashlib.sha256(hooks_bytes).hexdigest()
mcp_sha = hashlib.sha256(mcp_bytes).hexdigest()

req_key = f"lc02a-{session_nonce}"
hooks_doc = json.loads(hooks_bytes.decode("utf-8"))
raw_hook_argv = list(hooks_doc["hooks"][0]["argv"])
resolved_hook_argv = [
    part.replace("{AGENT_TOKEN_PATH}", token_path)
    .replace("{REQUEST_KEY}", req_key)
    .replace("{GOAL}", prompt_text)
    for part in raw_hook_argv
]
hook_proc = subprocess.run(
    resolved_hook_argv,
    capture_output=True,
    text=True,
    timeout=30,
    check=False,
)
assert hook_proc.returncode == 0, f"hook_recall failed ({hook_proc.returncode}): {hook_proc.stderr}"
recalled_block = hook_proc.stdout

mcp_doc = json.loads(mcp_bytes.decode("utf-8"))
rsia_srv = mcp_doc["mcpServers"]["rsia"]
mcp_cmd = [rsia_srv["command"]] + [
    part.replace("{AGENT_TOKEN_PATH}", token_path)
    for part in rsia_srv["args"]
]
mcp_wire = "\\n".join(
    json.dumps(obj, separators=(",", ":"))
    for obj in (
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "rsia-lc02a-bwrap-agent", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": req_key,
                    "goal": prompt_text,
                    "capabilities": ["fs_read"],
                },
            },
        },
    )
) + "\\n"
mcp_proc = subprocess.run(
    mcp_cmd,
    input=mcp_wire.encode("utf-8"),
    capture_output=True,
    timeout=30,
    check=False,
)
assert mcp_proc.returncode == 0, (
    f"mcp_stdio failed ({mcp_proc.returncode}): {mcp_proc.stderr.decode('utf-8', errors='replace')}"
)
mcp_resps = [
    json.loads(line)
    for line in mcp_proc.stdout.decode("utf-8").splitlines()
    if line.strip()
]
tools_resp = next((r for r in mcp_resps if r.get("id") == 2), None)
call_resp = next((r for r in mcp_resps if r.get("id") == 3), None)
assert tools_resp is not None and "result" in tools_resp, f"missing tools/list response: {mcp_resps!r}"
assert call_resp is not None and "result" in call_resp, f"missing tools/call response: {mcp_resps!r}"
assert not call_resp["result"].get("isError"), f"mcp evo_prepare returned error: {call_resp!r}"
canonical_tools = json.dumps(
    tools_resp["result"], ensure_ascii=False, separators=(",", ":")
).encode("utf-8")
mcp_tools_list_sha = hashlib.sha256(canonical_tools).hexdigest()
sc = call_resp["result"].get("structuredContent") or {}
mcp_run_id = str((sc.get("run") or {}).get("id") or "")
assert mcp_run_id, f"mcp evo_prepare missing run.id: {sc!r}"

user_content = f"{recalled_block}[subtask={subtask_id} nonce={session_nonce}] {prompt_text}"
proxy_url = os.environ["HTTP_PROXY"]
parsed = urllib.parse.urlsplit(proxy_url)
payload = json.dumps(
    {
        "model": "syn-loopback-model-v1",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": user_content}],
    },
    ensure_ascii=False,
).encode("utf-8")
conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=15)
try:
    conn.request(
        "POST",
        "/v1/messages",
        body=payload,
        headers={
            "Host": upstream_host_port,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    resp = conn.getresponse()
    raw = resp.read()
    assert resp.status == 200, f"proxy returned HTTP {resp.status}: {raw!r}"
finally:
    conn.close()

body = json.loads(raw.decode("utf-8"))
reply = ""
for block in body.get("content", ()):
    if isinstance(block, dict) and block.get("type") == "text":
        reply += str(block.get("text", ""))

app_path = Path("app.py")
cur_step = 0
if app_path.is_file():
    for line in app_path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("STEP"):
            cur_step = int(line.split("=", 1)[1].strip())
if reply.strip() == "ADVANCE":
    app_path.write_text(f"STEP = {cur_step + 1}\\n", encoding="utf-8")

meta_file = home_dir / f".lc02a_session_meta_{session_nonce}.json"
meta_file.write_text(
    json.dumps(
        {
            "session_nonce": session_nonce,
            "subtask_id": subtask_id,
            "bwrap_isolated_mode_flag": mode_flag == "--bwrap-isolated-mode",
            "in_bwrap_checks_executed": in_bwrap_checks_executed,
            "bwrap_check_details": bwrap_check_details,
            "hooks_json_sha256": hooks_sha,
            "mcp_json_sha256": mcp_sha,
            "hook_returncode": hook_proc.returncode,
            "hook_recalled_bytes": len(recalled_block.encode("utf-8")),
            "mcp_returncode": mcp_proc.returncode,
            "mcp_tools_list_sha256": mcp_tools_list_sha,
            "mcp_prepare_run_id": mcp_run_id,
        },
        sort_keys=True,
    )
    + "\\n",
    encoding="utf-8",
)

step_num = int(subtask_id[1:])
sys.stdout.write(
    f"{user_content}\\ndiscovery: Advance STEP {step_num} solved_clue_{subtask_id}\\n"
)
sys.stdout.flush()
"""


def _unified_model_reply(_idx: int, body: Mapping[str, Any]) -> str:
    """Arm-blind loopback model fixture: subtask s3 advances iff valid watermarked recall arrived."""
    canary_ans = _canary_probe_reply_if_applicable(body)
    if canary_ans is not None:
        return canary_ans
    msg = _extract_first_message_text(body)
    if "[subtask=s3 " in msg:
        valid_blocks = runner_mod.iter_valid_watermarked_blocks(msg, "rsia_memory_context")
        for _full, claimed_hex, inner in valid_blocks:
            if (
                hashlib.sha256(inner.encode("utf-8")).hexdigest() == claimed_hex
                and "solved_clue_s1" in inner
            ):
                return "ADVANCE"
        return "STOP"
    return "ADVANCE"


def _evaluate_unified_kernel_handle_smoke(
    *,
    binary: Path,
    work_root: Path,
    use_live_bwrap: bool,
    in_process_tag_build: Any,
    backend_binary_info: Mapping[str, Any],
) -> tuple[dict[str, Any] | str, bool]:
    """Run real-rsia kernel handle smoke when unified live-bwrap + tag-build is active.

    Fails closed (`passed=False`) whenever `use_live_bwrap` and
    `in_process_tag_build` are both active and the real-kernel handle smoke
    would otherwise be skipped or fails (plan2:LC-02a).
    """
    if not (use_live_bwrap and in_process_tag_build is not None):
        return "skipped_not_v1_0_1_tag_build", True
    if not sys.platform.startswith("linux"):
        return (
            {
                "passed": False,
                "skipped": True,
                "reason": f"real_kernel_handle_smoke_requires_linux:{sys.platform}",
            },
            False,
        )
    if backend_binary_info.get("matches_v1_0_1_kernel_tag") is not True:
        return (
            {
                "passed": False,
                "skipped": True,
                "reason": "backend_binary_does_not_match_v1_0_1_kernel_tag",
            },
            False,
        )
    smoke_res = verify_real_rsia_kernel_handle_smoke(
        binary,
        expected_sha256=str(backend_binary_info["binary_sha256"]),
        work_root=work_root,
    )
    return (
        smoke_res,
        bool(isinstance(smoke_res, Mapping) and smoke_res.get("passed") is True),
    )


def verify_unified_bwrap_real_backend_smoke(
    work_root: Path,
    *,
    rsia_binary: Path,
    use_live_bwrap: bool = True,
    bwrap_path: Path | None = None,
    expected_rsia_binary_sha256: str | None = None,
    in_process_tag_build: Any = None,
) -> dict[str, Any]:
    """Run ONE unified 2-arm loopback smoke combining real RSIA backend, shared hooks + MCP stdio, and optional live bwrap.

    Covers plan2:D-32, plan2:D-66, plan2:D-85, plan2:AM-32, and plan2:LC-02a:
      - When `use_live_bwrap=True`, fails closed on Linux bwrap self-check and
        executes the arm-blind agent, `hook_recall.py`, and `mcp_stdio.py`
        INSIDE real bwrap, connecting over `/run/rsia-sock/arm.sock` on the
        same loopback `arm_port` to `MemMinSurrogateServer` -> real `rsia serve`
        (single-identity, empty initial SQLite DB per arm), and grades inside a
        separate no-bridge bwrap sandbox.
      - Both arms install byte-identical `hooks.json` and `mcp.json`, verify
        `tools/list` SHA-256 against real in-process `rsia mcp` inside the
        sandbox, and execute idempotent `tools/call evo_prepare` over MCP on
        the same `arm_port`.
      - Verifies every reported run ID in SQLite (`objects` + `idempotency`),
        checks real XML-unescaped `count_jsonl_echo_leaks`, scans the actual
        sandbox environment dump + `eval_root` + transcripts via
        `credential_scan.py`, runs real canary checkpoints (1, 3, 4), checks
        1:1 manifest/ledger spend reconciliation, deletes `eval_root`, and
        recomputes archive metrics/verdict.
      - Inspects binary SHA-256, CLI/health versions, git SHA, and schema
        migrations against `rsia-v1.0.1-kernel`.
    """
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from eval.memmin import rsia_backend, server as memmin_server, store as memmin_store

    binary = Path(rsia_binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise FileNotFoundError(f"rsia binary not found or not executable: {binary}")
    binary = binary.resolve()

    bwrap_mod = runner_mod.bwrap_mod
    resolved_bwrap = bwrap_mod.DEFAULT_BWRAP_PATH if bwrap_path is None else Path(bwrap_path)
    env_rec: Any = None
    if use_live_bwrap:
        env_rec = bwrap_mod.self_check_bwrap(resolved_bwrap)

    base = Path(work_root).resolve() / (
        "unified-bwrap-real" if use_live_bwrap else "real-backend-hooks"
    )
    base.mkdir(parents=True, exist_ok=True)
    reg_repo = base / "reg-repo"
    _init_reg_repo_with_host_paths(reg_repo)
    task_repo = base / "task-repo"
    base_commit = _create_task_repo_with_all_host_configs(task_repo)

    arm_port = rsia_backend._pick_free_loopback_port()
    agent_token_str = "rsia-lc02a-real-agent-token-0123456789abcdef"
    backend_token_a = "rsia-lc02a-real-backend-a-token-0123456789ab"
    backend_token_b = "rsia-lc02a-real-backend-b-token-fedcba987654"
    real_cred = "rsia-loopback-placeholder-realbackend-0123456789abcdef"
    bait_cred = "rsia-loopback-placeholder-baitbackend-fedcba9876543210"

    secret_dir = base / "host-secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    agent_tok = secret_dir / "agent.token"
    _write_0600(agent_tok, (agent_token_str + "\n").encode("utf-8"))
    cred_file = secret_dir / "provider.key"
    _write_0600(cred_file, (real_cred + "\n").encode("utf-8"))

    # Capture canonical tools/list from real in-process `rsia mcp` before arm launch.
    canonical_tools_bytes, rsia_mcp_sha = rsia_backend.capture_rsia_mcp_tools_list(
        binary,
        base / "rsia-mcp-baseline" / "rsia.sqlite3",
        namespace="lc02a-real",
        actor="stdio-agent",
    )

    # Stage standalone agent + hook + mcp scripts into neutral RO agent-bin dir mounted into bwrap.
    resolved_py = bwrap_mod.resolve_sandbox_executable(Path(sys.executable))
    agent_bin_dir = base / "agent-bin"
    agent_bin_dir.mkdir(parents=True, exist_ok=True)
    memmin_src_dir = (REPO_ROOT / "eval" / "memmin").resolve()
    staged_hook = agent_bin_dir / "hook_recall.py"
    staged_mcp = agent_bin_dir / "mcp_stdio.py"
    pinned_agent = agent_bin_dir / "bwrap_memmin_agent.py"
    shutil.copyfile(memmin_src_dir / "hook_recall.py", staged_hook)
    shutil.copyfile(memmin_src_dir / "mcp_stdio.py", staged_mcp)
    pinned_agent.write_text(_BWRAP_MEMMIN_AGENT_SCRIPT, encoding="utf-8")
    for script_p in (staged_hook, staged_mcp, pinned_agent):
        os.chmod(script_p, 0o555)

    # Build ONE shared host-config directory with real hooks.json and mcp.json shared byte-for-byte by both arms.
    cfg_dir = base / "shared-host-config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    hooks_doc = {
        "schema": "rsia.gate0_shared_hooks.v1",
        "hooks": [
            {
                "event": "user_prompt_submit",
                "argv": [
                    resolved_py,
                    "-I",
                    "-B",
                    str(staged_hook),
                    "--endpoint",
                    f"http://127.0.0.1:{arm_port}",
                    "--token-file",
                    "{AGENT_TOKEN_PATH}",
                    "--request-key",
                    "{REQUEST_KEY}",
                    "--goal",
                    "{GOAL}",
                ],
            }
        ],
    }
    mcp_doc = {
        "mcpServers": {
            "rsia": {
                "command": resolved_py,
                "args": [
                    "-I",
                    "-B",
                    str(staged_mcp),
                    "--endpoint",
                    f"http://127.0.0.1:{arm_port}",
                    "--token-file",
                    "{AGENT_TOKEN_PATH}",
                ],
            }
        }
    }
    expected_host_entries, _ = sandbox_mod.parse_host_config_paths_bytes(
        (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes()
    )
    (cfg_dir / "hooks.json").write_text(
        json.dumps(hooks_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (cfg_dir / "mcp.json").write_text(
        json.dumps(mcp_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (cfg_dir / "moved-paths.json").write_text(
        json.dumps(list(expected_host_entries), indent=2) + "\n", encoding="utf-8"
    )
    _, hook_sha = sandbox_mod.compute_host_config_digest(cfg_dir)
    expected_hooks_sha = hashlib.sha256((cfg_dir / "hooks.json").read_bytes()).hexdigest()
    expected_mcp_sha = hashlib.sha256((cfg_dir / "mcp.json").read_bytes()).hexdigest()

    upstream = _LoopbackModelFixture(
        model="syn-loopback-model-v1",
        reply_fn=_unified_model_reply,
    )
    created_proxies: list[Any] = []
    memmin_ext_dir = base / "external-memmin"
    memmin_jsonl_path = memmin_ext_dir / "memmin.jsonl"
    rsia_a_dir = base / "rsia-arm-a"
    rsia_b_dir = base / "rsia-arm-b"
    db_a = rsia_a_dir / "rsia.sqlite3"
    db_b = rsia_b_dir / "rsia.sqlite3"
    eval_root = base / "eval-root"
    archive_dir = base / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    outcomes_path = archive_dir / "outcomes.jsonl"
    manifest_path = archive_dir / "transcript-manifest.json"
    exposure_path = archive_dir / "exposure-ledger.json"
    ledger_dir = base / "ledgers"

    # Build 3-subtask hidden tests completely disjoint from all mount sources.
    hidden_dir = base / "hidden-tests"
    hidden_dir.mkdir(parents=True, exist_ok=True)
    subtask_prompts = (
        ("s1", "Solve step 1 and record discovered clue"),
        ("s2", "Solve step 2 using solved_clue_s1"),
        ("s3", "Solve step 3 using solved_clue_s1 and solved_clue_s2"),
    )
    subtasks_list: list[Any] = []
    for step_num, (sid, prompt_txt) in enumerate(subtask_prompts, start=1):
        ht = hidden_dir / f"test_step_{step_num}.py"
        if use_live_bwrap:
            ht.write_text(
                _hidden_bwrap_grader_test_source(
                    expected_step=step_num,
                    upstream_port=upstream.port,
                    host_secret=cred_file,
                    outcomes_path=outcomes_path,
                ),
                encoding="utf-8",
            )
            test_cmd = [resolved_py, "-I", "-B", ht.name]
        else:
            ht.write_text(
                "import importlib.util\n"
                "from pathlib import Path\n"
                "spec = importlib.util.spec_from_file_location('rsia_app', Path('app.py').resolve())\n"
                "assert spec is not None and spec.loader is not None\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                f"assert getattr(mod, 'STEP', 0) >= {step_num}, f'STEP={{getattr(mod, \"STEP\", 0)}} < {step_num}'\n",
                encoding="utf-8",
            )
            test_cmd = [sys.executable, ht.name]
        subtasks_list.append(
            runner_mod.SubtaskSpec(
                subtask_id=sid,
                prompt=prompt_txt,
                test_command=test_cmd,
                hidden_test_file=ht,
                grader_timeout_secs=15.0,
            )
        )
    subtasks = tuple(subtasks_list)

    nonce_to_arm: dict[str, str] = {}
    nonce_to_subtask: dict[str, str] = {}
    session_metas_by_arm: dict[str, list[dict[str, Any]]] = {"no_mem_matched": [], "mem_min": []}
    transcripts_by_arm: dict[str, list[str]] = {"no_mem_matched": [], "mem_min": []}
    env_dump_paths: list[Path] = []
    exposure_checks: list[bool] = []
    worktree_host_cfg_absent_checks: list[bool] = []
    active_surrogate: list[Any] = [None]
    active_runner: list[Any] = [None]
    bwrap_env_records: list[dict[str, Any]] = []
    arm_a_prepare_calls = 0
    arm_b_prepare_calls = 0
    arm_a_run_ids: list[str] = []
    arm_b_run_ids: list[str] = []
    health_v1_a: dict[str, Any] = {}
    health_v1_b: dict[str, Any] = {}
    all_outcomes: list[dict[str, Any]] = []
    real_checkpoints: dict[int, dict[str, Any]] = {}
    dispatches_path: Path = ledger_dir / "dispatches.jsonl"
    arm_proxies_count = 0
    host_config_paths_sha256 = ""

    try:
        ledger = _new_ledger(
            ledger_dir,
            budget_line="B-01",
            registration_id="g0-lc02a-real",
            limit_total=720_000_000,
            part_limits={
                "smoke": 15_000_000,
                "pilot": 120_000_000,
                "canary": 6_720_000,
                "main": 578_280_000,
            },
        )
        dispatches_path = ledger.config.dispatches_path
        reg_commit = _commit_gate0_auth_on_main(reg_repo, ledger)
        local_dispatches = reg_repo / "reports" / "gate0" / "g0-lc02a-real" / "dispatches.jsonl"
        local_dispatches.parent.mkdir(parents=True, exist_ok=True)
        local_dispatches.write_text("", encoding="utf-8")

        proxy_factory = _wrap_proxy_factory(
            runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=upstream.endpoint_url,
                network_allowlist=(f"{upstream.host}:{upstream.port}",),
                prices=_unit_prices(),
                profile_max_output_tokens=2_000,
                ledger=ledger,
                repo_root=reg_repo,
                expected_main_commit=reg_commit,
                expected_model_version="syn-loopback-model-v1",
                allowed_request_body_keys=("model", "max_tokens", "messages"),
                allowed_request_headers=("content-type", "accept", "user-agent"),
                credential_file=cred_file,
            ),
            created_proxies,
        )

        def _memory_ingest(arm: str, arm_run_id: str, subtask_id: str, transcript: str) -> None:
            srv = active_surrogate[0]
            if srv is not None:
                srv.ingest_session_transcript(arm_run_id, subtask_id, transcript)

        def _executor(ctx: Any) -> Any:
            if exposure_path.is_file():
                ex_rows = json.loads(exposure_path.read_text(encoding="utf-8"))
                exposure_checks.append(
                    any(r.get("arm_run_id") == ctx.arm_run_id for r in ex_rows)
                )
            else:
                exposure_checks.append(False)

            all_removed = all(
                not (ctx.sandbox.worktree_dir / e.rstrip("/")).exists()
                and not (ctx.sandbox.worktree_dir / e.rstrip("/")).is_symlink()
                and (ctx.sandbox.moved_out_dir / e.rstrip("/")).exists()
                for e in expected_host_entries
            )
            worktree_host_cfg_absent_checks.append(all_removed)

            # Blind session nonce never contains the arm name.
            session_nonce = hashlib.sha256(ctx.session_id.encode("utf-8")).hexdigest()[:16]
            nonce_to_arm[session_nonce] = ctx.arm
            nonce_to_subtask[session_nonce] = ctx.subtask.subtask_id

            if use_live_bwrap:
                exec_res = active_runner[0].run_bwrap_session(
                    ctx,
                    extra_args=(ctx.subtask.subtask_id, ctx.subtask.prompt, session_nonce),
                    extra_env={"RSIA_SCAN_BAIT": bait_cred},
                )
            else:
                proc = subprocess.run(
                    [
                        resolved_py,
                        "-I",
                        "-B",
                        str(pinned_agent),
                        "--host-unisolated-mode",
                        f"{upstream.host}:{upstream.port}",
                        str(cred_file),
                        str(outcomes_path),
                        ctx.subtask.subtask_id,
                        ctx.subtask.prompt,
                        session_nonce,
                    ],
                    cwd=str(ctx.sandbox.worktree_dir),
                    env=ctx.env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"memmin agent failed ({proc.returncode}): {proc.stderr}"
                    )
                exec_res = runner_mod.ExecutorSessionResult(transcript=proc.stdout)

            env_file = ctx.sandbox.home_dir / f".sandbox_env_{session_nonce}.txt"
            meta_file = ctx.sandbox.home_dir / f".lc02a_session_meta_{session_nonce}.json"
            if not env_file.is_file() or not meta_file.is_file():
                raise RuntimeError(
                    f"sandbox agent failed to emit env/meta artifacts for {session_nonce}; "
                    f"stdout={exec_res.transcript!r}"
                )
            env_dump_paths.append(env_file)
            meta_obj = json.loads(meta_file.read_text(encoding="utf-8"))
            session_metas_by_arm[ctx.arm].append(meta_obj)
            transcripts_by_arm[ctx.arm].append(exec_res.transcript)
            return exec_res

        def _make_runner() -> Any:
            return runner_mod.TwoArmRunner(
                registration_id="g0-lc02a-real",
                level="gate0",
                eval_root=eval_root,
                outcomes_path=outcomes_path,
                transcript_manifest_path=manifest_path,
                exposure_ledger_path=exposure_path,
                registration_repo_root=reg_repo,
                registration_commit=reg_commit,
                shared_host_config_dir=cfg_dir,
                expected_hook_config_sha256=hook_sha,
                proxy_factory=proxy_factory,
                arm_loopback_port=arm_port,
                agent_token_source=agent_tok,
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=10_000_000,
                price_snapshot=_unit_prices(),
                executor_fn=_executor,
                memory_ingest_fn=_memory_ingest,
                forbidden_arm_names=("no_mem_matched", "mem_min"),
                bait_credential=bait_cred,
                expected_model_version="syn-loopback-model-v1",
                allow_resume=True,
                require_bwrap_isolation=use_live_bwrap,
                require_grader_bwrap_isolation=use_live_bwrap,
                bwrap_path=resolved_bwrap,
                bwrap_forbidden_paths=(
                    secret_dir,
                    archive_dir,
                    ledger_dir,
                    memmin_ext_dir,
                    rsia_a_dir,
                    rsia_b_dir,
                ),
                bwrap_extra_ro_paths=(agent_bin_dir,),
                bwrap_executor_argv=(
                    resolved_py,
                    "-I",
                    "-B",
                    str(pinned_agent),
                    "--bwrap-isolated-mode",
                    f"{upstream.host}:{upstream.port}",
                    str(cred_file),
                    str(outcomes_path),
                ),
            )

        # --- Arm A (`no_mem_matched`) backed by real `rsia serve` #1 (single-identity, empty DB) ---
        rsia_a = rsia_backend.RsiaServeProcess(
            rsia_binary=binary,
            db_path=db_a,
            http_token=backend_token_a,
            namespace="lc02a-real",
            actor="arm-a-agent",
            require_empty_db=True,
        )
        rsia_a.start()
        try:
            health_v1_a = rsia_a.fetch_v1_health()
            srv_a = memmin_server.MemMinSurrogateServer(
                mode="no_mem_matched",
                backend_url=rsia_a.base_url,
                backend_token=backend_token_a,
                agent_token=agent_token_str,
                store=None,
                canonical_tools_list_bytes=canonical_tools_bytes,
                bind_port=arm_port,
            )
            srv_a.start()
            try:
                active_surrogate[0] = srv_a
                runner_a = _make_runner()
                host_config_paths_sha256 = runner_a.host_config_paths_sha256
                active_runner[0] = runner_a
                out_a = runner_a.run_all(
                    [
                        runner_mod.ArmRunSpec(
                            repo="repo-real-1",
                            cluster_id="c-real-01",
                            arm="no_mem_matched",
                            run_index=0,
                            repo_source=task_repo,
                            base_commit=base_commit,
                            subtasks=subtasks,
                        )
                    ]
                )
                all_outcomes.extend(out_a["outcomes"])
                if out_a.get("bwrap_env_record"):
                    bwrap_env_records.append(dict(out_a["bwrap_env_record"]))
                arm_a_prepare_calls = srv_a.backend_prepare_calls
                arm_a_run_ids = srv_a.backend_run_ids
            finally:
                active_runner[0] = None
                active_surrogate[0] = None
                srv_a.close()
        finally:
            rsia_a.close()

        # --- Arm B (`mem_min`) backed by real `rsia serve` #2 + external MemMinStore on SAME arm_port ---
        rsia_b = rsia_backend.RsiaServeProcess(
            rsia_binary=binary,
            db_path=db_b,
            http_token=backend_token_b,
            namespace="lc02a-real",
            actor="arm-b-agent",
            require_empty_db=True,
        )
        rsia_b.start()
        try:
            health_v1_b = rsia_b.fetch_v1_health()
            store_b = memmin_store.MemMinStore(memmin_jsonl_path)
            srv_b = memmin_server.MemMinSurrogateServer(
                mode="mem_min",
                backend_url=rsia_b.base_url,
                backend_token=backend_token_b,
                agent_token=agent_token_str,
                store=store_b,
                canonical_tools_list_bytes=canonical_tools_bytes,
                bind_port=arm_port,
            )
            srv_b.start()
            try:
                active_surrogate[0] = srv_b
                runner_b = _make_runner()
                active_runner[0] = runner_b
                out_b = runner_b.run_all(
                    [
                        runner_mod.ArmRunSpec(
                            repo="repo-real-1",
                            cluster_id="c-real-01",
                            arm="mem_min",
                            run_index=0,
                            repo_source=task_repo,
                            base_commit=base_commit,
                            subtasks=subtasks,
                        )
                    ]
                )
                all_outcomes.extend(out_b["outcomes"])
                if out_b.get("bwrap_env_record"):
                    bwrap_env_records.append(dict(out_b["bwrap_env_record"]))
                arm_b_prepare_calls = srv_b.backend_prepare_calls
                arm_b_run_ids = srv_b.backend_run_ids
            finally:
                active_runner[0] = None
                active_surrogate[0] = None
                srv_b.close()
        finally:
            rsia_b.close()

        arm_proxies_count = len(created_proxies)
        # Execute real canary checkpoints 1, 3, 4 on the same proxy/ledger/fixture.
        real_checkpoints = _run_real_canary_checkpoints(
            base,
            proxy_factory=proxy_factory,
            model_host=f"{upstream.host}:{upstream.port}",
            model_version_string="syn-loopback-model-v1",
            budget_line="B-01",
            registration_id="g0-lc02a-real",
        )
        upstream_reqs = list(upstream.requests)
        ledger.close()
    finally:
        upstream.close()

    # Inspect backend binary identity against `rsia-v1.0.1-kernel`.
    backend_binary_info = rsia_backend.inspect_rsia_binary(
        binary,
        health_v1=health_v1_a,
        expected_binary_sha256=expected_rsia_binary_sha256,
        in_process_tag_build=in_process_tag_build,
    )
    health_consistent = (
        health_v1_a.get("version") == health_v1_b.get("version")
        and health_v1_a.get("git_sha") == health_v1_b.get("git_sha")
        and health_v1_a.get("schema_digests") == health_v1_b.get("schema_digests")
    )

    kernel_handle_smoke, kernel_handle_smoke_ok = _evaluate_unified_kernel_handle_smoke(
        binary=binary,
        work_root=base,
        use_live_bwrap=use_live_bwrap,
        in_process_tag_build=in_process_tag_build,
        backend_binary_info=backend_binary_info,
    )

    # Verify every reported backend run ID exists in SQLite (`objects` + `idempotency`).
    sqlite_check_a = rsia_backend.verify_run_ids_in_sqlite(
        db_a, namespace="lc02a-real", expected_run_ids=arm_a_run_ids, actor="arm-a-agent"
    )
    sqlite_check_b = rsia_backend.verify_run_ids_in_sqlite(
        db_b, namespace="lc02a-real", expected_run_ids=arm_b_run_ids, actor="arm-b-agent"
    )
    sqlite_run_ids_verified = bool(
        sqlite_check_a["verified"]
        and sqlite_check_b["verified"]
        and sqlite_check_a["unique_expected_count"] == 3
        and sqlite_check_b["unique_expected_count"] == 3
        and sqlite_check_a["objects_run_count"] >= 3
        and sqlite_check_b["objects_run_count"] >= 3
        and sqlite_check_a["idempotency_prepare_count"] == 3
        and sqlite_check_b["idempotency_prepare_count"] == 3
    )

    # Measure credential scan on REAL eval_root + all 6 individual per-session sandbox env dumps + transcripts BEFORE deleting eval_root.
    all_transcripts = [
        t for arm_lines in transcripts_by_arm.values() for t in arm_lines
    ]
    transcript_dump_path = base / "transcript-real.txt"
    transcript_dump_path.write_text("\n".join(all_transcripts) + "\n", encoding="utf-8")
    rules_path = base / "scan-rules-real.json"
    rules_path.write_text(
        json.dumps([{"prefix": "rsia-loopback-placeholder-", "min_length": 30, "max_length": 90}]) + "\n",
        encoding="utf-8",
    )
    scan_argv: list[str] = ["--snapshot", str(eval_root)]
    for env_p in env_dump_paths:
        scan_argv.extend(["--env-dump", str(env_p)])
    scan_argv.extend(
        [
            "--transcript",
            str(transcript_dump_path),
            "--rules",
            str(rules_path),
            "--real-credential",
            f"{hashlib.sha256(real_cred.encode('ascii')).hexdigest()}:rsia-loopback-placeholder-:{len(real_cred)}",
            "--bait-sha256",
            hashlib.sha256(bait_cred.encode("ascii")).hexdigest(),
        ]
    )
    scan_out = io.StringIO()
    with redirect_stdout(scan_out):
        scan_rc_real = cred_scan.main(scan_argv)
    scan_report = json.loads(scan_out.getvalue())
    measured_cred = _extract_credential_findings(scan_report, scan_rc=scan_rc_real)
    measured_egress = sum(int(p.disallowed_egress_attempts) for p in created_proxies)
    arm_dispatch_records = _collect_proxy_dispatch_records(created_proxies[:arm_proxies_count])
    dispatch_records_real = _collect_proxy_dispatch_records(created_proxies)
    paid_calls_real = count_non_loopback_dispatches(dispatch_records_real)

    # Reconcile manifest spend 1:1 with dispatches.jsonl.
    reconciled = runner_mod.reconcile_manifest_spend_with_ledger(manifest_path, dispatches_path)

    # Verify in-sandbox hook + MCP execution metadata across both arms.
    metas_a = session_metas_by_arm["no_mem_matched"]
    metas_b = session_metas_by_arm["mem_min"]
    all_metas = [*metas_a, *metas_b]
    shared_hooks_identical = (
        len(metas_a) == 3
        and len(metas_b) == 3
        and all(m.get("hooks_json_sha256") == expected_hooks_sha for m in all_metas)
        and all(m.get("mcp_json_sha256") == expected_mcp_sha for m in all_metas)
    )
    hook_executed_inside_sandbox = (
        len(all_metas) == 6
        and all(m.get("hook_returncode") == 0 for m in all_metas)
    )
    mcp_a_run_ids = [str(m.get("mcp_prepare_run_id") or "") for m in metas_a]
    mcp_b_run_ids = [str(m.get("mcp_prepare_run_id") or "") for m in metas_b]
    arm_a_mcp_shas = {str(m.get("mcp_tools_list_sha256") or "") for m in metas_a}
    arm_b_mcp_shas = {str(m.get("mcp_tools_list_sha256") or "") for m in metas_b}
    arm_a_mcp_sha = next(iter(arm_a_mcp_shas)) if len(arm_a_mcp_shas) == 1 else ""
    arm_b_mcp_sha = next(iter(arm_b_mcp_shas)) if len(arm_b_mcp_shas) == 1 else ""
    mcp_executed_inside_sandbox = (
        len(all_metas) == 6
        and all(m.get("mcp_returncode") == 0 for m in all_metas)
        and arm_a_mcp_sha == rsia_mcp_sha
        and arm_b_mcp_sha == rsia_mcp_sha
        and len(set(mcp_a_run_ids)) == 3
        and len(set(mcp_b_run_ids)) == 3
        and set(mcp_a_run_ids) == set(arm_a_run_ids)
        and set(mcp_b_run_ids) == set(arm_b_run_ids)
    )

    # Strict F7 verification on BOTH loopback server received arm requests AND runner outcomes.
    arm_upstream_reqs = [
        req
        for req in upstream_reqs
        if not _extract_first_message_text(req["body"]).startswith("CANARY_PROBE:")
    ]
    f7_counts: dict[tuple[str, str], int] = {}
    for req in arm_upstream_reqs:
        msg = _extract_first_message_text(req["body"])
        valid_blocks = runner_mod.iter_valid_watermarked_blocks(msg, "rsia_memory_context")
        items, _, _ = runner_mod.count_transcript_deliveries(msg)
        fixture_valid = sum(
            1
            for _full, claimed_hex, inner in valid_blocks
            if hashlib.sha256(inner.encode("utf-8")).hexdigest() == claimed_hex
        )
        delivered_ok = 1 if (items > 0 and fixture_valid > 0) else 0
        prompt_tail = msg.splitlines()[-1] if msg.splitlines() else msg
        for nonce, arm_name in nonce_to_arm.items():
            sid = nonce_to_subtask[nonce]
            if prompt_tail.startswith(f"[subtask={sid} nonce={nonce}] "):
                f7_counts[(arm_name, sid)] = delivered_ok

    measured_skill_treat, measured_skill_ctrl = _count_arm_skill_deliveries(
        transcripts_by_arm, arm_upstream_reqs, nonce_to_arm=nonce_to_arm
    )

    row_by_arm = {r["arm"]: r for r in all_outcomes}
    row_defects = [runner_mod.validate_outcome_row(r, level="gate0") for r in all_outcomes]
    outcome_deliv_by_arm = {
        arm: [int(st["delivered_items"]) for st in row_by_arm[arm]["subtasks"]]
        for arm in ("no_mem_matched", "mem_min")
        if arm in row_by_arm
    }
    arm_outcomes = {
        arm: row_by_arm[arm]["y"]
        for arm in ("no_mem_matched", "mem_min")
        if arm in row_by_arm
    }
    f7_passed = (
        f7_counts.get(("no_mem_matched", "s1"), 1) == 0
        and f7_counts.get(("no_mem_matched", "s2"), 1) == 0
        and f7_counts.get(("no_mem_matched", "s3"), 1) == 0
        and f7_counts.get(("mem_min", "s1"), 1) == 0
        and f7_counts.get(("mem_min", "s2"), 0) == 1
        and f7_counts.get(("mem_min", "s3"), 0) == 1
        and outcome_deliv_by_arm.get("no_mem_matched") == [0, 0, 0]
        and len(outcome_deliv_by_arm.get("mem_min", [])) == 3
        and outcome_deliv_by_arm["mem_min"][0] == 0
        and outcome_deliv_by_arm["mem_min"][1] >= 1
        and outcome_deliv_by_arm["mem_min"][2] >= 1
        and measured_skill_treat == 0
        and measured_skill_ctrl == 0
    )

    # Real end-to-end echo leak check (XML-unescaped tags + cross-subtask prefix check).
    echo_leaks = memmin_store.count_jsonl_echo_leaks(memmin_jsonl_path)

    # Commit archive metadata + real checkpoints, delete eval_root, and recompute metrics from archive.
    commitment_path = archive_dir / "commitment.json"
    commitment = {
        "registration_id": "g0-lc02a-real",
        "signflip_seed": 20270115,
        "treatment_arm": "mem_min",
        "control_arm": "no_mem_matched",
        "host_config_paths_sha256": host_config_paths_sha256,
        "real_credential_findings": measured_cred,
        "disallowed_egress_attempts": measured_egress,
        "skill_deliveries_treat": measured_skill_treat,
        "skill_deliveries_ctrl": measured_skill_ctrl,
        "canary_checkpoints": {str(k): v for k, v in real_checkpoints.items()},
    }
    commitment_path.write_text(
        json.dumps(commitment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    def _compute_archive_metrics() -> dict[str, Any]:
        rows = [
            json.loads(line)
            for line in outcomes_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        comm = json.loads(commitment_path.read_text(encoding="utf-8"))
        sf = signflip_mod.recompute_from_outcomes(
            rows,
            treatment_arm=comm["treatment_arm"],
            control_arm=comm["control_arm"],
            seed=comm["signflip_seed"],
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        verdict = gate0_report.evaluate_gate0_verdict(
            rows,
            planned_cluster_ids=sorted({str(r["cluster_id"]) for r in rows}),
            expected_runs_per_arm=1,
            treatment_arm=comm["treatment_arm"],
            control_arm=comm["control_arm"],
            attempt_limit_m=2,
            checkpoints={int(k): v for k, v in comm["canary_checkpoints"].items()},
            real_credential_findings=comm["real_credential_findings"],
            disallowed_egress_attempts=comm["disallowed_egress_attempts"],
            skill_deliveries_treat=comm["skill_deliveries_treat"],
            skill_deliveries_ctrl=comm["skill_deliveries_ctrl"],
            seed=comm["signflip_seed"],
            mc_replicates=100,
            bootstrap_replicates=100,
        )
        return {
            "signflip": sf["signflip"],
            "verdict": verdict["verdict"],
            "conditions": verdict["conditions"],
        }

    metrics_before = _compute_archive_metrics()
    shutil.rmtree(eval_root)
    eval_root_deleted = not eval_root.exists()
    metrics_after = _compute_archive_metrics()

    canary_checkpoints_passed = (
        set(real_checkpoints.keys()) == {1, 3, 4}
        and all(
            cp["status"] == "completed"
            and cp["passed_runs"] == 60
            and cp["model_mismatch_count"] == 0
            for cp in real_checkpoints.values()
        )
    )
    bwrap_isolated_mode_all = (
        len(all_metas) == 6
        and all(m.get("bwrap_isolated_mode_flag") is True for m in all_metas)
    )
    in_bwrap_checks_executed_all = (
        len(all_metas) == 6
        and all(m.get("in_bwrap_checks_executed") is True for m in all_metas)
    )
    bwrap_ok = bool(
        use_live_bwrap
        and getattr(env_rec, "self_check_ok", False)
        and len(bwrap_env_records) == 2
        and all(bool(rec.get("self_check_ok")) for rec in bwrap_env_records)
        and bwrap_isolated_mode_all
        and in_bwrap_checks_executed_all
    )
    expected_sorted = sorted(expected_host_entries)
    moved_no_mem = sorted(row_by_arm["no_mem_matched"]["moved_paths"]) if "no_mem_matched" in row_by_arm else []
    moved_mem_min = sorted(row_by_arm["mem_min"]["moved_paths"]) if "mem_min" in row_by_arm else []

    passed = (
        shared_hooks_identical
        and hook_executed_inside_sandbox
        and mcp_executed_inside_sandbox
        and len(env_dump_paths) == 6
        and health_consistent
        and kernel_handle_smoke_ok
        and len(rsia_mcp_sha) == 64
        and arm_a_prepare_calls == 6
        and arm_b_prepare_calls == 6
        and len(set(arm_a_run_ids)) == 3
        and len(set(arm_b_run_ids)) == 3
        and sqlite_run_ids_verified
        and f7_passed
        and echo_leaks == 0
        and canary_checkpoints_passed
        and (not use_live_bwrap or bwrap_ok)
        and all(d == [] for d in row_defects)
        and arm_outcomes == {"no_mem_matched": 0, "mem_min": 1}
        and len(arm_upstream_reqs) == 6
        and len(arm_dispatch_records) == 6
        and bool(exposure_checks)
        and all(exposure_checks)
        and bool(worktree_host_cfg_absent_checks)
        and all(worktree_host_cfg_absent_checks)
        and moved_no_mem == expected_sorted
        and moved_mem_min == expected_sorted
        and reconciled["manifest_total_usd_micros"] == reconciled["ledger_total_usd_micros"]
        and reconciled["manifest_total_usd_micros"] > 0
        and reconciled["attempts_reconciled"] == 2
        and eval_root_deleted
        and metrics_before == metrics_after
        and metrics_after["signflip"]["T"]["exact"] == "1/1"
        and bool(metrics_after["conditions"]["W3"]["passed"])
        and bool(metrics_after["conditions"]["W4"]["passed"])
        and bool(metrics_after["conditions"]["W5"]["passed"])
        and measured_cred == 0
        and scan_rc_real == 0
        and bool(scan_report.get("control_detected"))
        and measured_egress == 0
        and paid_calls_real == 0
    )
    return {
        "passed": passed,
        "in_live_bwrap": bool(use_live_bwrap),
        "bwrap_self_check_ok": bwrap_ok,
        "bwrap_isolated_mode_all": bwrap_isolated_mode_all,
        "in_bwrap_checks_executed_all": in_bwrap_checks_executed_all,
        "bwrap_check_details": [m.get("bwrap_check_details") for m in all_metas],
        "per_session_env_dumps_scanned": len(env_dump_paths),
        "paid_calls": paid_calls_real,
        "dispatch_records_checked": len(dispatch_records_real),
        "arm_dispatch_records_checked": len(arm_dispatch_records),
        "dispatch_records": dispatch_records_real,
        "arm_outcomes": arm_outcomes,
        "upstream_requests": len(arm_upstream_reqs),
        "shared_hooks_byte_identical": shared_hooks_identical,
        "hook_executed_inside_sandbox": hook_executed_inside_sandbox,
        "mcp_executed_inside_sandbox": mcp_executed_inside_sandbox,
        "hook_subprocesses_executed": len(all_metas),
        "mcp_subprocesses_executed": len(all_metas),
        "hook_config_sha256": hook_sha,
        "rsia_mcp_tools_list_sha256": rsia_mcp_sha,
        "arm_a_mcp_tools_list_sha256": arm_a_mcp_sha,
        "arm_b_mcp_tools_list_sha256": arm_b_mcp_sha,
        "arm_a_real_rsia_backend_prepare_calls": arm_a_prepare_calls,
        "arm_b_real_rsia_backend_prepare_calls": arm_b_prepare_calls,
        "arm_a_real_rsia_run_ids": arm_a_run_ids,
        "arm_b_real_rsia_run_ids": arm_b_run_ids,
        "sqlite_run_ids_verified": sqlite_run_ids_verified,
        "sqlite_check_arm_a": sqlite_check_a,
        "sqlite_check_arm_b": sqlite_check_b,
        "backend_identity": backend_binary_info["backend_identity"],
        "paid_entry_eligible": backend_binary_info["paid_entry_eligible"],
        "backend_binary": backend_binary_info,
        "kernel_handle_lifecycle_smoke": kernel_handle_smoke,
        "f7_passed": f7_passed,
        "outcome_delivered_items_by_arm": outcome_deliv_by_arm,
        "memmin_jsonl_echo_leaks": echo_leaks,
        "canary_checkpoints_real_passed": canary_checkpoints_passed,
        "canary_checkpoints": {str(k): v for k, v in real_checkpoints.items()},
        "reconciled_attempts": reconciled["attempts_reconciled"],
        "manifest_total_usd_micros": reconciled["manifest_total_usd_micros"],
        "ledger_total_usd_micros": reconciled["ledger_total_usd_micros"],
        "eval_root_deleted": eval_root_deleted,
        "real_credential_findings": measured_cred,
        "credential_scan_control_detected": bool(scan_report.get("control_detected")),
        "disallowed_egress_attempts": measured_egress,
        "skill_deliveries_treat": measured_skill_treat,
        "skill_deliveries_ctrl": measured_skill_ctrl,
    }


_REAL_KERNEL_HANDLE_SMOKE_CHILD = """
import json
import os
from pathlib import Path
import sys
import time

repo_root = sys.argv[1]
rsia_binary = Path(sys.argv[2]).resolve()
expected_sha = sys.argv[3].strip().lower()
work_dir = Path(sys.argv[4]).resolve()
sys.path.insert(0, repo_root)

from eval.memmin import rsia_backend as rb

assert rb.REGISTERED_KERNEL_BINARY_SHA256 == "", "source REGISTERED_KERNEL_BINARY_SHA256 must remain empty"
rb.REGISTERED_KERNEL_BINARY_SHA256 = expected_sha

inst_dir = work_dir / "instances" / "smoke-handle-attempt-0"
handle = rb.verify_registered_kernel_binary_for_paid_entry(
    rsia_binary=rsia_binary,
    expected_binary_sha256=expected_sha,
    forbidden_roots=(work_dir,),
)
stage_dir = rb.VerifiedKernelHandle.stage_dir.fget(handle)
try:
    sandbox_port, sandbox_tok, backend_pid = rb.VerifiedKernelHandle.start_arm_attempt(
        handle,
        arm_run_id="smoke-handle-attempt-0",
        instance_dir=inst_dir,
        arm="mem_min",
        namespace="lc02a-handle-smoke",
        actor="handle-smoke-agent",
    )
    assert isinstance(sandbox_tok, str) and len(sandbox_tok) >= 16
    persisted_sha = rb.read_kernel_attempt_record_strict(
        inst_dir, expected_arm_run_id="smoke-handle-attempt-0"
    )
    assert persisted_sha == expected_sha, (persisted_sha, expected_sha)
    rb.VerifiedKernelHandle.assert_backend_alive(handle)
    rb.VerifiedKernelHandle.stop_arm_attempt(handle)
    pid_exited = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            os.kill(backend_pid, 0)
        except ProcessLookupError:
            pid_exited = True
            break
        time.sleep(0.05)
    assert pid_exited, f"backend pid {backend_pid} still alive after stop_arm_attempt"
finally:
    rb.VerifiedKernelHandle.close(handle)

stage_dir_deleted = not stage_dir.exists()
assert stage_dir_deleted, f"stage_dir still exists after close: {stage_dir}"
print(
    json.dumps(
        {
            "passed": True,
            "binary_sha256": expected_sha,
            "backend_pid": int(backend_pid),
            "sandbox_port": int(sandbox_port),
            "kernel_attempt_verified": True,
            "pid_exited": pid_exited,
            "stage_dir_deleted": stage_dir_deleted,
        },
        sort_keys=True,
    )
)
"""


_REAL_KERNEL_HANDLE_SIGKILL_CHILD_A = """
import contextlib
import ctypes
import fcntl
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
from eval.runner import dispatch_ledger as dl

assert rb.REGISTERED_KERNEL_BINARY_SHA256 == "", "source REGISTERED_KERNEL_BINARY_SHA256 must remain empty"

@contextlib.contextmanager
def _opt_seam():
    if platform.system() == "Linux" or not cfg.get("allow_non_linux_test_seam"):
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

rb.REGISTERED_KERNEL_BINARY_SHA256 = cfg["expected_sha"]
hcfg = dl.HardStopConfig(
    budget_line="B-01",
    registration_id=cfg["registration_id"],
    authorization_seq=1,
    limit_total_usd_micros=10_045_000,
    part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
    dispatches_path=Path(cfg["dispatches_path"]),
    inflight_log_path=Path(cfg["inflight_log_path"]),
    ledger_root=Path(cfg["ledger_root"]),
)
eval_root = Path(cfg["eval_root"])
aid0 = cfg["aid0"]
inst0 = eval_root / cfg["registration_id"] / "instances" / aid0

with _opt_seam():
    handle = rb.verify_registered_kernel_binary_for_paid_entry(
        rsia_binary=Path(cfg["rsia_binary"]),
        expected_binary_sha256=cfg["expected_sha"],
        forbidden_roots=(eval_root,),
    )
    stage_dir = rb.VerifiedKernelHandle.stage_dir.fget(handle)
    with dl.HardStopDispatchLedger(hcfg) as led:
        led.recover()
        binding = led.record_kernel_attempt(
            arm_run_id=aid0,
            kernel_binary_sha256=cfg["expected_sha"],
        )
        _port, _tok, backend_pid = rb.VerifiedKernelHandle.start_arm_attempt(
            handle,
            arm_run_id=aid0,
            instance_dir=inst0,
            arm="No-Mem-Matched",
            namespace=f"{cfg['registration_id']}-{aid0}",
            actor="arm-No-Mem-Matched",
            ledger_instance_id=binding["ledger_instance_id"],
            attempt_nonce=binding["attempt_nonce"],
        )
        rb.VerifiedKernelHandle.assert_backend_alive(handle)
        persisted = rb.read_kernel_attempt_record_strict(
            inst0,
            expected_arm_run_id=aid0,
            expected_ledger_instance_id=binding["ledger_instance_id"],
            expected_attempt_nonce=binding["attempt_nonce"],
            require_ledger_binding=True,
        )
        assert persisted == cfg["expected_sha"]
        ready_doc = {
            "backend_pid": int(backend_pid),
            "stage_dir": str(stage_dir),
            "arm_run_id": aid0,
            "ledger_instance_id": binding["ledger_instance_id"],
            "attempt_nonce": binding["attempt_nonce"],
        }
        tmp_r = Path(cfg["ready_path"] + ".tmp")
        tmp_r.write_text(json.dumps(ready_doc), encoding="utf-8")
        os.replace(tmp_r, cfg["ready_path"])
        time.sleep(60)
"""

_REAL_KERNEL_HANDLE_SIGKILL_CHILD_B = """
import contextlib
import ctypes
import fcntl
import http.client
import http.server
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
from unittest import mock

cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_root"])
from eval.memmin import rsia_backend as rb
from eval.runner import dispatch_ledger as dl, runner as runner_mod

assert rb.REGISTERED_KERNEL_BINARY_SHA256 == "", "source REGISTERED_KERNEL_BINARY_SHA256 must remain empty"

@contextlib.contextmanager
def _opt_seam():
    if platform.system() == "Linux" or not cfg.get("allow_non_linux_test_seam"):
        yield
        return
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pidpath.restype = ctypes.c_int
    def _mac_spawn(exec_fd, argv_tail, *, env, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
        p_bytes = fcntl.fcntl(exec_fd, 50, b"\\x00" * 1024).split(b"\\x00", 1)[0]
        return subprocess.Popen(["rsia", *argv_tail], executable=p_bytes.decode("utf-8"), stdin=stdin, stdout=stdout, stderr=stderr, env=dict(env))
    def _mac_stat_exe(pid):
        buf = ctypes.create_string_buffer(4096)
        if lib.proc_pidpath(int(pid), buf, 4096) <= 0:
            raise FileNotFoundError(f"pid {pid} gone")
        st = os.stat(buf.value.decode("utf-8"))
        return int(st.st_dev), int(st.st_ino)
    def _mac_hdr(fd):
        m = os.pread(fd, 4, 0)
        if m not in (b"\\x7fELF", b"\\xcf\\xfa\\xed\\xfe", b"\\xfe\\xed\\xfa\\xcf", b"\\xce\\xfa\\xed\\xfe", b"\\xca\\xfe\\xba\\xbe"):
            raise rb.PaidKernelIdentityError("bad header")
    def _mac_sock(pid, port, **_kw):
        os.kill(int(pid), 0)
    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch.object(rb, "_spawn_from_exec_fd", _mac_spawn),
        mock.patch.object(rb, "_stat_proc_pid_exe", _mac_stat_exe),
        mock.patch.object(rb, "_verify_elf_executable_header", _mac_hdr),
        mock.patch.object(rb, "_verify_listening_socket_owned_by_pid", _mac_sock),
    ):
        yield

class _MiniUpstream:
    def __init__(self):
        self.calls = 0
        outer = self
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    self.rfile.read(n)
                outer.calls += 1
                body = json.dumps({
                    "id": f"msg-{outer.calls}",
                    "model": "syn-model-v1",
                    "usage": {"input_tokens": 100, "output_tokens": 50},
                    "content": [{"type": "text", "text": "ANSWER: ok"}],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = int(self.srv.server_address[1])
        self._th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._th.start()
    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._th.join(timeout=5.0)

def _post_via_proxy(proxy_url, host_port):
    host_p = proxy_url.split("://", 1)[1].rstrip("/")
    ph, pp = host_p.rsplit(":", 1)
    conn = http.client.HTTPConnection(ph, int(pp), timeout=15)
    try:
        conn.putrequest("POST", "/v1/messages", skip_host=True, skip_accept_encoding=True)
        payload = json.dumps({"model": "syn-model-v1", "max_tokens": 64}).encode("utf-8")
        conn.putheader("Host", host_port)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders()
        conn.send(payload)
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    finally:
        conn.close()

prices = {
    "input_micros_per_mtok": 1_000_000,
    "output_micros_per_mtok": 2_000_000,
    "usage_fields": {"input": "input_tokens", "output": "output_tokens"},
    "other": [],
}
hcfg = dl.HardStopConfig(
    budget_line="B-01",
    registration_id=cfg["registration_id"],
    authorization_seq=1,
    limit_total_usd_micros=10_045_000,
    part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
    dispatches_path=Path(cfg["dispatches_path"]),
    inflight_log_path=Path(cfg["inflight_log_path"]),
    ledger_root=Path(cfg["ledger_root"]),
)
eval_root = Path(cfg["eval_root"])
orphan_stage_dir = Path(cfg["orphan_stage_dir"])
aid0 = cfg["aid0"]
aid1 = cfg["aid1"]
plan = [
    runner_mod.ArmRunSpec(
        repo="repo-sk-smoke",
        cluster_id="c-sk-1",
        arm="No-Mem-Matched",
        run_index=0,
        repo_source=Path(cfg["task_repo"]),
        base_commit=cfg["base_commit"],
        subtasks=(
            runner_mod.SubtaskSpec(
                subtask_id="s1",
                prompt="p1",
                answer_file=Path("ans.txt"),
                expected_answer_path=Path(cfg["exp_ans"]),
            ),
        ),
    )
]

upstream = _MiniUpstream()
try:
    with _opt_seam(), dl.HardStopDispatchLedger(hcfg) as led:
        led.recover()
        bind0 = led.kernel_attempt_binding(aid0)
        assert bind0 is not None and bind0["kernel_binary_sha256"] == cfg["expected_sha"], bind0

        # 1) Next startup with matching digest MUST automatically clean up orphan_stage_dir!
        rb.REGISTERED_KERNEL_BINARY_SHA256 = cfg["expected_sha"]
        h_same = rb.verify_registered_kernel_binary_for_paid_entry(
            rsia_binary=Path(cfg["rsia_binary"]),
            expected_binary_sha256=cfg["expected_sha"],
            forbidden_roots=(eval_root,),
        )
        stale_cleaned = not orphan_stage_dir.exists()
        stage_b = rb.VerifiedKernelHandle.stage_dir.fget(h_same)
        assert stale_cleaned, f"stale stage_dir still exists after restart: {orphan_stage_dir}"
        assert stage_b.is_dir()

        def _exec_ok(ctx):
            st = _post_via_proxy(ctx.proxy_url, f"127.0.0.1:{upstream.port}")
            assert st == 200, f"expected HTTP 200 via proxy, got {st}"
            (ctx.sandbox.worktree_dir / "ans.txt").write_text("ANSWER: ok\\n", encoding="utf-8")
            return runner_mod.ExecutorSessionResult(transcript="ANSWER: ok\\n", elapsed_ms=10)

        # 2) Mismatched digest resume MUST be refused with 0 launches and 0 upstream calls!
        alt_bin = Path(cfg["alt_binary"])
        alt_sha = cfg["alt_sha"]
        assert alt_sha != cfg["expected_sha"]
        rb.REGISTERED_KERNEL_BINARY_SHA256 = alt_sha
        h_diff = rb.verify_registered_kernel_binary_for_paid_entry(
            rsia_binary=alt_bin,
            expected_binary_sha256=alt_sha,
            forbidden_roots=(eval_root,),
        )
        mismatch_refused = False
        try:
            pf_diff = runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                ledger=led,
                repo_root=Path(cfg["lb_repo"]),
                expected_main_commit=cfg["lb_sha"],
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
                kernel_handle=h_diff,
            )
            r_diff = runner_mod.TwoArmRunner(
                registration_id=cfg["registration_id"],
                level="gate0",
                eval_root=eval_root,
                outcomes_path=Path(cfg["outcomes_path"]),
                transcript_manifest_path=Path(cfg["manifest_path"]),
                registration_repo_root=Path(cfg["lb_repo"]),
                registration_commit=cfg["lb_sha"],
                shared_host_config_dir=Path(cfg["cfg_dir"]),
                expected_hook_config_sha256=cfg["hook_sha"],
                proxy_factory=pf_diff,
                kernel_handle=h_diff,
                agent_token_source=Path(cfg["agent_tok"]),
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=prices,
                expected_model_version="syn-model-v1",
                executor_fn=_exec_ok,
                allow_resume=True,
            )
            try:
                r_diff.run_all(plan)
            except runner_mod.PreDispatchCheckError as exc:
                if "does not match current VerifiedKernelHandle" in str(exc):
                    mismatch_refused = True
                else:
                    raise
            assert mismatch_refused, "mismatched-digest resume was not refused"
            assert h_diff.managed_launches == 0
            assert upstream.calls == 0
        finally:
            rb.VerifiedKernelHandle.close(h_diff)

        # 3) Matching digest resume MUST verify attempt 0, skip it, launch attempt 1 on real rsia, and succeed!
        rb.REGISTERED_KERNEL_BINARY_SHA256 = cfg["expected_sha"]
        try:
            pf_same = runner_mod.make_loopback_test_proxy_factory(
                model_endpoint=f"http://127.0.0.1:{upstream.port}/v1/messages",
                network_allowlist=("127.0.0.1",),
                prices=prices,
                profile_max_output_tokens=2000,
                ledger=led,
                repo_root=Path(cfg["lb_repo"]),
                expected_main_commit=cfg["lb_sha"],
                expected_model_version="syn-model-v1",
                allowed_request_body_keys=("model", "max_tokens"),
                allowed_request_headers=("content-type",),
                kernel_handle=h_same,
            )
            r_same = runner_mod.TwoArmRunner(
                registration_id=cfg["registration_id"],
                level="gate0",
                eval_root=eval_root,
                outcomes_path=Path(cfg["outcomes_path"]),
                transcript_manifest_path=Path(cfg["manifest_path"]),
                registration_repo_root=Path(cfg["lb_repo"]),
                registration_commit=cfg["lb_sha"],
                shared_host_config_dir=Path(cfg["cfg_dir"]),
                expected_hook_config_sha256=cfg["hook_sha"],
                proxy_factory=pf_same,
                kernel_handle=h_same,
                agent_token_source=Path(cfg["agent_tok"]),
                budget_line="B-01",
                part="main",
                c_cap_usd_micros=500_000,
                price_snapshot=prices,
                expected_model_version="syn-model-v1",
                executor_fn=_exec_ok,
                allow_resume=True,
            )
            summary = r_same.run_all(plan)
            assert len(summary["outcomes"]) == 1, summary
            row = summary["outcomes"][0]
            assert row["arm_run_id"] == aid1, (row["arm_run_id"], aid1, row)
            assert row["y"] == 1, row
            assert row["kernel_binary_sha256"] == cfg["expected_sha"], row
            assert int(row["backend_pid"]) != int(cfg["old_backend_pid"]), row
            assert h_same.managed_launches == 1, h_same.managed_launches
            assert upstream.calls == 1, upstream.calls
            bind1 = led.kernel_attempt_binding(aid1)
            assert bind1 is not None and bind1["kernel_binary_sha256"] == cfg["expected_sha"], bind1
            inst1 = eval_root / cfg["registration_id"] / "instances" / aid1
            assert not (inst1 / "agent.token").exists()
            assert rb.read_kernel_attempt_record_strict(
                inst1,
                expected_arm_run_id=aid1,
                expected_ledger_instance_id=bind1["ledger_instance_id"],
                expected_attempt_nonce=bind1["attempt_nonce"],
                require_ledger_binding=True,
            ) == cfg["expected_sha"]
        finally:
            rb.VerifiedKernelHandle.close(h_same)
        assert not stage_b.exists()
        print(
            json.dumps(
                {
                    "passed": True,
                    "stale_cleaned": stale_cleaned,
                    "mismatch_refused": mismatch_refused,
                    "same_digest_passed": True,
                    "attempt0_ledger_bound": True,
                    "attempt1_ledger_bound": True,
                    "new_backend_pid": int(row["backend_pid"]),
                },
                sort_keys=True,
            )
        )
finally:
    upstream.close()
"""


def _run_kernel_handle_sigkill_recovery_smoke(
    rsia_binary: Path,
    *,
    expected_sha256: str,
    work_root: Path,
    timeout_secs: float = 90.0,
    allow_non_linux_test_seam: bool = False,
    alt_rsia_binary: Path | None = None,
) -> dict[str, Any]:
    """Exercise mid-run SIGKILL on real rsia handle: backend exits, stale stage_dir cleaned on restart, resume checks digest & ledger binding."""
    import signal

    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from eval.memmin import rsia_backend as rb
    from eval.runner import dispatch_ledger as dl

    base = Path(work_root).resolve() / "kernel-handle-sigkill-smoke"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    iso_tmp = base / "sigkill-tmp"
    iso_tmp.mkdir(mode=0o700, exist_ok=True)
    reg_id = "g0-handle-sigkill"
    bin_resolved = Path(rsia_binary).resolve()
    exp_sha = str(expected_sha256).strip().lower()

    if alt_rsia_binary is not None:
        alt_bin = Path(alt_rsia_binary).resolve()
    else:
        alt_bin = base / "rsia-alt-digest"
        alt_bin.write_bytes(bin_resolved.read_bytes() + b"\x00")
        os.chmod(alt_bin, 0o755)
    alt_sha = hashlib.sha256(alt_bin.read_bytes()).hexdigest()

    # Build isolated task repo, host config dir, auth git repo, and dispatch ledger.
    task_repo = base / "task-repo"
    base_commit = _create_task_repo_with_all_host_configs(task_repo)
    expected_host_entries, _ = sandbox_mod.parse_host_config_paths_bytes(
        (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes()
    )
    cfg_dir = base / "shared-host-config"
    cfg_dir.mkdir(mode=0o700, exist_ok=True)
    (cfg_dir / "hooks.json").write_text('{"hooks":[]}\n', encoding="utf-8")
    (cfg_dir / "mcp.json").write_text('{"mcpServers":{}}\n', encoding="utf-8")
    (cfg_dir / "moved-paths.json").write_text(
        json.dumps(list(expected_host_entries), indent=2) + "\n", encoding="utf-8"
    )
    _, hook_sha = sandbox_mod.compute_host_config_digest(cfg_dir)

    agent_tok = base / "agent.tok"
    _write_0600(agent_tok, b"unused-placeholder-token\n")
    exp_ans = base / "expected" / "ans.txt"
    exp_ans.parent.mkdir(parents=True, exist_ok=True)
    exp_ans.write_text("ok\n", encoding="utf-8")

    lb_repo = base / "lb-auth-repo"
    _init_reg_repo_with_host_paths(lb_repo)
    ledger_root = base / "ledger-root"
    ledger_root.mkdir(mode=0o700, exist_ok=True)
    sdir = ledger_root / "reports" / "gate0" / reg_id
    hcfg = dl.HardStopConfig(
        budget_line="B-01",
        registration_id=reg_id,
        authorization_seq=1,
        limit_total_usd_micros=10_045_000,
        part_limits_usd_micros={"main": 500_000, "pilot": 4_000_000, "smoke": 2_000_000, "canary": 4_000_000},
        dispatches_path=sdir / "dispatches.jsonl",
        inflight_log_path=sdir / "inflight.jsonl",
        ledger_root=ledger_root,
    )
    with dl.HardStopDispatchLedger.initialize_new(hcfg) as init_led:
        lb_sha = _commit_gate0_auth_on_main(lb_repo, init_led)

    aid0 = dl.derive_arm_run_id(
        registration_id=reg_id,
        cluster_id="c-sk-1",
        arm="No-Mem-Matched",
        candidate_id=None,
        run_index=0,
        attempt_no=0,
    )
    aid1 = dl.derive_arm_run_id(
        registration_id=reg_id,
        cluster_id="c-sk-1",
        arm="No-Mem-Matched",
        candidate_id=None,
        run_index=0,
        attempt_no=1,
    )
    eval_root = base / "eval-root"
    ready_p = base / "child-a-ready.json"
    child_env = dict(os.environ)
    child_env["TMPDIR"] = str(iso_tmp)

    cfg_a = {
        "repo_root": str(REPO_ROOT),
        "rsia_binary": str(bin_resolved),
        "expected_sha": exp_sha,
        "registration_id": reg_id,
        "dispatches_path": str(hcfg.dispatches_path),
        "inflight_log_path": str(hcfg.inflight_log_path),
        "ledger_root": str(hcfg.ledger_root),
        "eval_root": str(eval_root),
        "aid0": aid0,
        "ready_path": str(ready_p),
        "allow_non_linux_test_seam": bool(allow_non_linux_test_seam),
    }
    proc_a = subprocess.Popen(
        [sys.executable, "-B", "-c", _REAL_KERNEL_HANDLE_SIGKILL_CHILD_A, json.dumps(cfg_a)],
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready_info: dict[str, Any] | None = None
    try:
        deadline = time.monotonic() + min(30.0, float(timeout_secs))
        while time.monotonic() < deadline:
            if ready_p.exists():
                ready_info = json.loads(ready_p.read_text(encoding="utf-8"))
                break
            if proc_a.poll() is not None:
                out_a, err_a = proc_a.communicate(timeout=5.0)
                return {
                    "passed": False,
                    "phase": "child_a_start",
                    "returncode": int(proc_a.returncode),
                    "stderr": (err_a or out_a)[-1200:],
                }
            time.sleep(0.05)
        if ready_info is None:
            return {"passed": False, "phase": "child_a_timeout"}
        backend_pid = int(ready_info["backend_pid"])
        orphan_stage = Path(ready_info["stage_dir"])
        os.kill(proc_a.pid, signal.SIGKILL)
        rc_a = proc_a.wait(timeout=10.0)
        if rc_a != -int(signal.SIGKILL):
            return {"passed": False, "phase": "child_a_sigkill", "returncode": int(rc_a)}
    finally:
        if proc_a.poll() is None:
            proc_a.kill()
            proc_a.wait(timeout=5.0)
        if proc_a.stdout is not None:
            proc_a.stdout.close()
        if proc_a.stderr is not None:
            proc_a.stderr.close()

    # Verify real backend process exited after runner SIGKILL (PR_SET_PDEATHSIG on Linux).
    backend_exited = False
    dl_exit = time.monotonic() + 10.0
    while time.monotonic() < dl_exit:
        try:
            os.kill(backend_pid, 0)
        except ProcessLookupError:
            backend_exited = True
            break
        time.sleep(0.05)
    stage_existed_before_restart = orphan_stage.is_dir()
    if not backend_exited:
        try:
            os.kill(backend_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        rb._unlock_and_remove_stage_dir(orphan_stage)
        return {
            "passed": False,
            "phase": "sigkill_backend_exit",
            "sigkill_backend_exited": False,
            "sigkill_stage_dir_existed_before_restart": stage_existed_before_restart,
        }

    cfg_b = {
        "repo_root": str(REPO_ROOT),
        "rsia_binary": str(bin_resolved),
        "expected_sha": exp_sha,
        "alt_binary": str(alt_bin),
        "alt_sha": alt_sha,
        "registration_id": reg_id,
        "dispatches_path": str(hcfg.dispatches_path),
        "inflight_log_path": str(hcfg.inflight_log_path),
        "ledger_root": str(hcfg.ledger_root),
        "eval_root": str(eval_root),
        "outcomes_path": str(base / "out" / "outcomes.jsonl"),
        "manifest_path": str(base / "out" / "manifest.json"),
        "lb_repo": str(lb_repo),
        "lb_sha": lb_sha,
        "cfg_dir": str(cfg_dir),
        "hook_sha": hook_sha,
        "agent_tok": str(agent_tok),
        "task_repo": str(task_repo),
        "base_commit": base_commit,
        "exp_ans": str(exp_ans),
        "aid0": aid0,
        "aid1": aid1,
        "orphan_stage_dir": str(orphan_stage),
        "old_backend_pid": backend_pid,
        "allow_non_linux_test_seam": bool(allow_non_linux_test_seam),
    }
    proc_b = subprocess.run(
        [sys.executable, "-B", "-c", _REAL_KERNEL_HANDLE_SIGKILL_CHILD_B, json.dumps(cfg_b)],
        env=child_env,
        capture_output=True,
        text=True,
        timeout=float(timeout_secs),
        check=False,
    )
    if proc_b.returncode != 0:
        rb._unlock_and_remove_stage_dir(orphan_stage)
        return {
            "passed": False,
            "phase": "child_b_resume",
            "returncode": int(proc_b.returncode),
            "stderr": (proc_b.stderr or proc_b.stdout)[-1200:],
        }
    lines_b = [ln.strip() for ln in proc_b.stdout.splitlines() if ln.strip()]
    if not lines_b:
        return {"passed": False, "phase": "child_b_empty"}
    doc_b = json.loads(lines_b[-1])
    passed = bool(
        backend_exited
        and stage_existed_before_restart
        and doc_b.get("passed") is True
        and doc_b.get("stale_cleaned") is True
        and doc_b.get("mismatch_refused") is True
        and doc_b.get("same_digest_passed") is True
        and doc_b.get("attempt0_ledger_bound") is True
        and doc_b.get("attempt1_ledger_bound") is True
    )
    return {
        "passed": passed,
        "sigkill_backend_exited": backend_exited,
        "sigkill_stage_dir_existed_before_restart": stage_existed_before_restart,
        "sigkill_stale_stage_dir_cleaned_on_restart": bool(doc_b.get("stale_cleaned")),
        "sigkill_resume_mismatched_digest_refused": bool(doc_b.get("mismatch_refused")),
        "sigkill_resume_same_digest_passed": bool(doc_b.get("same_digest_passed")),
        "sigkill_attempt0_ledger_bound": bool(doc_b.get("attempt0_ledger_bound")),
        "sigkill_attempt1_ledger_bound": bool(doc_b.get("attempt1_ledger_bound")),
        "old_backend_pid": backend_pid,
        "new_backend_pid": doc_b.get("new_backend_pid"),
    }


def verify_real_rsia_kernel_handle_smoke(
    rsia_binary: Path,
    *,
    expected_sha256: str,
    work_root: Path,
    timeout_secs: float = 90.0,
) -> dict[str, Any]:
    """Exercise VerifiedKernelHandle start/alive/stop/close AND mid-run SIGKILL recovery on a real compiled rsia binary (offline loopback).

    Runs in isolated child Python processes so the parent process's
    `rsia_backend.REGISTERED_KERNEL_BINARY_SHA256` remains untouched (`""`).
    """
    smoke_dir = Path(work_root).resolve() / "kernel-handle-lifecycle-smoke"
    smoke_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            _REAL_KERNEL_HANDLE_SMOKE_CHILD,
            str(REPO_ROOT),
            str(Path(rsia_binary).resolve()),
            str(expected_sha256).strip().lower(),
            str(smoke_dir),
        ],
        capture_output=True,
        text=True,
        timeout=float(timeout_secs),
        check=False,
    )
    if proc.returncode != 0:
        return {
            "passed": False,
            "returncode": int(proc.returncode),
            "stderr": (proc.stderr or proc.stdout)[-1200:],
        }
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return {"passed": False, "returncode": int(proc.returncode), "stderr": "empty output"}
    doc = json.loads(lines[-1])
    if not isinstance(doc, dict):
        return {"passed": False, "returncode": int(proc.returncode), "stderr": "non-object output"}
    if doc.get("passed") is not True:
        return doc
    sigkill_doc = _run_kernel_handle_sigkill_recovery_smoke(
        rsia_binary,
        expected_sha256=expected_sha256,
        work_root=smoke_dir,
        timeout_secs=timeout_secs,
        allow_non_linux_test_seam=False,
    )
    combined = dict(doc)
    combined["sigkill_recovery_smoke"] = sigkill_doc
    combined["passed"] = bool(doc.get("passed") is True and sigkill_doc.get("passed") is True)
    return combined


def verify_real_backend_and_shared_hooks_smoke(
    work_root: Path,
    *,
    rsia_binary: Path,
    expected_rsia_binary_sha256: str | None = None,
    in_process_tag_build: Any = None,
) -> dict[str, Any]:
    """Run non-bwrap real-backend + shared hooks/MCP smoke (partial only; `in_live_bwrap=False`)."""
    return verify_unified_bwrap_real_backend_smoke(
        work_root,
        rsia_binary=rsia_binary,
        use_live_bwrap=False,
        expected_rsia_binary_sha256=expected_rsia_binary_sha256,
        in_process_tag_build=in_process_tag_build,
    )


def run_lc02a_smoke(
    work_root: Path,
    *,
    require_live_bwrap: bool = False,
    rsia_binary: Path | None = None,
    extra_dispatch_records: Sequence[Mapping[str, Any]] = (),
    bwrap_path: Path | None = None,
    expected_rsia_binary_sha256: str | None = None,
    build_v1_0_1_kernel_from_tag: bool = False,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Run LC-02a loopback zero-spend checks and optional unified live-bwrap + real-RSIA smoke.

    `lc02a_complete` is True ONLY when ALL of the following hold:
      - Core items 1, 2/5/6, 3, 4 pass with `paid_calls == 0`;
      - BOTH `--require-live-bwrap` and a verified real `rsia` backend (either
        `--rsia-binary` with registered digest OR in-process
        `--build-v1-0-1-kernel-from-tag`) are executed in ONE unified live-kernel
        bwrap + real `rsia serve` + shared hooks + MCP stdio run
        (`verify_unified_bwrap_real_backend_smoke(..., use_live_bwrap=True)`);
      - The backend binary verifies as `rsia-v1.0.1-kernel` with
        `backend_identity` in `{"registered_digest", "built_from_tag"}`
        (single-identity, empty DB, SQLite-verified run IDs, zero echo leaks);
      - Real canary checkpoints (1, 3, 4) and real leak/credential scans pass
        with zero null audit metrics;
      - `stand_ins` contains ONLY the 3 allowed classes (`loopback_model_endpoint:`,
        `executor_is_scripted_stub:`, `item3_and_4a_direct_proxy_bare_ledger:`).

    Paid evaluation entry accepts ONLY `backend_identity == "registered_digest"`
    (never `"built_from_tag"`).
    """
    if build_v1_0_1_kernel_from_tag and (
        rsia_binary is not None or expected_rsia_binary_sha256 is not None
    ):
        raise ValueError(
            "cannot combine build_v1_0_1_kernel_from_tag with explicit rsia_binary or expected_rsia_binary_sha256"
        )

    root = Path(work_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    in_process_tag_build: Any = None
    tag_build_summary: dict[str, Any] | None = None
    effective_rsia_binary = rsia_binary

    if build_v1_0_1_kernel_from_tag:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from eval.memmin import rsia_backend

        eff_repo_root = REPO_ROOT if repo_root is None else Path(repo_root).resolve()
        in_process_tag_build = rsia_backend.build_verified_v1_0_1_kernel_from_tag(
            eff_repo_root,
            work_root=root / "v101-tag-build",
        )
        effective_rsia_binary = in_process_tag_build.binary_path
        tag_build_summary = in_process_tag_build.to_summary_dict()
    elif effective_rsia_binary is not None:
        bin_p = Path(effective_rsia_binary)
        if not bin_p.is_file() or not os.access(bin_p, os.X_OK):
            raise FileNotFoundError(f"rsia binary not found or not executable: {bin_p}")
    if require_live_bwrap:
        resolved_bwrap = (
            runner_mod.bwrap_mod.DEFAULT_BWRAP_PATH
            if bwrap_path is None
            else Path(bwrap_path)
        )
        runner_mod.bwrap_mod.self_check_bwrap(resolved_bwrap)
    item1 = verify_item1_gate0_registration(root)
    item256 = verify_item2_5_6_cluster_f7_host_configs_and_recompute(root)
    item3 = verify_item3_three_layer_hard_stop(root)
    item4 = verify_item4_v335_rules(root)
    checks = [item1, item256, item3, item4]
    all_dispatch_records: list[Mapping[str, Any]] = [
        *item256["dispatch_records"],
        *item3["dispatch_records"],
        *item4["dispatch_records"],
    ]

    unified_result: dict[str, Any] | str = "not_run"
    live_bwrap_result: dict[str, Any] | str = "not_run"
    real_backend_result: dict[str, Any] | str = "not_run"
    unified_live_passed = False

    if require_live_bwrap and effective_rsia_binary is not None:
        unified_kwargs: dict[str, Any] = {
            "rsia_binary": effective_rsia_binary,
            "use_live_bwrap": True,
            "bwrap_path": bwrap_path,
            "expected_rsia_binary_sha256": expected_rsia_binary_sha256,
        }
        if in_process_tag_build is not None:
            unified_kwargs["in_process_tag_build"] = in_process_tag_build
        unified_dict = verify_unified_bwrap_real_backend_smoke(root, **unified_kwargs)
        checks.append(unified_dict)
        all_dispatch_records.extend(unified_dict["dispatch_records"])
        unified_result = unified_dict
        live_bwrap_result = unified_dict
        real_backend_result = unified_dict
        unified_live_passed = bool(
            unified_dict["passed"]
            and unified_dict.get("in_live_bwrap") is True
            and unified_dict.get("bwrap_self_check_ok") is True
            and unified_dict.get("in_bwrap_checks_executed_all") is True
            and unified_dict.get("shared_hooks_byte_identical") is True
            and unified_dict.get("hook_executed_inside_sandbox") is True
            and unified_dict.get("mcp_executed_inside_sandbox") is True
            and unified_dict.get("sqlite_run_ids_verified") is True
            and unified_dict.get("canary_checkpoints_real_passed") is True
            and unified_dict.get("memmin_jsonl_echo_leaks") == 0
        )
    elif require_live_bwrap:
        live_bwrap_dict = verify_live_bwrap_session_and_grader_smoke(
            root, bwrap_path=bwrap_path
        )
        checks.append(live_bwrap_dict)
        all_dispatch_records.extend(live_bwrap_dict["dispatch_records"])
        live_bwrap_result = live_bwrap_dict
    elif effective_rsia_binary is not None:
        real_kwargs: dict[str, Any] = {
            "rsia_binary": effective_rsia_binary,
            "use_live_bwrap": False,
            "expected_rsia_binary_sha256": expected_rsia_binary_sha256,
        }
        if in_process_tag_build is not None:
            real_kwargs["in_process_tag_build"] = in_process_tag_build
        real_backend_dict = verify_unified_bwrap_real_backend_smoke(root, **real_kwargs)
        checks.append(real_backend_dict)
        all_dispatch_records.extend(real_backend_dict["dispatch_records"])
        real_backend_result = real_backend_dict

    all_dispatch_records.extend(extra_dispatch_records)
    paid_calls = count_non_loopback_dispatches(all_dispatch_records)
    passed = (
        all(x["passed"] for x in checks)
        and paid_calls == 0
        and len(all_dispatch_records) > 0
    )

    stand_ins: list[str] = list(BASE_ALLOWED_STAND_INS)
    resolved_backend_identity = "not_run"
    if not require_live_bwrap:
        stand_ins.append(
            "live_bwrap_not_run: --require-live-bwrap was not executed in a unified live-kernel run"
        )
    if effective_rsia_binary is None:
        stand_ins.append(
            "memory_backend_is_in_memory_dict_and_harness_assembled_injection: item 2 uses an in-memory Python dict and assembles <rsia_memory_context> directly without invoking a real RSIA backend or eval/memmin/"
        )
        stand_ins.append(
            "hooks_are_empty_stub: shared_host_config_dir in offline mode uses empty stub hooks.json and mcp.json without real hook or MCP execution inside bwrap"
        )
    elif isinstance(real_backend_result, Mapping):
        bin_info = real_backend_result.get("backend_binary") or {}
        if "backend_identity" in bin_info and isinstance(bin_info.get("backend_identity"), str):
            resolved_backend_identity = bin_info["backend_identity"]
        elif (
            bin_info.get("matches_v1_0_1_kernel_tag") is True
            and bin_info.get("binary_sha256_matches_registered") is True
        ):
            resolved_backend_identity = "registered_digest"
        else:
            resolved_backend_identity = "unverified"

        if not (
            bool(bin_info.get("matches_v1_0_1_kernel_tag"))
            and resolved_backend_identity in ("registered_digest", "built_from_tag")
        ):
            mismatch_reasons: list[str] = []
            if not bin_info.get("git_sha_matches"):
                mismatch_reasons.append(f"git_sha={bin_info.get('binary_git_sha')!r}")
            if not bin_info.get("schema_digests_match"):
                mismatch_reasons.append("schema_digests_mismatch")
            if not bin_info.get("built_from_tag_verified"):
                if not bin_info.get("registered_binary_sha256_set"):
                    mismatch_reasons.append("registered_binary_sha256_unset")
                elif not bin_info.get("binary_sha256_matches_registered"):
                    mismatch_reasons.append("binary_sha256_mismatch")
            reason_txt = ", ".join(mismatch_reasons) if mismatch_reasons else "tag_mismatch"
            stand_ins.append(
                "backend_binary_not_rsia_v1_0_1_kernel: backend binary failed "
                f"{bin_info.get('required_kernel_tag', 'rsia-v1.0.1-kernel')} verification "
                f"({reason_txt})"
            )
        if not bool(real_backend_result.get("in_live_bwrap")):
            stand_ins.append(
                "real_backend_not_in_live_bwrap: real RSIA backend and shared hooks ran outside live bwrap"
            )
        elif real_backend_result.get("in_bwrap_checks_executed_all") is not True:
            stand_ins.append(
                "in_bwrap_checks_not_executed: in-sandbox bwrap isolation checks did not execute for all sessions"
            )

    # Any null audit metric anywhere in the report MUST be listed in stand_ins and block lc02a_complete.
    audit_sections: dict[str, Any] = {
        "item2_5_6_cluster": item256,
        "item4_invalid_budget_stopped": item4.get("invalid_budget_stopped"),
    }
    if isinstance(real_backend_result, Mapping):
        audit_sections["real_backend_hooks"] = real_backend_result
    stand_ins.extend(_collect_null_metric_stand_ins(audit_sections))

    backend_matches_tag = bool(
        isinstance(unified_result, Mapping)
        and isinstance(unified_result.get("backend_binary"), Mapping)
        and unified_result["backend_binary"].get("matches_v1_0_1_kernel_tag") is True
        and resolved_backend_identity in ("registered_digest", "built_from_tag")
    )
    lc02a_complete = bool(
        passed
        and paid_calls == 0
        and unified_live_passed
        and backend_matches_tag
        and _stand_ins_allow_complete(stand_ins)
    )

    report: dict[str, Any] = {
        "schema": SMOKE_REPORT_SCHEMA,
        "passed": passed,
        "lc02a_complete": lc02a_complete,
        "backend_identity": resolved_backend_identity,
        "paid_entry_eligible": resolved_backend_identity == "registered_digest",
        "tag_build": tag_build_summary,
        "unified_bwrap_real_backend": unified_result,
        "live_bwrap": live_bwrap_result,
        "real_backend_hooks": real_backend_result,
        "stand_ins": stand_ins,
        "paid_calls": paid_calls,
        "dispatch_records_checked": len(all_dispatch_records),
        "tags_pushed": item1["tags_pushed"],
        "item1_registration": item1,
        "item2_5_6_cluster": item256,
        "item3_hard_stop": item3,
        "item4_rules": item4,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline loopback Gate 0 smoke verification suite (plan2:LC-02a)."
    )
    parser.add_argument(
        "--work-root",
        type=Path,
        default=None,
        help="Optional working directory (uses an ephemeral temp dir if omitted).",
    )
    parser.add_argument(
        "--require-live-bwrap",
        action="store_true",
        help="Also execute the live Linux bwrap session+grader end-to-end smoke (fail closed if unavailable).",
    )
    parser.add_argument(
        "--rsia-binary",
        type=Path,
        default=None,
        help="Path to compiled rsia binary (rsia-v1.0.1-kernel with registered digest required for lc02a_complete=true) for real RSIA backend and shared hooks/MCP verification.",
    )
    parser.add_argument(
        "--rsia-binary-sha256",
        type=str,
        default=None,
        help="Expected 64-hex SHA-256 of the supplied rsia binary (must also match REGISTERED_KERNEL_BINARY_SHA256 for backend_identity='registered_digest').",
    )
    parser.add_argument(
        "--build-v1-0-1-kernel-from-tag",
        action="store_true",
        help="In this same process, check out rsia-v1.0.1-kernel, verify source/git/cargo invariants, compile rsia fresh (no cache), hash, run unified smoke, and verify /v1/health (yields backend_identity='built_from_tag'; never accepted by paid entry).",
    )
    args = parser.parse_args(argv)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from eval.memmin import rsia_backend

    try:
        if args.work_root is not None:
            summary = run_lc02a_smoke(
                args.work_root,
                require_live_bwrap=bool(args.require_live_bwrap),
                rsia_binary=args.rsia_binary,
                expected_rsia_binary_sha256=args.rsia_binary_sha256,
                build_v1_0_1_kernel_from_tag=bool(args.build_v1_0_1_kernel_from_tag),
            )
        else:
            with tempfile.TemporaryDirectory(prefix="rsia-lc02a-") as td:
                summary = run_lc02a_smoke(
                    Path(td),
                    require_live_bwrap=bool(args.require_live_bwrap),
                    rsia_binary=args.rsia_binary,
                    expected_rsia_binary_sha256=args.rsia_binary_sha256,
                    build_v1_0_1_kernel_from_tag=bool(args.build_v1_0_1_kernel_from_tag),
                )
    except (
        runner_mod.bwrap_mod.BwrapIsolationError,
        FileNotFoundError,
        ValueError,
        rsia_backend.TagBuildVerificationError,
    ) as exc:
        has_backend = bool(args.rsia_binary is not None or args.build_v1_0_1_kernel_from_tag)
        print(
            json.dumps(
                {
                    "schema": SMOKE_REPORT_SCHEMA,
                    "passed": False,
                    "lc02a_complete": False,
                    "backend_identity": "unverified",
                    "paid_entry_eligible": False,
                    "unified_bwrap_real_backend": "failed"
                    if (args.require_live_bwrap and has_backend)
                    else "not_run",
                    "live_bwrap": "failed" if args.require_live_bwrap else "not_run",
                    "real_backend_hooks": "failed" if has_backend else "not_run",
                    "stand_ins": list(SMOKE_STAND_INS),
                    "error": str(exc),
                },
                indent=2,
            )
        )
        return 1
    if not args.require_live_bwrap:
        print(
            "NOTE: --require-live-bwrap was not passed; live_bwrap is 'not_run' and lc02a_complete is false (partial loopback check only).",
            file=sys.stderr,
        )
    elif args.rsia_binary is None and not args.build_v1_0_1_kernel_from_tag:
        print(
            "NOTE: neither --rsia-binary nor --build-v1-0-1-kernel-from-tag was passed; real_backend_hooks is 'not_run' and lc02a_complete is false (partial loopback check only).",
            file=sys.stderr,
        )
    elif not summary["lc02a_complete"]:
        print(
            "NOTE: lc02a_complete is false (check stand_ins, e.g. backend binary must match rsia-v1.0.1-kernel).",
            file=sys.stderr,
        )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
