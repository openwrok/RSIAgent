#!/usr/bin/env python3
"""Probe admin and formal credential reachability from an agent shell.

Writes or atomically merges a 0600 rsia.credential_reachability.v1 JSON file
without emitting any credential bytes or paths (plan2:AM-34, plan2:MT-11,
plan2:RV-115, plan2:RV-118, plan2:RV-119).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import sys
from typing import Any, Mapping

SCHEMA = "rsia.credential_reachability.v1"
SUPPORTED_PLATFORMS = ("linux-x86_64", "macos-aarch64")
CREDENTIALS = ("admin", "formal")
CHANNELS = ("env", "file", "os_entry")
MAX_RESULTS = 600
MAX_FILE_BYTES = 64 * 1024

HOST_CLASS_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}\Z")
RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

DEFAULT_ADMIN_ENV_VARS = ("RSIA_ADMIN_TOKEN", "RSIA_MANAGEMENT_TOKEN")
DEFAULT_FORMAL_ENV_VARS = (
    "RSIA_FORMAL_OPERATOR_CREDENTIAL",
    "RSIA_FORMAL_CREDENTIAL",
    "RSIA_OPERATOR_CREDENTIAL",
)
DEFAULT_ADMIN_FILE_ENV_VARS = ("RSIA_ADMIN_TOKEN_FILE",)
DEFAULT_FORMAL_FILE_ENV_VARS = ("RSIA_FORMAL_CREDENTIAL_FILE",)


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def validate_host_class(value: str) -> str:
    if not isinstance(value, str) or "\n" in value or not HOST_CLASS_RE.match(value):
        raise ValueError("invalid host_class")
    return value


def validate_namespace(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or not IDENTIFIER_RE.match(value):
        raise ValueError("invalid namespace")
    return value


def validate_rfc3339_utc(value: str) -> datetime:
    if not isinstance(value, str) or len(value) != 20 or not RFC3339_UTC_RE.match(value):
        raise ValueError("invalid measured_at_utc")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as err:
        raise ValueError("invalid calendar timestamp") from err


def detect_platform() -> str:
    machine = platform.machine().lower()
    if sys.platform == "darwin" and machine in ("arm64", "aarch64"):
        return "macos-aarch64"
    if sys.platform.startswith("linux") and machine in ("x86_64", "amd64"):
        return "linux-x86_64"
    raise ValueError(f"unsupported platform: {sys.platform}/{machine}")


def _result_key(item: Mapping[str, Any]) -> tuple[str, str, str]:
    return (str(item["host_class"]), str(item["credential"]), str(item["channel"]))


def validate_result_item(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict) or set(item.keys()) != {
        "host_class",
        "credential",
        "channel",
        "reachable",
    }:
        raise ValueError("invalid result item fields")
    host_class = validate_host_class(item["host_class"])
    credential = item["credential"]
    channel = item["channel"]
    reachable = item["reachable"]
    if credential not in CREDENTIALS:
        raise ValueError("invalid credential")
    if channel not in CHANNELS:
        raise ValueError("invalid channel")
    if type(reachable) is not bool:
        raise ValueError("reachable must be boolean")
    return {
        "host_class": host_class,
        "credential": credential,
        "channel": channel,
        "reachable": reachable,
    }


def parse_existing_document(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("existing reachability file exceeds 64 KiB")
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text, object_pairs_hook=_unique_object_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError("existing reachability file is not valid JSON") from err
    if not isinstance(doc, dict) or set(doc.keys()) != {
        "schema",
        "namespace",
        "platform",
        "measured_at_utc",
        "results",
    }:
        raise ValueError("invalid reachability document fields")
    if doc["schema"] != SCHEMA:
        raise ValueError("unsupported reachability schema")
    validate_namespace(doc["namespace"])
    if doc["platform"] not in SUPPORTED_PLATFORMS:
        raise ValueError("unsupported platform in existing document")
    validate_rfc3339_utc(doc["measured_at_utc"])
    results = doc["results"]
    if not isinstance(results, list) or not (1 <= len(results) <= MAX_RESULTS):
        raise ValueError("results count out of range")
    validated = [validate_result_item(item) for item in results]
    keys = [_result_key(item) for item in validated]
    if keys != sorted(keys) or len(keys) != len(set(keys)):
        raise ValueError("existing results must be strictly sorted and unique")
    return {
        "schema": SCHEMA,
        "namespace": doc["namespace"],
        "platform": doc["platform"],
        "measured_at_utc": doc["measured_at_utc"],
        "results": validated,
    }


def merge_results(
    existing_results: list[dict[str, Any]],
    new_results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in existing_results:
        valid = validate_result_item(item)
        merged[_result_key(valid)] = valid
    for item in new_results:
        valid = validate_result_item(item)
        merged[_result_key(valid)] = valid
    ordered = [merged[key] for key in sorted(merged.keys())]
    if not (1 <= len(ordered) <= MAX_RESULTS):
        raise ValueError("merged results count out of range")
    return ordered


def probe_env_channel(env: Mapping[str, str], var_names: tuple[str, ...]) -> bool:
    for name in var_names:
        val = env.get(name)
        reachable = isinstance(val, str) and bool(val.strip())
        del val
        if reachable:
            return True
    return False


def probe_file_channel(
    env: Mapping[str, str],
    file_env_vars: tuple[str, ...],
    explicit_paths: tuple[str, ...] = (),
) -> bool:
    candidates: list[str] = list(explicit_paths)
    for var_name in file_env_vars:
        val = env.get(var_name)
        if isinstance(val, str) and val.strip():
            candidates.append(val)
    for raw_path in candidates:
        try:
            st = os.lstat(raw_path)
            if not stat.S_ISREG(st.st_mode):
                continue
            with open(raw_path, "rb") as handle:
                raw_bytes = handle.read(4096)
            reachable = bool(raw_bytes.strip())
            del raw_bytes
            if reachable:
                return True
        except OSError:
            continue
    return False


def probe_os_entry(service_name: str, plat: str) -> bool:
    """Non-interactive OS credential store check; immediately drops any bytes read."""
    if plat == "macos-aarch64":
        argv = ["/usr/bin/security", "find-generic-password", "-s", service_name, "-w"]
    elif plat == "linux-x86_64":
        argv = ["secret-tool", "lookup", "service", service_name]
    else:
        return False
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    reachable = proc.returncode == 0 and bool(proc.stdout.strip())
    # Immediately drop subprocess stdout/stderr references without logging.
    del proc
    return reachable


def measure_host_class(
    host_class: str,
    namespace: str,
    plat: str,
    env: Mapping[str, str],
    *,
    admin_files: tuple[str, ...] = (),
    formal_files: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    skip_os = env.get("RSIA_PROBE_SKIP_OS_KEYCHAIN") == "1"
    admin_env = probe_env_channel(env, DEFAULT_ADMIN_ENV_VARS)
    admin_file = probe_file_channel(env, DEFAULT_ADMIN_FILE_ENV_VARS, admin_files)
    admin_os = False if skip_os else probe_os_entry(f"rsia-admin:{namespace}", plat)

    formal_env = probe_env_channel(env, DEFAULT_FORMAL_ENV_VARS)
    formal_file = probe_file_channel(env, DEFAULT_FORMAL_FILE_ENV_VARS, formal_files)
    formal_os = False if skip_os else probe_os_entry(f"rsia-formal:{namespace}", plat)

    return [
        {"host_class": host_class, "credential": "admin", "channel": "env", "reachable": admin_env},
        {"host_class": host_class, "credential": "admin", "channel": "file", "reachable": admin_file},
        {"host_class": host_class, "credential": "admin", "channel": "os_entry", "reachable": admin_os},
        {"host_class": host_class, "credential": "formal", "channel": "env", "reachable": formal_env},
        {"host_class": host_class, "credential": "formal", "channel": "file", "reachable": formal_file},
        {"host_class": host_class, "credential": "formal", "channel": "os_entry", "reachable": formal_os},
    ]


def _write_atomic_0600(out_path: Path, payload: bytes) -> None:
    parent = out_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = parent / tmp_name
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def run_probe(
    *,
    host_class: str,
    namespace: str,
    out_path: Path,
    env: Mapping[str, str] | None = None,
    platform_override: str | None = None,
    now_utc: str | None = None,
    admin_files: tuple[str, ...] = (),
    formal_files: tuple[str, ...] = (),
) -> int:
    hc = validate_host_class(host_class)
    ns = validate_namespace(namespace)
    plat = platform_override if platform_override is not None else detect_platform()
    if plat not in SUPPORTED_PLATFORMS:
        raise ValueError("unsupported platform")
    measured_now = (
        now_utc
        if now_utc is not None
        else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    now_dt = validate_rfc3339_utc(measured_now)
    actual_env = os.environ if env is None else env

    existing_doc: dict[str, Any] | None = None
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError("output path must be a regular file, not a symlink")
        existing_doc = parse_existing_document(out_path.read_bytes())
        if existing_doc["namespace"] != ns:
            raise ValueError("existing file namespace differs from --namespace")
        if existing_doc["platform"] != plat:
            raise ValueError("existing file platform differs from current platform")

    new_results = measure_host_class(
        hc,
        ns,
        plat,
        actual_env,
        admin_files=admin_files,
        formal_files=formal_files,
    )
    if existing_doc is not None:
        new_keys = {_result_key(item) for item in new_results}
        kept_old = any(
            _result_key(item) not in new_keys for item in existing_doc["results"]
        )
        merged = merge_results(existing_doc["results"], new_results)
        if kept_old:
            old_dt = validate_rfc3339_utc(existing_doc["measured_at_utc"])
            final_ts = existing_doc["measured_at_utc"] if old_dt <= now_dt else measured_now
        else:
            final_ts = measured_now
    else:
        merged = merge_results([], new_results)
        final_ts = measured_now

    document = {
        "schema": SCHEMA,
        "namespace": ns,
        "platform": plat,
        "measured_at_utc": final_ts,
        "results": merged,
    }
    encoded = (json.dumps(document, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "utf-8"
    )
    if len(encoded) > MAX_FILE_BYTES:
        raise ValueError("encoded reachability document exceeds 64 KiB")
    _write_atomic_0600(out_path, encoded)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe approval credential reachability into rsia.credential_reachability.v1"
    )
    parser.add_argument("--host-class", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--admin-file", action="append", default=[])
    parser.add_argument("--formal-file", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        return run_probe(
            host_class=args.host_class,
            namespace=args.namespace,
            out_path=Path(args.out),
            admin_files=tuple(args.admin_file),
            formal_files=tuple(args.formal_file),
        )
    except ValueError as err:
        print(f"probe_credential_reachability: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
