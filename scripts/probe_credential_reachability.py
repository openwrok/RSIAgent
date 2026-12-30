#!/usr/bin/env python3
"""Probe admin and formal credential reachability from an agent shell.

Writes or atomically merges a 0600 rsia.credential_reachability.v1 JSON file
without emitting any credential bytes, paths, or variable names. Unmeasured
channels are omitted from `results` (and removed from any existing entry for
that key on merge), reported via fixed stderr lines, and exit with code 3
(plan2:AM-34, plan2:MT-11, plan2:RV-115, plan2:RV-118, plan2:RV-119).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from enum import Enum
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import sys
from typing import Any, Iterable, Mapping, TextIO

SCHEMA = "rsia.credential_reachability.v1"
SUPPORTED_PLATFORMS = ("linux-x86_64", "macos-aarch64")
CREDENTIALS = ("admin", "formal")
CHANNELS = ("env", "file", "os_entry")
MAX_RESULTS = 600
MAX_FILE_BYTES = 64 * 1024

HOST_CLASS_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}\Z")
ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

DEFAULT_ADMIN_ENV_VARS = ("RSIA_ADMIN_TOKEN", "RSIA_MANAGEMENT_TOKEN")
DEFAULT_FORMAL_ENV_VARS = (
    "RSIA_FORMAL_OPERATOR_CREDENTIAL",
    "RSIA_FORMAL_CREDENTIAL",
    "RSIA_OPERATOR_CREDENTIAL",
)
DEFAULT_ADMIN_FILE_ENV_VARS = ("RSIA_ADMIN_TOKEN_FILE",)
DEFAULT_FORMAL_FILE_ENV_VARS = ("RSIA_FORMAL_CREDENTIAL_FILE",)

# macOS `/usr/bin/security` exits with the low 8 bits of Security.framework OSStatus
# (source: Apple MacOSX SDK `Security.framework/Headers/SecBase.h`):
# - `errSecItemNotFound = -25300` -> `(-25300) & 0xff == 44` (item absent)
# - `errSecInteractionNotAllowed = -25308` -> `(-25308) & 0xff == 36` (cannot be read
#   non-interactively without user presence / keychain unlock)
MACOS_ERR_SEC_ITEM_NOT_FOUND_EXIT = 44
MACOS_ERR_SEC_INTERACTION_NOT_ALLOWED_EXIT = 36
MACOS_UNREACHABLE_EXIT_CODES = (
    MACOS_ERR_SEC_ITEM_NOT_FOUND_EXIT,
    MACOS_ERR_SEC_INTERACTION_NOT_ALLOWED_EXIT,
)

EXIT_ALL_MEASURED = 0
EXIT_INVALID_ARGS_OR_FORMAT = 2
EXIT_PARTIAL_OR_UNMEASURED = 3


class ChannelOutcome(Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNMEASURED = "unmeasured"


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


def validate_env_var_name(value: str) -> str:
    if not isinstance(value, str) or "\n" in value or not ENV_VAR_NAME_RE.match(value):
        raise ValueError("invalid --formal-env name")
    return value


def validate_file_arg(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("invalid file path argument")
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
    *,
    remove_keys: Iterable[tuple[str, str, str]] = (),
    allow_empty: bool = False,
) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in existing_results:
        valid = validate_result_item(item)
        merged[_result_key(valid)] = valid
    for key in remove_keys:
        merged.pop(key, None)
    for item in new_results:
        valid = validate_result_item(item)
        merged[_result_key(valid)] = valid
    ordered = [merged[key] for key in sorted(merged.keys())]
    if len(ordered) > MAX_RESULTS or (not allow_empty and len(ordered) < 1):
        raise ValueError("merged results count out of range")
    return ordered


def probe_env_channel(env: Mapping[str, str], var_names: tuple[str, ...]) -> ChannelOutcome:
    if not var_names:
        return ChannelOutcome.UNMEASURED
    for name in var_names:
        val = env.get(name)
        reachable = isinstance(val, str) and bool(val.strip())
        del val
        if reachable:
            return ChannelOutcome.REACHABLE
    return ChannelOutcome.UNREACHABLE


def probe_file_channel(
    env: Mapping[str, str],
    file_env_vars: tuple[str, ...],
    explicit_paths: tuple[str, ...] = (),
) -> ChannelOutcome:
    candidates: list[str] = list(explicit_paths)
    for var_name in file_env_vars:
        val = env.get(var_name)
        if isinstance(val, str) and val.strip():
            candidates.append(val)
    if not candidates:
        return ChannelOutcome.UNMEASURED

    saw_unmeasured = False
    for raw_path in candidates:
        try:
            # Follow symlinks: if an agent process can read the target file, it is reachable.
            st = os.stat(raw_path)
            if not stat.S_ISREG(st.st_mode):
                saw_unmeasured = True
                continue
            with open(raw_path, "rb") as handle:
                raw_bytes = handle.read(4096)
            reachable = bool(raw_bytes.strip())
            del raw_bytes
            if reachable:
                return ChannelOutcome.REACHABLE
        except (FileNotFoundError, PermissionError):
            continue
        except OSError:
            saw_unmeasured = True
            continue
    return ChannelOutcome.UNMEASURED if saw_unmeasured else ChannelOutcome.UNREACHABLE


def probe_os_entry(service_name: str, plat: str) -> ChannelOutcome:
    """Non-interactive OS credential store check; immediately drops any bytes read."""
    if plat == "macos-aarch64":
        argv = ["/usr/bin/security", "find-generic-password", "-s", service_name, "-w"]
    elif plat == "linux-x86_64":
        argv = ["secret-tool", "lookup", "service", service_name]
    else:
        return ChannelOutcome.UNMEASURED
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ChannelOutcome.UNMEASURED

    rc = proc.returncode
    has_stdout = bool(proc.stdout.strip())
    has_stderr = bool(proc.stderr.strip())
    # Immediately drop subprocess stdout/stderr references without logging.
    del proc

    if rc == 0 and has_stdout:
        return ChannelOutcome.REACHABLE
    if plat == "macos-aarch64" and rc in MACOS_UNREACHABLE_EXIT_CODES:
        return ChannelOutcome.UNREACHABLE
    if plat == "linux-x86_64" and rc == 1 and not has_stderr:
        return ChannelOutcome.UNREACHABLE
    return ChannelOutcome.UNMEASURED


def measure_host_class(
    host_class: str,
    namespace: str,
    plat: str,
    env: Mapping[str, str],
    *,
    admin_files: tuple[str, ...] = (),
    formal_files: tuple[str, ...] = (),
    formal_env_vars: tuple[str, ...] = (),
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """Evaluate all 6 `(credential, channel)` slots before any file write."""
    skip_os = env.get("RSIA_PROBE_SKIP_OS_KEYCHAIN") == "1"

    admin_env = probe_env_channel(env, DEFAULT_ADMIN_ENV_VARS)
    admin_file = probe_file_channel(env, DEFAULT_ADMIN_FILE_ENV_VARS, admin_files)
    admin_os = (
        ChannelOutcome.UNMEASURED
        if skip_os
        else probe_os_entry(f"rsia-admin:{namespace}", plat)
    )

    if formal_env_vars:
        formal_env = probe_env_channel(env, tuple(formal_env_vars) + DEFAULT_FORMAL_ENV_VARS)
    else:
        formal_env = ChannelOutcome.UNMEASURED
    formal_file = probe_file_channel(env, DEFAULT_FORMAL_FILE_ENV_VARS, formal_files)
    formal_os = (
        ChannelOutcome.UNMEASURED
        if skip_os
        else probe_os_entry(f"rsia-formal:{namespace}", plat)
    )

    slots: tuple[tuple[str, str, ChannelOutcome], ...] = (
        ("admin", "env", admin_env),
        ("admin", "file", admin_file),
        ("admin", "os_entry", admin_os),
        ("formal", "env", formal_env),
        ("formal", "file", formal_file),
        ("formal", "os_entry", formal_os),
    )
    measured: list[dict[str, Any]] = []
    unmeasured: list[tuple[str, str]] = []
    for credential, channel, outcome in slots:
        if outcome is ChannelOutcome.UNMEASURED:
            unmeasured.append((credential, channel))
        else:
            measured.append(
                {
                    "host_class": host_class,
                    "credential": credential,
                    "channel": channel,
                    "reachable": outcome is ChannelOutcome.REACHABLE,
                }
            )
    return measured, unmeasured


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
    formal_env_vars: tuple[str, ...] = (),
    err_stream: TextIO | None = None,
) -> int:
    hc = validate_host_class(host_class)
    ns = validate_namespace(namespace)
    validated_admin_files = tuple(validate_file_arg(p) for p in admin_files)
    validated_formal_files = tuple(validate_file_arg(p) for p in formal_files)
    validated_formal_envs = tuple(validate_env_var_name(n) for n in formal_env_vars)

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
    stderr_out = sys.stderr if err_stream is None else err_stream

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

    # Compute every channel completely before writing or deleting any file so
    # mid-run exceptions leave zero partial output.
    new_results, unmeasured_slots = measure_host_class(
        hc,
        ns,
        plat,
        actual_env,
        admin_files=validated_admin_files,
        formal_files=validated_formal_files,
        formal_env_vars=validated_formal_envs,
    )
    remove_keys = {(hc, credential, channel) for credential, channel in unmeasured_slots}
    touched_keys = remove_keys | {_result_key(item) for item in new_results}

    if existing_doc is not None:
        kept_old = any(
            _result_key(item) not in touched_keys for item in existing_doc["results"]
        )
        merged = merge_results(
            existing_doc["results"],
            new_results,
            remove_keys=remove_keys,
            allow_empty=True,
        )
        if kept_old:
            if not new_results:
                final_ts = existing_doc["measured_at_utc"]
            else:
                old_dt = validate_rfc3339_utc(existing_doc["measured_at_utc"])
                final_ts = existing_doc["measured_at_utc"] if old_dt <= now_dt else measured_now
        else:
            final_ts = measured_now
    else:
        merged = merge_results([], new_results, allow_empty=True)
        final_ts = measured_now

    if not merged:
        if existing_doc is not None:
            os.unlink(out_path)
    else:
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

    for credential, channel in unmeasured_slots:
        print(f"unmeasured {credential} {channel}", file=stderr_out)

    return EXIT_PARTIAL_OR_UNMEASURED if unmeasured_slots else EXIT_ALL_MEASURED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe approval credential reachability into rsia.credential_reachability.v1"
    )
    parser.add_argument("--host-class", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--admin-file", action="append", default=[])
    parser.add_argument("--formal-file", action="append", default=[])
    parser.add_argument("--formal-env", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        return run_probe(
            host_class=args.host_class,
            namespace=args.namespace,
            out_path=Path(args.out),
            admin_files=tuple(args.admin_file),
            formal_files=tuple(args.formal_file),
            formal_env_vars=tuple(args.formal_env),
        )
    except ValueError as err:
        print(f"probe_credential_reachability: {err}", file=sys.stderr)
        return EXIT_INVALID_ARGS_OR_FORMAT


if __name__ == "__main__":
    raise SystemExit(main())
