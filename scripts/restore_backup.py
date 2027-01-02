#!/usr/bin/env python3
"""Offline, anchored restore. Unknown schemas or stale accounting remain isolated."""
from __future__ import annotations
import argparse
import ctypes
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import uuid

BACKUP_SCHEMA = "rsia.backup.v3"
BACKUP_SCHEMA_V2 = "rsia.backup.v2"
V2_MAX_MIGRATION = 8
DELTA_SCHEMA = "rsia.revoke_delta.v1"
KNOWN_MIGRATIONS = [1, 2, 4, 5, 6, 7, 8, 9, 10]
# A backup may stop at a strict prefix of KNOWN_MIGRATIONS only once it holds the
# root budget ledger: protected_facts compares the root_budget% tables 0005 creates.
ROOT_BUDGET_MIGRATION = 5
MIGRATIONS_RECORD_SCHEMA = "rsia.restore_migrations.v1"
# Built-in SQLite database header field (`PRAGMA user_version`, bytes 60..64)
# set inside the staging database before publication and cleared atomically in
# the final post-scrub verification transaction of `rsia restore-scrub`.
RESTORE_SCRUB_PENDING_USER_VERSION = 1
DEFAULT_SCRUB_TIMEOUT_SECS = 1800.0

class IsolationError(Exception):
    pass

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IsolationError("duplicate JSON object key")
        result[key] = value
    return result

def reject_nonstandard_number(value):
    raise IsolationError(f"non-finite JSON number: {value}")

def finite_json(value):
    if isinstance(value,float) and not math.isfinite(value):
        raise IsolationError("non-finite JSON number")
    if isinstance(value,dict):
        for item in value.values(): finite_json(item)
    elif isinstance(value,list):
        for item in value: finite_json(item)
    return value

def read_json(raw):
    return finite_json(json.loads(raw, object_pairs_hook=unique_object,
        parse_constant=reject_nonstandard_number))

def host_decimal_parts(token):
    # Match reviewed_decimal's order without Decimal's host exponent range:
    # grammar, i64 exponent, checked fraction subtraction, zero, trailing zeros.
    parsed=re.fullmatch(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?)([0-9]+))?",token)
    if parsed is None: raise IsolationError("invalid current host raw JSON")
    negative,whole,fraction,exponent_sign,exponent_digits=parsed.groups()
    digits=(exponent_digits or "0").lstrip("0") or "0"
    limit="9223372036854775808" if exponent_sign=="-" else "9223372036854775807"
    if len(digits)>len(limit) or (len(digits)==len(limit) and digits>limit):
        raise IsolationError("invalid current host raw JSON")
    # Only at most 19 significant exponent digits reach int(), even if the
    # original legal exponent has many leading zeros.
    exponent=int(digits)*(-1 if exponent_sign=="-" else 1)
    fraction=fraction or ""
    exponent-=len(fraction)
    if not -(1<<63)<=exponent<=(1<<63)-1:
        raise IsolationError("invalid current host raw JSON")
    coefficient=(whole+fraction).lstrip("0")
    if not coefficient: return (False,"0",0)
    trimmed=coefficient.rstrip("0")
    exponent+=len(coefficient)-len(trimmed)
    if not -(1<<63)<=exponent<=(1<<63)-1:
        raise IsolationError("invalid current host raw JSON")
    return (negative=="-",trimmed,exponent)

HOST_POW10=tuple(float(10**exponent) for exponent in range(309))

def read_host_json_tokens(raw):
    """Bounded raw numeric/key gate, also applied to embedded source UTF-8."""
    if not isinstance(raw,str) or len(raw.encode("utf-8"))>262144:
        raise IsolationError("invalid current host raw JSON")
    def decimal_token(token):
        try:
            exact=host_decimal_parts(token)
            # The validated original digits follow serde_json's default
            # u64 accumulator, then binary64 cast and decimal scaling. Keeping
            # fractional trailing zeros here matters before the precision gate.
            mantissa,_,explicit_digits=token.removeprefix("-").lower().partition("e")
            whole,_,fraction=mantissa.partition(".")
            significand=0;exponent=0
            for offset,character in enumerate(whole):
                updated=significand*10+ord(character)-ord("0")
                if updated>(1<<64)-1:
                    exponent=len(whole)-offset
                    break
                significand=updated
            for character in fraction:
                updated=significand*10+ord(character)-ord("0")
                if updated>(1<<64)-1: break
                significand=updated;exponent-=1
            explicit=0;exponent_overflow=False
            negative_exponent=explicit_digits.startswith("-")
            for character in explicit_digits.lstrip("+-"):
                explicit=explicit*10+ord(character)-ord("0")
                if explicit>(1<<31)-1:
                    exponent_overflow=True
                    break
            if exponent_overflow:
                if significand and not negative_exponent:
                    raise IsolationError("invalid current host raw JSON")
                rounded=0.0
            else:
                exponent=max(-(1<<31),min((1<<31)-1,
                    exponent+(-explicit if negative_exponent else explicit)))
                rounded=float(significand)
                while True:
                    if -308<=exponent<=308:
                        rounded=rounded*HOST_POW10[exponent] if exponent>=0 else rounded/HOST_POW10[-exponent]
                        break
                    if rounded==0.0: break
                    if exponent>=0:
                        raise IsolationError("invalid current host raw JSON")
                    rounded/=HOST_POW10[308];exponent+=308
            if token.startswith("-"): rounded=-rounded
            if not math.isfinite(rounded) or host_decimal_parts(host_json_wire(rounded))!=exact:
                raise IsolationError("invalid current host raw JSON")
            return rounded
        except (InvalidOperation,ValueError,OverflowError) as error:
            raise IsolationError("invalid current host raw JSON") from error
    def integer_token(token):
        # serde_json keeps i64/u64, but negative zero and integer overflow
        # become Float. The same exact decimal roundtrip gate still applies.
        digits=token.removeprefix("-")
        limit="9223372036854775808" if token.startswith("-") else "18446744073709551615"
        bounded=len(digits)<len(limit) or (len(digits)==len(limit) and digits<=limit)
        return int(token) if bounded and token!="-0" else decimal_token(token)
    try:
        value=json.loads(raw,object_pairs_hook=unique_object,parse_float=decimal_token,
            parse_int=integer_token,parse_constant=reject_nonstandard_number)
    except (ValueError,RecursionError) as error:
        raise IsolationError("invalid current host raw JSON") from error
    nodes=0
    stack=[(value,0)]
    while stack:
        item,depth=stack.pop()
        nodes+=1
        if nodes>32768:
            raise IsolationError("invalid current host raw JSON")
        if isinstance(item,(dict,list)):
            if depth>=256:
                raise IsolationError("invalid current host raw JSON")
            children=item.values() if isinstance(item,dict) else item
            stack.extend((part,depth+1) for part in children)
    # Precision and resource checks above see the actual tokens before the
    # ordinary protected-facts representation receives any binary floats.
    return value

HOST_SOURCE_FIELDS=("schema_version","source_kind","source_schema","extractor_version","original_utf8")
HOST_DECLARATION_FIELDS=("name","value_type","enum_values","default")
HOST_ITEM_FIELDS=("name","coverage","mapped_field","consumer","reason","renamed_from","test_ref","capability","value_type","enum_values","default")
HOST_MANIFEST_FIELDS=("schema_version","host","host_version","adapter_version","source_kind","source_schema","extractor_version","source_envelope_digest","source_digest","items","retired")
HOST_DIFF_FIELDS=("added","removed","renamed","type_changed","enum_changed","default_changed","mapping_changed","legacy_untyped")

def host_json_wire(value):
    # serde_json's finite number spelling for the registered typed wire. This
    # does not replace any legacy canonicalization or protected-facts algorithm.
    if isinstance(value,float):
        if not math.isfinite(value): raise IsolationError("non-finite current host number")
        spelling=repr(value)
        if "e" in spelling:
            mantissa,exponent=spelling.split("e")
            exponent=int(exponent)
            if -5<=exponent<16:
                spelling=format(Decimal(spelling),"f")
                if "." not in spelling: spelling+=".0"
            else: spelling=mantissa.removesuffix(".0")+"e"+format(exponent,"+d")
        return spelling
    if isinstance(value,dict):
        return "{"+",".join(json.dumps(k,ensure_ascii=False)+":"+host_json_wire(v) for k,v in value.items())+"}"
    if isinstance(value,list): return "["+",".join(map(host_json_wire,value))+"]"
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)

def host_digest(value):
    return hashlib.sha256(host_json_wire(value).encode("utf-8")).hexdigest()

def host_ordered(value,fields):
    exact_object(value,fields,"current host DTO")
    return {key:value[key] for key in fields}

def host_number_comparison(value):
    # ReviewedDecimal's coefficient/exponent form, without Decimal.normalize's
    # context-dependent rounding. This is value/budget data, never digest wire.
    sign,digits,exponent=Decimal(host_json_wire(value)).as_tuple()
    coefficient="".join(map(str,digits)).lstrip("0")
    if not coefficient: return "0"
    trimmed=coefficient.rstrip("0")
    exponent+=len(coefficient)-len(trimmed)
    return ("-" if sign else "")+trimmed+("e"+str(exponent) if exponent else "")

def host_default_size(value):
    size=0;pending=[value]
    while pending:
        part=pending.pop()
        if isinstance(part,dict):
            size+=2+max(0,len(part)-1)
            size+=sum(len(json.dumps(key,ensure_ascii=False).encode("utf-8"))+1 for key in part)
            pending.extend(part.values())
        elif isinstance(part,list):
            size+=2+max(0,len(part)-1);pending.extend(part)
        elif type(part) in (int,float): size+=len(host_number_comparison(part))
        else: size+=len(json.dumps(part,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8"))
        if size>4096: raise IsolationError("invalid current host default size")
    return size

def host_same_value(left,right):
    # Mirrors ReviewedSemanticValueV1, rather than bool/int Python equality or
    # serde Number's integer/float variant equality. Object order is irrelevant.
    pending=[(left,right)]
    while pending:
        a,b=pending.pop()
        if type(a) in (int,float) and type(b) in (int,float):
            if host_number_comparison(a)!=host_number_comparison(b): return False
        elif type(a) is not type(b): return False
        elif isinstance(a,dict):
            if set(a)!=set(b): return False
            pending.extend((a[key],b[key]) for key in a)
        elif isinstance(a,list):
            if len(a)!=len(b): return False
            pending.extend(zip(a,b))
        elif a!=b: return False
    return True

def host_default(value,kind,choices):
    if not isinstance(value,dict) or value.get("kind") not in ("none","unknown","value"):
        raise IsolationError("invalid current host default")
    tag=value["kind"]
    exact_object(value,("kind","value") if tag=="value" else ("kind",),"current host default")
    if tag!="value": return {"kind":tag}
    raw=value["value"]
    valid={"bool":lambda:type(raw) is bool,"integer":lambda:type(raw) is int and -(1<<63)<=raw<=(1<<64)-1,
        "string":lambda:isinstance(raw,str),"enum":lambda:isinstance(raw,str) and raw in choices,
        "string_list":lambda:isinstance(raw,list) and all(isinstance(x,str) for x in raw),
        "object":lambda:isinstance(raw,dict),"opaque":lambda:False}
    if kind not in valid or not valid[kind](): raise IsolationError("invalid current host default type")
    host_default_size(raw)
    def sorted_value(v):
        if isinstance(v,dict): return {k:sorted_value(v[k]) for k in sorted(v)}
        if isinstance(v,list): return [sorted_value(x) for x in v]
        return v
    return {"kind":tag,"value":sorted_value(raw)}

def host_identifier(value):
    if not isinstance(value,str) or not 1<=len(value)<=128 or any(not(c.isascii() and (c.isalnum() or c in "-_.:")) for c in value):
        raise IsolationError("invalid current host identifier")

HOST_RUST_WHITE_SPACE="\u0009\u000a\u000b\u000c\u000d\u0020\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"

def host_nonempty_text(value):
    # Rust trim uses Unicode White_Space, excluding Python's C0 separators.
    if not isinstance(value,str) or not any(character not in HOST_RUST_WHITE_SPACE for character in value):
        raise IsolationError("invalid current host text")

def host_text(value,limit):
    host_nonempty_text(value)
    if len(value.encode("utf-8"))>limit or "\u0000" in value:
        raise IsolationError("invalid current host text")

def host_declaration(raw):
    declaration=host_ordered(raw,HOST_DECLARATION_FIELDS)
    host_identifier(declaration["name"])
    ty=declaration["value_type"];choices=declaration["enum_values"]
    if ty not in ("bool","integer","string","enum","string_list","object","opaque") or not isinstance(choices,list) or not all(isinstance(x,str) for x in choices):
        raise IsolationError("invalid current host declarations")
    if (ty=="enum" and (not choices or choices!=sorted(set(choices)))) or (ty!="enum" and choices):
        raise IsolationError("invalid current host enum")
    declaration["default"]=host_default(declaration["default"],ty,choices)
    return declaration

def validate_current_host_content(value,namespace,kind,identity):
    host_ordered(value,("id","schema_version","manifest","manifest_digest","source","extracted","extracted_typed","predecessor_surface_id","upgrade_diff"))
    host_identifier(namespace);host_identifier(value["id"])
    if kind!="artifact" or value["id"]!=identity or value["schema_version"]!="rsia.host_surface_record.v2":
        raise IsolationError("current host physical identity differs")
    previous=value["predecessor_surface_id"]
    if previous is not None:
        host_identifier(previous)
        if previous==identity: raise IsolationError("current host predecessor is itself")
    source=host_ordered(value["source"],HOST_SOURCE_FIELDS)
    if tuple(source[k] for k in HOST_SOURCE_FIELDS[:-1])!=("rsia.host_source_envelope.v1","reviewed_fixture","rsia.host_reviewed_declarations.v1","rsia.host_reviewed_declarations.extractor.v1"):
        raise IsolationError("invalid current host source envelope")
    original=read_host_json_tokens(source["original_utf8"])
    host_ordered(original,("schema_version","host","host_version","declarations"))
    host_identifier(original["host"]);host_text(original["host_version"],128)
    if original["schema_version"]!=source["source_schema"] or not isinstance(original["declarations"],list) or not original["declarations"]:
        raise IsolationError("invalid current host declarations")
    declarations=[];names=[]
    for raw in original["declarations"]:
        declaration=host_declaration(raw);name=declaration["name"]
        if name in names:
            raise IsolationError("invalid current host declarations")
        names.append(name);declarations.append(declaration)
    if not isinstance(value["extracted_typed"],list): raise IsolationError("invalid current host typed extraction")
    typed=[host_declaration(raw) for raw in value["extracted_typed"]]
    if not host_same_value(value["extracted"],names) or not host_same_value(typed,declarations):
        raise IsolationError("current host extraction differs from original")
    manifest=host_ordered(value["manifest"],HOST_MANIFEST_FIELDS)
    if (manifest["schema_version"]!="rsia.host_surface.v2" or manifest["host"]!=original["host"] or manifest["host_version"]!=original["host_version"]
        or any(manifest[k]!=source[k] for k in ("source_kind","source_schema","extractor_version"))
        or manifest["source_envelope_digest"]!=host_digest(source)
        or manifest["source_digest"]!=hashlib.sha256(source["original_utf8"].encode("utf-8")).hexdigest()):
        raise IsolationError("current host source identity differs")
    host_text(manifest["adapter_version"],128)
    if not isinstance(manifest["items"],list) or len(manifest["items"])!=len(declarations): raise IsolationError("current host item coverage differs")
    consumers={**{f"skill.{x}":"compiler" for x in ("content","applicability","counterexample","required_capabilities","dependencies")},
        **{f"improver.{x}":"worker" for x in ("instruction","max_candidates","max_rounds")},
        **{f"improver.exploration_policy.{x}":"exploration.decide_elastic" for x in ("significant_gain_micros","stagnation_abs_gain_micros","stagnation_window","max_focus_actions","fairness_wait_rounds")},
        "host.model":"runner","host.tools":"runner"}
    mapped=set();items=[]
    for raw,declaration in zip(manifest["items"],declarations):
        item=host_ordered(raw,HOST_ITEM_FIELDS);host_text(item["reason"],512)
        if any(item[k] is not None and not isinstance(item[k],str) for k in ("mapped_field","consumer","renamed_from","test_ref","capability")):
            raise IsolationError("invalid current host optional field")
        item_declaration=host_declaration({key:item[key] for key in HOST_DECLARATION_FIELDS})
        item["default"]=item_declaration["default"]
        if not host_same_value(item_declaration,declaration): raise IsolationError("current host typed item differs")
        if item["renamed_from"] is not None:host_identifier(item["renamed_from"])
        if item["coverage"]=="supported":
            field=item["mapped_field"]
            if field not in consumers or field in mapped or item["consumer"]!=consumers[field] or item["value_type"]=="opaque" or item["default"]["kind"]=="unknown":
                raise IsolationError("invalid current host supported mapping")
            host_nonempty_text(item["test_ref"]);host_identifier(item["capability"]);mapped.add(field)
        elif item["coverage"] not in ("runtime_owned","unsupported") or item["mapped_field"] is not None:
            raise IsolationError("invalid current host classification")
        items.append(item)
    if not isinstance(manifest["retired"],list): raise IsolationError("invalid current host retired declarations")
    retired=[];retired_names=set()
    for raw in manifest["retired"]:
        item=host_ordered(raw,("name","reason"));host_identifier(item["name"]);host_text(item["reason"],512)
        if item["name"] in names or item["name"] in retired_names:raise IsolationError("invalid current host retired declaration")
        retired.append(item);retired_names.add(item["name"])
    manifest["items"]=items;manifest["retired"]=retired
    if value["manifest_digest"]!=host_digest(manifest):raise IsolationError("current host manifest digest differs")
    diff=host_ordered(value["upgrade_diff"],HOST_DIFF_FIELDS)
    for key,values in diff.items():
        if not isinstance(values,list):raise IsolationError("invalid current host upgrade diff")
        if key=="renamed":
            for entry in values:
                host_ordered(entry,("from","to"));host_identifier(entry["from"]);host_identifier(entry["to"])
        else:
            for entry in values:host_identifier(entry)
    if previous is None and (retired or any(item["renamed_from"] is not None for item in items)
        or diff!={key:sorted(names) if key=="added" else [] for key in HOST_DIFF_FIELDS}):
        raise IsolationError("current host upgrade diff differs")

def read_current_host_raw(raw,namespace,kind,identity):
    try:
        value=read_host_json_tokens(raw)
        validate_current_host_content(value,namespace,kind,identity)
        return value
    except (IsolationError,ValueError,TypeError,KeyError,RecursionError,OverflowError) as error:
        raise IsolationError("invalid current host raw JSON") from error

def exact_object(value,keys,name):
    if not isinstance(value,dict) or set(value)!=set(keys):
        raise IsolationError(f"invalid {name} fields")

def exact_int(value,name,minimum=0):
    if type(value) is not int or value<minimum:
        raise IsolationError(f"invalid {name}")
    return value

def exact_string(value,name,allow_empty=False):
    if not isinstance(value,str) or (not allow_empty and not value):
        raise IsolationError(f"invalid {name}")
    return value

def exact_hex(value,length,name):
    exact_string(value,name)
    if len(value)!=length or any(c not in "0123456789abcdef" for c in value):
        raise IsolationError(f"invalid {name}")
    return value

def verify_file_entry(entry,name):
    exact_object(entry,("path","sha256","bytes"),name)
    exact_string(entry["path"],f"{name} path")
    exact_hex(entry["sha256"],64,f"{name} sha256")
    exact_int(entry["bytes"],f"{name} bytes")

def verify_migration_entry(entry):
    exact_object(entry,("version","description","checksum_hex","success"),"migration")
    exact_int(entry["version"],"migration version",1)
    exact_string(entry["description"],"migration description")
    exact_hex(entry["checksum_hex"],96,"migration checksum")
    if entry["success"] is not True:
        raise IsolationError("migration is not successful")

def verify_watermark_entry(entry):
    exact_object(entry,("namespace","seq","digest"),"watermark")
    exact_string(entry["namespace"],"watermark namespace")
    exact_int(entry["seq"],"watermark seq")
    exact_hex(entry["digest"],64,"watermark digest")

def verify_delta_event(event):
    exact_object(event,("seq","previous_digest","digest","source_kind","source_id",
        "tombstone_digest","reason","created_at"),"delta event")
    exact_int(event["seq"],"delta event seq",1)
    exact_hex(event["previous_digest"],64,"delta previous digest")
    exact_hex(event["digest"],64,"delta digest")
    if event["source_kind"] not in ("run","artifact","memory_record"): raise IsolationError("unsupported delta source kind")
    exact_string(event["source_id"],"delta source id")
    exact_hex(event["tombstone_digest"],64,"tombstone digest")
    exact_string(event["reason"],"delta reason")
    exact_int(event["created_at"],"delta created_at")

def load_json(path):
    raw = path.read_bytes()
    value = read_json(raw)
    if not isinstance(value, dict):
        raise IsolationError("JSON document must be an object")
    return value, raw

def reject_path_links(path):
    absolute=Path(path)
    if not absolute.is_absolute(): absolute=Path.cwd()/absolute
    # Keep .. until its preceding component has been checked for a link.
    current=Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current=current/part
        if stat.S_ISLNK(current.lstat().st_mode):
            raise IsolationError("symlink in supplied path ancestry")

def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise IsolationError(f"linked or non-regular member: {path.name}")
    return info

def private_metadata(info):
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise IsolationError("data_directory_insecure")

def restore_ancestors(path):
    reject_path_links(path)
    for parent in Path(path).resolve(strict=True).parents:
        info=parent.lstat()
        sticky_root=info.st_uid==0 and info.st_mode & stat.S_ISVTX
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,os.geteuid()) or (info.st_mode & 0o022 and not sticky_root):
            raise IsolationError("data_directory_insecure")

def safe_member(root, relative):
    reject_path_links(root)
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise IsolationError("invalid member path")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or any(p in ("", ".", "..") for p in relative.split("/")) or str(pure) != relative:
        raise IsolationError("noncanonical member path")
    path = root
    root_info=root.lstat()
    if not stat.S_ISDIR(root_info.st_mode):
        raise IsolationError("backup root is not a real directory")
    private_metadata(root_info)
    for index, part in enumerate(pure.parts):
        path = path / part
        info = path.lstat()
        if index < len(pure.parts)-1:
            if not stat.S_ISDIR(info.st_mode):
                raise IsolationError("linked or non-directory member ancestor")
        else:
            regular(path)
        private_metadata(info)
    return path

def open_member(root, relative):
    safe_member(root,relative)
    parts=PurePosixPath(relative).parts
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        return os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
    finally:
        os.close(fd)

def sha256_file(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()

def readonly(path):
    reject_path_links(path)
    regular(path)
    con = sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)
    con.execute("PRAGMA query_only=ON")
    return con

def sqlx_description(file_name):
    # sqlx-core 0.8.6 migrate/source.rs resolve_blocking, which sqlx::migrate! also uses:
    # split once at "_", strip the type suffix with trim_end_matches, then "_" -> " ".
    rest = file_name.split("_",1)[1]
    suffix = ".up.sql" if rest.endswith(".up.sql") else ".down.sql" if rest.endswith(".down.sql") else ".sql"
    while rest.endswith(suffix):
        rest = rest[:-len(suffix)]
    return rest.replace("_"," ")

def code_migrations():
    """version -> (sqlx description, file bytes, SHA-384 hex): each file read once."""
    folder = Path(__file__).resolve().parents[1]/"crates/evo-storage/migrations"
    found = {}
    for path in folder.glob("*.sql"):
        version = int(path.name.split("_",1)[0])
        if version in found:
            raise IsolationError("duplicate code migration")
        raw = path.read_bytes()
        found[version] = (sqlx_description(path.name), raw, hashlib.sha384(raw).hexdigest())
    if sorted(found) != KNOWN_MIGRATIONS:
        raise IsolationError("unsupported current migration set")
    return found

def current_migrations():
    return {version: checksum for version,(_,_,checksum) in code_migrations().items()}

def verify_db_schema(con, expected, *, revocation_source=False):
    """Strict by default: exactly `expected`. Only the trusted revocation source, which is
    read and never restored, may go on after `expected` with any number of later migrations
    numbered without a gap from the newest expected one; their checksums are not judged.
    Every row must be successful. The recovery gate (evo-storage) has the same rule."""
    rows = con.execute("SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version").fetchall()
    known = rows[:len(expected)] if revocation_source else rows
    newer = [version for version,_,_ in rows[len(known):]]
    if ({v: bytes(c).hex() for v,c,_ in known} != expected or len(known)!=len(expected)
            or newer != list(range(max(expected)+1, max(expected)+1+len(newer)))
            or any(type(version) is not int for version in newer)
            or any(ok!=1 for _,_,ok in rows)):
        raise IsolationError("database migration checksums differ from current code")
    if con.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise IsolationError("database integrity failed")

def missing_migrations(versions):
    """The versions a backup on `versions` lacks, in order; [] for the current set.

    Only the current set or a strict prefix of it that already holds the root
    budget ledger (0005) is restorable. A gap, an unknown or future version and an
    older prefix stay isolated."""
    if not versions or versions != KNOWN_MIGRATIONS[:len(versions)]:
        raise IsolationError("unsupported manifest migrations: not a prefix of the current migration set")
    if versions[-1] < ROOT_BUDGET_MIGRATION:
        raise IsolationError("backup predates the root budget ledger (0005); protected facts cannot be verified")
    return KNOWN_MIGRATIONS[len(versions):]

def valid_backup_schema_for_versions(schema_version, versions):
    """Exact mirror of evo_storage::lifecycle::valid_backup_schema_for_versions (plan2:A1-03).

    `versions` must be a non-empty contiguous prefix of KNOWN_MIGRATIONS;
    rsia.backup.v2 accepts 0001..N with 5 <= N <= 8 and rsia.backup.v3 accepts
    any contiguous prefix of the current set containing 0009."""
    if (
        not isinstance(versions, list)
        or not versions
        or not all(type(version) is int for version in versions)
        or len(versions) > len(KNOWN_MIGRATIONS)
        or versions != KNOWN_MIGRATIONS[:len(versions)]
    ):
        return False
    last = versions[-1]
    if schema_version == BACKUP_SCHEMA_V2:
        return ROOT_BUDGET_MIGRATION <= last <= V2_MAX_MIGRATION
    if schema_version == BACKUP_SCHEMA:
        return last >= 9
    return False

def verify_backup_migrations(con, versions, expected):
    """The backup database holds exactly the manifest's ledger, every row successful
    with the current file's checksum, and passes the integrity check."""
    rows = con.execute("SELECT version,success FROM _sqlx_migrations ORDER BY version").fetchall()
    if [version for version,_ in rows] != versions:
        raise IsolationError("backup database migrations differ from its manifest")
    if any(success!=1 for _,success in rows):
        raise IsolationError("backup database has an unsuccessful migration")
    verify_db_schema(con,{version: expected[version] for version in versions})

def verify_manifest(backup):
    manifest, raw = load_json(safe_member(backup,"backup-manifest.json"))
    exact_object(manifest,("schema_version","complete","database","blobs","migrations",
        "watermarks","created_at"),"backup manifest")
    schema_version = manifest.get("schema_version")
    if schema_version not in (BACKUP_SCHEMA, BACKUP_SCHEMA_V2) or manifest.get("complete") is not True:
        raise IsolationError("incomplete or unsupported backup")
    exact_int(manifest["created_at"],"backup created_at")
    verify_file_entry(manifest["database"],"database entry")
    if not isinstance(manifest["blobs"],list) or not isinstance(manifest["migrations"],list) or not isinstance(manifest["watermarks"],list):
        raise IsolationError("manifest collections must be arrays")
    for entry in manifest["blobs"]: verify_file_entry(entry,"blob entry")
    for entry in manifest["migrations"]: verify_migration_entry(entry)
    for entry in manifest["watermarks"]: verify_watermark_entry(entry)
    expected = current_migrations()
    migrations = manifest.get("migrations",[])
    versions = [m["version"] for m in migrations]
    # The current set, or a strict prefix the restore upgrades before publication.
    missing_migrations(versions)
    if schema_version == BACKUP_SCHEMA_V2 and versions[-1] > V2_MAX_MIGRATION:
        raise IsolationError("rsia.backup.v2 backup cannot carry migration 0009 or later")
    if schema_version == BACKUP_SCHEMA and versions[-1] <= V2_MAX_MIGRATION:
        raise IsolationError("rsia.backup.v3 backup requires migration 0009 or later")
    if not valid_backup_schema_for_versions(schema_version, versions):
        raise IsolationError("incomplete or unsupported backup")
    if any(m.get("success") is not True or m.get("checksum_hex")!=expected[m["version"]] for m in migrations):
        raise IsolationError("manifest migration checksums differ from current code")
    entries = [manifest["database"], *manifest["blobs"]]
    if entries[0].get("path")!="rsia.sqlite3":
        raise IsolationError("invalid database member")
    seen = {"backup-manifest.json"}
    for index,entry in enumerate(entries):
        relative = entry["path"]
        path = safe_member(backup,relative)
        if relative in seen or (index and (len(PurePosixPath(relative).parts)!=3 or not relative.startswith("blobs/"))):
            raise IsolationError("duplicate or invalid backup member")
        seen.add(relative)
        if regular(path).st_size != entry["bytes"] or sha256_file(path)!=entry["sha256"]:
            raise IsolationError("member bytes or digest mismatch")
        if index and path.name != entry["sha256"]:
            raise IsolationError("blob filename differs from content digest")
    # Reject unlisted files and every linked directory, rather than copying a tree.
    allowed_dirs = {str(parent) for name in seen for parent in PurePosixPath(name).parents if str(parent)!="."}
    for directory, dirs, files in os.walk(backup,followlinks=False):
        for name in dirs:
            p=Path(directory)/name
            if not stat.S_ISDIR(p.lstat().st_mode) or p.relative_to(backup).as_posix() not in allowed_dirs:
                raise IsolationError("linked or unlisted backup directory")
        for name in files:
            p=Path(directory)/name
            regular(p)
            if p.relative_to(backup).as_posix() not in seen:
                raise IsolationError("unlisted backup file")
    watermarks={}
    for row in manifest["watermarks"]:
        ns,seq,digest=row["namespace"],row["seq"],row["digest"]
        if ns in watermarks:
            raise IsolationError("invalid backup watermark")
        watermarks[ns]=(seq,digest)
    if not watermarks:
        raise IsolationError("missing backup watermark")
    with readonly(backup/"rsia.sqlite3") as con:
        verify_backup_migrations(con,versions,expected)
        if dict((n,(s,d)) for n,s,d in con.execute("SELECT namespace,seq,digest FROM revoke_watermark")) != watermarks:
            raise IsolationError("manifest/database watermark mismatch")
    return manifest,raw,watermarks

# The restore knows these formats and does not compare them in protected_facts.
# - `rsia.management_private_input.v2` is cleared by revocation cleanup.
# - `rsia.finding_ack.v1` is non-ledger watcher acknowledgement state restored
#   verbatim and garbage-collected at capacity.
# - `rsia.release_candidate.v3` is not written by this build; the two earlier
#   candidate versions are not compared either.
# - `rsia.delivery_surface.v1` and `rsia.delivery_surface_selection.v1` hold
#   neither source content nor consumed budget/alpha/holdout/dispatch accounting
#   (`cleanup = keep_metadata`, `occurrence_time = none`). `rsia serve` writes
#   and updates them automatically at startup (including the first post-upgrade
#   startup before any paid call or management job runs) and on config restarts;
#   comparing them in protected_facts would close the plan2:D-82, plan2:D-119,
#   and plan2:LC-07 rollback window on startup and falsely isolate backups across restarts.
#   Post-backup `host_surface.register` / `evaluation.start` actions remain
#   protected by `rsia.management_job.v2` and `evaluation` objects, and startup
#   after restore immediately resynchronizes live delivery surfaces.
NOT_PROTECTED_SCHEMAS = (
    "rsia.management_private_input.v2",
    "rsia.finding_ack.v1",
    "rsia.release_candidate.v3",
    "rsia.delivery_surface.v1",
    "rsia.delivery_surface_selection.v1",
)
# These formats are restored with the database and are not compared item-by-item against the trusted store:
# - `rsia.instance_kind.v1` is written once, on the first start, before any backup can exist (plan2:D-36).
# - `rsia.environment_signature.v1` holds only public attribution metadata (`cleanup = keep_metadata`)
#   persisted atomically with its protected `formal_evaluation_v2` report and checked through the
#   immutable attribution columns of `view_report_index` in `PROJECTION_IMMUTABLE_TABLES`, while the
#   external trusted store does not separately mirror raw `rsia.environment_signature.v1` artifact rows
#   (plan2:AM-52, plan2:D-87, plan2:AM-47).
UNCOMPARED_STORED_SCHEMAS = (
    "rsia.registered_formal_host.v3",
    "rsia.formal_principal_set_observation.v2",
    "rsia.formal_registration_version.v1",
    "rsia.host_certification.v1",
    "rsia.instance_kind.v1",
    "rsia.environment_signature.v1",
)

# Immutable identity and digest columns of the 0009 read-only projection tables
# compared before scrub; mutable `state` is verified post-scrub (plan2:AM-47, plan2:A1-03).
PROJECTION_IMMUTABLE_TABLES = (
    (
        "view_candidate_index",
        (
            "namespace",
            "seq",
            "candidate_id",
            "parent_digest",
            "bundle_digest",
            "edit_manifest_digest",
            "report_id",
            "report_digest",
            "profile_id",
            "proposer_actor",
            "created_at_ms",
        ),
    ),
    (
        "view_report_index",
        (
            "namespace",
            "seq",
            "report_id",
            "report_digest",
            "record_kind",
            "report_kind",
            "verdict",
            "grader_isolation",
            "applicable_config_json",
            "model_unverified",
            "created_at_ms",
        ),
    ),
)
# The three 0010 routing and service registration tables included in
# ControlPlaneFacts (plan2:A1-03).
ROUTING_TABLES = (
    "model_routing_policies",
    "model_routing_bindings",
    "model_service_registrations",
)

def revoke_cleanup_job_id(ns, source_kind, source_id, seq, digest):
    identity = json.dumps([ns, source_kind, source_id, seq, digest], ensure_ascii=False, separators=(",", ":")).encode()
    return "revoke-" + hashlib.sha256(identity).hexdigest()[:32]

def is_lower_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)

def is_nonempty_str(value):
    return isinstance(value, str) and bool(value)

def is_nonneg_int(value):
    return type(value) is int and value >= 0

def parse_source_revoke_candidate(ns, job_id, body):
    """Validate an anchor-only monotonic source.revoke management_job.v2 before delta binding (plan2:AM-47, plan2:A1-03)."""
    if not isinstance(body, dict):
        return None
    if (
        body.get("id") != job_id
        or body.get("schema_version") != "rsia.management_job.v2"
        or body.get("operation") != "source.revoke"
        or body.get("state") != "succeeded"
        or body.get("step") != "source_revoked"
        or body.get("error_code") is not None
        or body.get("owner_role") != "admin"
        or not is_nonempty_str(body.get("request_key"))
        or not is_lower_hex64(body.get("payload_digest"))
        or not is_nonempty_str(body.get("owner_actor"))
        or not is_nonempty_str(body.get("private_input_ref"))
        or not is_nonneg_int(body.get("created_at"))
    ):
        return None
    result = body.get("result")
    if not isinstance(result, dict) or set(result) != {
        "result",
        "source_kind",
        "source_id",
        "cleanup_job_id",
        "watermark_seq",
        "cleanup_state",
    }:
        return None
    source_kind = result.get("source_kind")
    source_id = result.get("source_id")
    cleanup_job_id = result.get("cleanup_job_id")
    watermark_seq = result.get("watermark_seq")
    cleanup_state = result.get("cleanup_state")
    if (
        result.get("result") != "source_revoked"
        or source_kind not in ("run", "artifact", "memory_record")
        or not is_nonempty_str(source_id)
        or not is_nonempty_str(cleanup_job_id)
        or type(watermark_seq) is not int
        or watermark_seq < 1
        or cleanup_state not in ("pending", "running", "complete", "failed")
    ):
        return None
    return (ns, source_kind, source_id, watermark_seq, cleanup_job_id)

def is_exempt_backup_create_job(job_id, old_val, trusted_val, manifest_sha256):
    """Exact five-condition exemption for the single backup.create job that produced this backup (plan2:D-119)."""
    if not isinstance(old_val, dict) or not isinstance(trusted_val, dict):
        return False
    if (
        old_val.get("schema_version") != "rsia.management_job.v2"
        or trusted_val.get("schema_version") != "rsia.management_job.v2"
        or old_val.get("operation") != "backup.create"
        or trusted_val.get("operation") != "backup.create"
        or old_val.get("id") != job_id
        or trusted_val.get("id") != job_id
    ):
        return False
    for field in ("request_key", "owner_actor", "owner_role", "private_input_ref"):
        left = old_val.get(field)
        if not is_nonempty_str(left) or trusted_val.get(field) != left:
            return False
    payload_digest = old_val.get("payload_digest")
    if not is_lower_hex64(payload_digest) or trusted_val.get("payload_digest") != payload_digest:
        return False
    created_at = old_val.get("created_at")
    if not is_nonneg_int(created_at) or type(trusted_val.get("created_at")) is not int or trusted_val.get("created_at") != created_at:
        return False
    # Condition (3): backup side is Running with backup.phase = Preparing.
    old_backup = old_val.get("backup")
    if (
        old_val.get("state") != "running"
        or old_val.get("result") is not None
        or old_val.get("error_code") is not None
        or not isinstance(old_backup, dict)
        or old_backup.get("phase") != "preparing"
    ):
        return False
    # Condition (4) & (5): trusted side is Succeeded with durability = Verified
    # and result.manifest_sha256 equal to this backup manifest's SHA-256.
    if trusted_val.get("state") != "succeeded" or trusted_val.get("error_code") is not None:
        return False
    result = trusted_val.get("result")
    if (
        not isinstance(result, dict)
        or set(result) != {"result", "relative_name", "manifest_sha256", "durability"}
        or result.get("result") != "backup_created"
        or not is_nonempty_str(result.get("relative_name"))
        or result.get("durability") != "verified"
        or result.get("manifest_sha256") != manifest_sha256
    ):
        return False
    trusted_backup = trusted_val.get("backup")
    if trusted_backup is not None:
        if not isinstance(trusted_backup, dict) or trusted_backup.get("durability") != "verified":
            return False
        backup_sha = trusted_backup.get("manifest_sha256")
        if backup_sha is not None and backup_sha != manifest_sha256:
            return False
    return True

PROJECTION_TABLE_NAMES = frozenset(table for table, _ in PROJECTION_IMMUTABLE_TABLES)

def compare_protected_facts_pre_delta(old_facts, trusted_facts, manifest_sha256, *, compare_projections=True):
    """Compare tables and protected objects, returning anchor-only source.revoke jobs for 1-to-1 delta binding."""
    mismatch = "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"
    old_objects = {(f[0], f[1], f[2]): f[3] for f in old_facts if len(f) == 4}
    trusted_objects = {(f[0], f[1], f[2]): f[3] for f in trusted_facts if len(f) == 4}
    old_tables = {f[0]: f[1] for f in old_facts if len(f) == 2}
    trusted_tables = {f[0]: f[1] for f in trusted_facts if len(f) == 2}
    if not compare_projections:
        old_tables = {k: v for k, v in old_tables.items() if k not in PROJECTION_TABLE_NAMES}
        trusted_tables = {k: v for k, v in trusted_tables.items() if k not in PROJECTION_TABLE_NAMES}
    if old_tables != trusted_tables:
        raise IsolationError(mismatch)
    backup_exemptions = 0
    pending_revoke_jobs = []
    for key in sorted(set(old_objects) | set(trusted_objects)):
        ns, kind, obj_id = key
        in_old = key in old_objects
        in_trusted = key in trusted_objects
        if in_old and in_trusted:
            if old_objects[key] == trusted_objects[key]:
                continue
            if kind == "job" and backup_exemptions == 0 and is_exempt_backup_create_job(obj_id, old_objects[key], trusted_objects[key], manifest_sha256):
                backup_exemptions += 1
                continue
            raise IsolationError(mismatch)
        if in_old:
            raise IsolationError(mismatch)
        # Only in trusted: only a valid source.revoke management_job.v2 may defer to 1-to-1 delta binding.
        if kind == "job":
            candidate = parse_source_revoke_candidate(ns, obj_id, trusted_objects[key])
            if candidate is not None:
                pending_revoke_jobs.append(candidate)
                continue
        raise IsolationError(mismatch)
    return pending_revoke_jobs

def database_namespaces(con):
    # The root_budget% tables need no entry here: protected_facts compares them whole.
    return {row[0] for row in con.execute("SELECT namespace FROM revoke_watermark UNION SELECT namespace FROM objects UNION SELECT namespace FROM audit")}

def state_namespaces(con):
    # Exact table set checked pre-migration by Phase-2 Store::open (plan2:D-119, plan2:A1-21).
    tables = {
        row[0]
        for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('objects','audit','root_budget_namespaces')"
        )
    }
    namespaces = set()
    for table in ("objects", "audit", "root_budget_namespaces"):
        if table in tables:
            namespaces.update(row[0] for row in con.execute(f"SELECT DISTINCT namespace FROM {table}"))
    return namespaces

def protected_facts(con,namespaces):
    # Conservative restore: later consumption requires a new backup; never reset a ledger.
    # The schema list below is mirrored by evo-storage lifecycle.rs (PROTECTED_SCHEMA_VERSIONS
    # plus PROTECTED_ACTION_SCHEMA_VERSIONS); the tests assert that the two stay equal.
    facts=[]
    for ns,kind,id,body,current_host in con.execute("""
        SELECT namespace,kind,id,body,
          CASE WHEN json_valid(body) THEN EXISTS (
            SELECT 1 FROM json_each(objects.body) member
            WHERE member.key='schema_version' AND member.type='text'
              AND member.value='rsia.host_surface_record.v2'
          ) ELSE 0 END
        FROM objects ORDER BY namespace,kind,id"""):
        if ns not in namespaces:
            continue
        value=read_current_host_raw(body,ns,kind,id) if current_host else read_json(body)
        schema=value.get("schema_version","")
        trace_redacted = schema == "rsia.redacted.v1" and value.get("original_schema") == "rsia.trace_export.v1"
        if trace_redacted:
            if (set(value) != {"id", "schema_version", "state", "original_kind", "original_schema", "original_digest", "metadata"}
                    or kind != "artifact" or value.get("id") != id
                    or value.get("state") != "source_revoked" or value.get("original_kind") != "artifact"
                    or not isinstance(value.get("metadata"), dict)
                    or not isinstance(value.get("original_digest"), str)
                    or len(value["original_digest"]) != 64
                    or any(char not in "0123456789abcdef" for char in value["original_digest"])):
                raise IsolationError("trace export redaction shape differs")
        # rsia.typed_artifact_envelope.v1 wraps "rsia.model_projection_control.v1" and "rsia.development_step_control.v1" under development_control_v1.
        if kind in ("budget","reservation","evaluation","receipt") or schema in (
            "rsia.typed_artifact_envelope.v1","rsia.exploration_artifact_envelope.v1",
            "rsia.optimization.stage_fact.v1","rsia.budget_call_ref.v1",
            "rsia.budget_call_e16_ref.v1",
            "rsia.e16.export_attempt.v1","rsia.e16.delivery_audit.v1",
            "rsia.e16.export_attempt.v2","rsia.e16.delivery_audit.v2",
            "rsia.optimization.stage_fact.v2",
            "rsia.monitoring.consolidation_claim.v1","rsia.monitoring.consolidation_run.v1",
            "rsia.monitoring.consolidation_staging.v1","rsia.monitoring.consolidation_proposal.v1",
            "rsia.monitoring.environment_drift.v1",
            "rsia.practice_registration.v1","rsia.practice_registration_binding.v1",
            "rsia.practice_attempt_set.v1","rsia.curriculum_artifact_envelope.v1",
            "rsia.management_job.v1","rsia.replay_economic_artifact_envelope.v1",
            "rsia.monitoring.consolidation_proposal.v2",
            "rsia.management_job.v2", "rsia.trace_export.v1","rsia.practice_attempt_set.v2",
            # Archiving a service run is not undone by a restore.
            "rsia.service_run_archive.v1") or trace_redacted:
            facts.append((ns,kind,id,value))
    # Monetary state, irreversible dispatch counters, 0009 immutable projection
    # columns and 0010 routing/service tables must also agree.
    all_tables={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    has_ledger="_sqlx_migrations" in all_tables
    tables=[r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'root_budget%'")]
    # 0008 adds the three root_budget_stage_plan% tables; 0009 adds the two
    # projection tables; 0010 adds the three model routing/service tables. A
    # consistent backup on a strict prefix legitimately has no such tables yet;
    # treat their absence there as empty facts. Once the DB records the migration,
    # a missing table is a real difference and is not padded.
    if has_ledger:
        has_stage_plan=con.execute("SELECT 1 FROM _sqlx_migrations WHERE version=8").fetchone() is not None
        has_0009=con.execute("SELECT 1 FROM _sqlx_migrations WHERE version=9").fetchone() is not None
        has_0010=con.execute("SELECT 1 FROM _sqlx_migrations WHERE version=10").fetchone() is not None
    else:
        # Synthetic protection-shape tests have no migration ledger.
        has_stage_plan=True
        has_0009=True
        has_0010=True
    table_facts=[]
    if tables and not has_stage_plan:
        for table in ("root_budget_stage_plan_bindings","root_budget_stage_plan_controls","root_budget_stage_plan_calls"):
            if table not in tables:
                table_facts.append((table,[]))
    for table in sorted(tables):
        rows=con.execute('SELECT * FROM "'+table+'"').fetchall()
        table_facts.append((table,sorted(rows,key=repr)))
    for table, columns in PROJECTION_IMMUTABLE_TABLES:
        if table in all_tables:
            cols_sql=",".join('"'+column+'"' for column in columns)
            rows=con.execute(f'SELECT {cols_sql} FROM "{table}"').fetchall()
            table_facts.append((table,sorted(rows,key=repr)))
        elif has_ledger and not has_0009:
            table_facts.append((table,[]))
    for table in ROUTING_TABLES:
        if table in all_tables:
            rows=con.execute(f'SELECT * FROM "{table}"').fetchall()
            table_facts.append((table,sorted(rows,key=repr)))
        elif has_ledger and not has_0010:
            table_facts.append((table,[]))
    facts.extend(sorted(table_facts,key=lambda entry:entry[0]))
    return facts

def verify_delta(path,manifest_raw,base,anchor,backup,database=None,*,backup_has_0009=True):
    if anchor is None:
        raise IsolationError("--trusted-revocations-db is required")
    anchor=Path(anchor)
    if anchor.resolve().is_relative_to(backup.resolve()) or os.path.samefile(anchor,backup/"rsia.sqlite3") or (anchor.parent/"backup-manifest.json").exists():
        raise IsolationError("revocation anchor must be independent of backup")
    delta,_=load_json(path)
    exact_object(delta,("schema_version","base_manifest_sha256","namespaces"),"revoke delta")
    exact_hex(delta["base_manifest_sha256"],64,"delta base manifest digest")
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    if delta.get("schema_version")!=DELTA_SCHEMA or delta.get("base_manifest_sha256")!=manifest_sha256:
        raise IsolationError("delta schema or backup binding differs")
    entries=delta.get("namespaces",[])
    if not isinstance(entries,list): raise IsolationError("delta namespaces must be an array")
    for entry in entries:
        exact_object(entry,("namespace","base_seq","base_digest","events","latest_seq","latest_digest"),"delta namespace")
        exact_string(entry["namespace"],"delta namespace id")
        exact_int(entry["base_seq"],"delta base seq")
        exact_hex(entry["base_digest"],64,"delta base digest")
        exact_int(entry["latest_seq"],"delta latest seq")
        exact_hex(entry["latest_digest"],64,"delta latest digest")
        if not isinstance(entry["events"],list): raise IsolationError("delta events must be an array")
        for event in entry["events"]: verify_delta_event(event)
    if len(entries)!=len(base) or {e.get("namespace") for e in entries}!=set(base):
        raise IsolationError("delta namespaces differ")
    replay=[]
    latest_watermarks={}
    anchored_tombstones=[]
    with readonly(anchor) as trusted, readonly(database or backup/"rsia.sqlite3") as old:
        trusted.execute("BEGIN")
        verify_db_schema(trusted,current_migrations(),revocation_source=True)
        backed_up=database_namespaces(old);current=database_namespaces(trusted)
        accounting=protected_facts(trusted,backed_up|current)
        pending_revoke_jobs=compare_protected_facts_pre_delta(
            protected_facts(old,backed_up|current),
            accounting,
            manifest_sha256,
            compare_projections=backup_has_0009,
        )
        # plan2:D-119: a namespace added after the backup passes only at revocation level 0.
        # Code point order is UTF-8 byte order.
        new_namespaces=sorted(current-backed_up)
        for ns in new_namespaces:
            mark=trusted.execute("SELECT seq,digest FROM revoke_watermark WHERE namespace=?",(ns,)).fetchone()
            if mark is None:
                raise IsolationError("namespace added after the backup has no revoke watermark")
            if mark!=(0,"0"*64):
                raise IsolationError("namespace added after the backup is not at revocation level 0; make a fresh backup")
            if trusted.execute("SELECT 1 FROM objects WHERE namespace=? AND kind='tombstone'",(ns,)).fetchone():
                raise IsolationError("namespace added after the backup has a tombstone at revocation level 0")
        # The delta covers only the namespaces of the manifest: a later revocation elsewhere would be lost.
        backup_state=state_namespaces(old)
        for ns in sorted((backed_up|backup_state)-base.keys()):
            mark=trusted.execute("SELECT seq,digest FROM revoke_watermark WHERE namespace=?",(ns,)).fetchone()
            if mark not in (None,(0,"0"*64)):
                raise IsolationError("namespace without a watermark in the backup was revoked later; make a fresh backup")
        # Phase-2 Store::open refuses any namespace with persisted state and no
        # revoke_watermark row; reject before writing any target files even if
        # the trusted database already backfilled level 0. Distinguish whether
        # the trusted database already holds watermark rows absent from the
        # backup (an already-upgraded instance whose older startup gate rejects
        # extra watermarks) from an un-backfilled pre-upgrade trusted database.
        unwatermarked_state=sorted(backup_state-base.keys())
        if unwatermarked_state:
            names=", ".join(unwatermarked_state)
            extra_trusted_watermarks=sorted(
                r[0] for r in trusted.execute("SELECT namespace FROM revoke_watermark")
                if r[0] not in base
            )
            if extra_trusted_watermarks:
                raise IsolationError(
                    f"backup has namespace(s) with state and no revoke watermark ({names}); "
                    "an older unwatermarked backup cannot be restored on an already-upgraded "
                    "instance because the older startup gate rejects extra watermark rows; "
                    "restore from the snapshot produced by `rsia upgrade-snapshot` or a fresh post-upgrade backup"
                )
            raise IsolationError(
                f"backup has namespace(s) with state and no revoke watermark ({names}); "
                "restore with the older script and program that produced this backup, "
                "start and stop it cleanly once, upgrade with `rsia upgrade-snapshot`, "
                "and make a fresh backup"
            )
        for entry in entries:
            ns=entry["namespace"]; seq,digest=base[ns]
            latest=trusted.execute("SELECT seq,digest FROM revoke_watermark WHERE namespace=?",(ns,)).fetchone()
            if latest is None or latest[0]<seq or (latest[0]==seq and latest[1]!=digest):
                raise IsolationError("missing or stale trusted revocation anchor")
            if (entry.get("base_seq"),entry.get("base_digest"))!=(seq,digest) or (entry.get("latest_seq"),entry.get("latest_digest"))!=latest:
                raise IsolationError("delta does not reach trusted latest watermark")
            latest_watermarks[ns]={"seq":latest[0],"digest":latest[1]}
            authoritative=[]
            for id,raw in trusted.execute("SELECT id,body FROM objects WHERE namespace=? AND kind='tombstone'",(ns,)):
                t=read_json(raw)
                required={"id","schema_version","source_kind","reason","watermark_seq","watermark_digest","created_at"}
                if set(t)!=required or t["schema_version"]!="rsia.revoke_tombstone.v1" or t["id"]!=id or t["source_kind"] not in ("run","artifact","memory_record"):
                    raise IsolationError("unknown trusted tombstone schema")
                if t["source_kind"]=="memory_record":
                    has_memory_tables=trusted.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('memory_records','memory_banks')").fetchone()[0]==2
                    if not re.fullmatch(r"rec_[0-9a-f]{32}",id) or not has_memory_tables or trusted.execute("SELECT 1 FROM memory_records m JOIN memory_banks b ON b.bank_id=m.bank_id WHERE m.record_id=? AND b.namespace=?",(id,ns)).fetchone() is None:
                        raise IsolationError("trusted memory record tombstone names no record")
                anchored_tombstones.append((ns,id,t))
                if t["watermark_seq"]<=seq:
                    row=old.execute("SELECT body FROM objects WHERE namespace=? AND kind='tombstone' AND id=?",(ns,id)).fetchone()
                    if row is None or read_json(row[0])!=t:
                        raise IsolationError("backup omits an already consumed revocation")
                else:
                    authoritative.append((t,hashlib.sha256(raw.encode()).hexdigest()))
            authoritative.sort(key=lambda pair:pair[0]["watermark_seq"])
            expected=[];previous=digest
            for t,td in authoritative:
                expected.append({"seq":t["watermark_seq"],"previous_digest":previous,"digest":t["watermark_digest"],"source_kind":t["source_kind"],"source_id":t["id"],"tombstone_digest":td,"reason":t["reason"],"created_at":t["created_at"]})
                previous=t["watermark_digest"]
            if [e["seq"] for e in expected]!=list(range(seq+1,latest[0]+1)) or previous!=latest[1] or entry.get("events")!=expected:
                raise IsolationError("delta is incomplete or differs from trusted revocation events")
            replay.extend({"namespace":ns,**event} for event in expected)
        # Bind every deferred anchor-only source.revoke job 1-to-1 to a replayed delta tombstone.
        available_replayed={(e["namespace"],e["source_kind"],e["source_id"],e["seq"]):e["digest"] for e in replay}
        for ns,source_kind,source_id,seq,cleanup_job_id in pending_revoke_jobs:
            digest=available_replayed.pop((ns,source_kind,source_id,seq),None)
            if digest is None or cleanup_job_id!=revoke_cleanup_job_id(ns,source_kind,source_id,seq,digest):
                raise IsolationError("consumed query/alpha/dispatch/accounting facts changed; make a fresh backup")
    snapshot={"watermarks":latest_watermarks,"tombstones":sorted(anchored_tombstones,key=lambda row:(row[0],row[1])),"accounting":accounting}
    snapshot_bytes=json.dumps(snapshot,sort_keys=True,separators=(",",":"),default=lambda v:bytes(v).hex()).encode()
    return replay,new_namespaces,{"path_local_only":str(anchor.resolve()),"watermarks":latest_watermarks,
        "control_plane_digest":hashlib.sha256(snapshot_bytes).hexdigest(),
        "verified_at":datetime.now(timezone.utc).isoformat(),
        "scope":"Operator designates this SQLite path as the current trusted control plane. Verification covers backup namespaces, all anchored revocations and non-rewound consumed facts at this observed snapshot. The source may carry later migrations than this program knows; what they added or changed is not compared. It cannot authenticate a stale copy falsely designated as current; administrator switching remains separate."}

def read_projection_immutable_facts(database, *, immutable_uri=False):
    """Read immutable columns of the 0009 projection tables for post-backfill verification (plan2:A1-03)."""
    path = Path(database)
    reject_path_links(path)
    regular(path)
    suffix = "?mode=ro&immutable=1" if immutable_uri else "?mode=ro"
    con = sqlite3.connect(path.resolve().as_uri() + suffix, uri=True)
    try:
        con.execute("PRAGMA query_only=ON")
        all_tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        result = []
        for table, columns in PROJECTION_IMMUTABLE_TABLES:
            if table not in all_tables:
                raise IsolationError("projection index table missing after migration")
            cols_sql = ",".join('"' + column + '"' for column in columns)
            rows = con.execute(f'SELECT {cols_sql} FROM "{table}"').fetchall()
            result.append((table, sorted(rows, key=repr)))
        return result
    finally:
        con.close()

def read_anchor_migration_timestamps(anchor):
    """Read installed_on timestamps of migrations from the trusted anchor so untimed v2 backfill rows keep deterministic created_at_ms."""
    if anchor is None:
        return {}
    with readonly(Path(anchor)) as con:
        rows = con.execute(
            "SELECT version, installed_on FROM _sqlx_migrations WHERE CAST(strftime('%s', installed_on) AS INTEGER) IS NOT NULL"
        ).fetchall()
    return {
        version: installed_on
        for version, installed_on in rows
        if type(version) is int and isinstance(installed_on, str) and installed_on
    }

def replay_delta(database,events):
    con = sqlite3.connect(database, isolation_level=None)
    try:
        con.execute("BEGIN IMMEDIATE")
        for e in events:
            body={"id":e["source_id"],"schema_version":"rsia.revoke_tombstone.v1","source_kind":e["source_kind"],"reason":e["reason"],"watermark_seq":e["seq"],"watermark_digest":e["digest"],"created_at":e["created_at"]}
            con.execute("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,'tombstone',?,'restore',?) ON CONFLICT(namespace,kind,id) DO UPDATE SET body=excluded.body,revision=objects.revision+1",(e["namespace"],e["source_id"],json.dumps(body)))
            con.execute("UPDATE revoke_watermark SET seq=?,digest=? WHERE namespace=?",(e["seq"],e["digest"],e["namespace"]))
            job_id=revoke_cleanup_job_id(e["namespace"],e["source_kind"],e["source_id"],e["seq"],e["digest"])
            con.execute("INSERT INTO revoke_cleanup_jobs(namespace,job_id,source_kind,source_id,watermark_seq,watermark_digest,state,created_at,updated_at) VALUES(?,?,?,?,?,?,'pending',?,?)",(e["namespace"],job_id,e["source_kind"],e["source_id"],e["seq"],e["digest"],e["created_at"],e["created_at"]))
            for kind in ("__budget_scan","__world_scan",e["source_kind"]):
                con.execute("INSERT INTO revoke_cleanup_frontier(namespace,job_id,node_kind,node_id) VALUES(?,?,?,?)",(e["namespace"],job_id,kind,e["source_id"]))
            con.execute("INSERT INTO revoke_cleanup_events(namespace,job_id,node_kind,node_id,event_kind,event_at,details) VALUES(?,?,?,?,?,?,?)",(e["namespace"],job_id,e["source_kind"],e["source_id"],"logical_block_restored",e["created_at"],json.dumps({"watermark_seq":e["seq"],"watermark_digest":e["digest"]})))
        # Mark every restored database as pending offline scrub in its SQLite
        # header before publication, even when zero new revocations were replayed.
        con.execute(f"PRAGMA user_version = {RESTORE_SCRUB_PENDING_USER_VERSION}")
        con.execute("COMMIT")
        version = con.execute("PRAGMA user_version").fetchone()[0]
        if version != RESTORE_SCRUB_PENDING_USER_VERSION:
            raise IsolationError("failed to persist in-database pending-scrub marker")
    except BaseException:
        if con.in_transaction:
            try: con.execute("ROLLBACK")
            except sqlite3.Error: pass
        raise
    finally:
        con.close()
    fd = os.open(database, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def apply_missing_migrations(database,versions,anchor_installed_on=None):
    """Upgrade the private restore copy from a strict prefix to the current migration set.

    Does what sqlx 0.8.6 does when Store::open runs sqlx::migrate! (Migrator::run_direct,
    SqliteConnection::apply), with foreign keys ON as Store::open connects: in version
    order, one transaction per migration runs the file's SQL and inserts its ledger row
    (version, description derived from the file name, success TRUE, checksum = SHA-384
    of the file bytes, execution_time -1); after the commit execution_time becomes the
    elapsed nanoseconds. The upgraded copy must then pass the full-set check again.
    Returns [{"version","checksum_sha384"}] of the applied migrations."""
    missing=missing_migrations(versions)
    if not missing:
        return []
    code=code_migrations()
    applied=[]
    con=sqlite3.connect(database,isolation_level=None)
    try:
        con.execute("PRAGMA foreign_keys=ON")
        for version in missing:
            description,raw,checksum=code[version]
            sql=raw.decode("utf-8")
            started=time.perf_counter_ns()
            try:
                # executescript() hands each statement to SQLite's own parser, as sqlx does.
                # It would commit a transaction that is already open, so BEGIN goes first.
                con.executescript("BEGIN IMMEDIATE;\n"+sql)
                if not con.in_transaction:
                    raise IsolationError(f"migration {version} ended its own transaction")
                installed_on = anchor_installed_on.get(version) if anchor_installed_on else None
                if isinstance(installed_on, str) and installed_on:
                    con.execute("INSERT INTO _sqlx_migrations ( version, description, installed_on, success, checksum, execution_time ) VALUES ( ?, ?, ?, TRUE, ?, -1 )",(version,description,installed_on,bytes.fromhex(checksum)))
                else:
                    con.execute("INSERT INTO _sqlx_migrations ( version, description, success, checksum, execution_time ) VALUES ( ?, ?, TRUE, ?, -1 )",(version,description,bytes.fromhex(checksum)))
                con.execute("COMMIT")
            except BaseException:
                if con.in_transaction:
                    try: con.execute("ROLLBACK")
                    except sqlite3.Error: pass
                raise
            elapsed=time.perf_counter_ns()-started
            con.execute("UPDATE _sqlx_migrations SET execution_time = ? WHERE version = ?",(elapsed,version))
            applied.append({"version":version,"checksum_sha384":checksum})
    finally:
        con.close()
    check=readonly(database)
    try:
        verify_db_schema(check,{version: entry[2] for version,entry in code.items()})
    finally:
        check.close()
    return applied

def publish_exclusive(source,dest):
    libc=ctypes.CDLL(None,use_errno=True)
    if sys.platform=="darwin":
        result=libc.renamex_np(os.fsencode(source),os.fsencode(dest),4)
    elif sys.platform.startswith("linux") and hasattr(libc,"renameat2"):
        result=libc.renameat2(-100,os.fsencode(source),-100,os.fsencode(dest),1)
    else:
        raise IsolationError("atomic no-overwrite directory publication unavailable")
    if result:
        raise OSError(ctypes.get_errno(),"exclusive directory publication failed")

def resolve_scrub_timeout(value):
    if value is None:
        return DEFAULT_SCRUB_TIMEOUT_SECS
    try:
        parsed = float(value)
    except (TypeError, ValueError) as error:
        raise IsolationError("invalid --scrub-timeout: must be a positive number of seconds") from error
    if not math.isfinite(parsed) or parsed <= 0:
        raise IsolationError("invalid --scrub-timeout: must be a positive number of seconds")
    return parsed

def resolve_rsia_bin(explicit):
    if explicit is not None:
        if not explicit.strip():
            raise IsolationError("rsia binary path is empty")
        candidate = explicit
    else:
        candidate = os.environ.get("RSIA_BIN")
        if not candidate:
            return None
    path = Path(candidate)
    if not path.is_file():
        raise IsolationError("rsia binary does not exist or is not a regular file")
    if not os.access(path, os.X_OK):
        raise IsolationError("rsia binary is not executable")
    return path

def warn_leftover_staging(dest):
    prefix = f".{dest.name}.restore-"
    try:
        leftovers = sorted(
            entry.name for entry in dest.parent.iterdir() if entry.name.startswith(prefix)
        )
    except OSError:
        return
    if leftovers:
        joined = ", ".join(leftovers)
        print(
            f"WARNING leftover interrupted restore staging directories found next to {dest} "
            f"(may contain unscrubbed revoked text): {joined}; remove them once confirmed unused",
            file=sys.stderr,
        )

def run_restore_scrub(rsia_bin, temp_dir, anchor, timeout_secs=DEFAULT_SCRUB_TIMEOUT_SECS):
    if anchor is None:
        raise IsolationError("trusted revocations db is required for restore-scrub")
    try:
        result = subprocess.run(
            [
                str(rsia_bin),
                "restore-scrub",
                "--data-dir",
                str(temp_dir),
                "--trusted-revocations-db",
                str(Path(anchor).resolve()),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_secs,
        )
    except subprocess.TimeoutExpired as error:
        raise IsolationError(
            f"restore-scrub timed out after {timeout_secs:g}s; "
            f"re-run with a larger --scrub-timeout or pass --defer-scrub and run rsia restore-scrub directly"
        ) from error
    if result.returncode != 0:
        lines = (result.stderr or result.stdout).strip().splitlines()
        detail = lines[-1][:200] if lines else f"exit={result.returncode}"
        raise IsolationError(f"restore-scrub failed: {detail}")
    # Inspect the closed SQLite header directly (zero SQLite opens) so we neither
    # recreate empty `-wal`/`-shm` sidecars in the staged directory nor accept an
    # uncheckpointed WAL masking a non-zero page-1 user_version.
    db_file = temp_dir / "rsia.sqlite3"
    with open(db_file, "rb") as handle:
        header = handle.read(100)
    if len(header) < 100 or header[:16] != b"SQLite format 3\x00":
        raise IsolationError("restore-scrub left a malformed SQLite header")
    marker = int.from_bytes(header[60:64], "big", signed=True)
    if marker != 0:
        raise IsolationError("restore-scrub did not clear in-database pending-scrub marker")
    wal_file = temp_dir / "rsia.sqlite3-wal"
    if wal_file.exists() and wal_file.stat().st_size > 0:
        raise IsolationError("restore-scrub left an uncheckpointed WAL file")
    scrub_receipt = temp_dir / "restore.scrub.json"
    if not scrub_receipt.exists() or stat.S_ISLNK(scrub_receipt.lstat().st_mode) or not stat.S_ISREG(scrub_receipt.lstat().st_mode):
        raise IsolationError("restore-scrub did not write restore.scrub.json")
    private_metadata(scrub_receipt.lstat())
    parsed = read_json(scrub_receipt.read_text(encoding="utf-8"))
    expected_sha = sha256_file(temp_dir / "restore.json")
    if (
        not isinstance(parsed, dict)
        or set(parsed) != {"format", "receipt_sha256", "scrubbed_at", "scope"}
        or parsed["format"] != "restore_scrub_v1"
        or parsed["scope"] != "local_only_not_for_export"
        or parsed["receipt_sha256"] != expected_sha
        or not isinstance(parsed["scrubbed_at"], int)
        or isinstance(parsed["scrubbed_at"], bool)
        or parsed["scrubbed_at"] < 0
    ):
        raise IsolationError("restore-scrub wrote a malformed or mismatched restore.scrub.json")
    lock_file = temp_dir / ".rsia.lock"
    if lock_file.exists():
        lock_file.unlink()

def main():
    if sys.platform not in ("darwin","linux"):
        print("ISOLATE unsupported; not mounting",file=sys.stderr);return 1
    parser=argparse.ArgumentParser()
    for name in ("backup","dest","revoke-delta"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--trusted-revocations-db")
    parser.add_argument("--rsia-bin")
    parser.add_argument(
        "--defer-scrub",
        action="store_true",
        help="Publish the restored directory with the in-database pending-scrub marker still set; the service cannot start until rsia restore-scrub completes.",
    )
    parser.add_argument(
        "--scrub-timeout",
        default=None,
        help=f"Timeout in seconds for offline rsia restore-scrub (default: {int(DEFAULT_SCRUB_TIMEOUT_SECS)}).",
    )
    args=parser.parse_args();backup=Path(args.backup);dest=Path(args.dest)
    if os.path.lexists(dest):
        print("dest exists; refusing overwrite",file=sys.stderr);return 2
    temp=dest.parent/f".{dest.name}.restore-{uuid.uuid4().hex}"
    try:
        scrub_timeout = resolve_scrub_timeout(args.scrub_timeout)
        if args.defer_scrub:
            if args.rsia_bin is not None:
                raise IsolationError("--defer-scrub cannot be combined with --rsia-bin")
            rsia_bin = None
        else:
            rsia_bin = resolve_rsia_bin(args.rsia_bin)
            if rsia_bin is None:
                raise IsolationError(
                    "restore-scrub requires --rsia-bin or RSIA_BIN (or pass --defer-scrub for a two-step restore)"
                )
        restore_ancestors(dest.parent)
        parent_info=dest.parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid not in (0,os.geteuid()) or parent_info.st_mode & 0o022:
            raise IsolationError("data_directory_insecure")
        warn_leftover_staging(dest)
        restore_ancestors(backup)
        if args.trusted_revocations_db is not None:
            anchor=Path(args.trusted_revocations_db)
            restore_ancestors(anchor)
            private_metadata(regular(anchor))
            for suffix in ("-wal","-shm"):
                member=Path(str(anchor)+suffix)
                if os.path.lexists(member):
                    info=member.lstat()
                    if not stat.S_ISREG(info.st_mode):
                        raise IsolationError("data_directory_insecure")
                    private_metadata(info)
        manifest,raw,base=verify_manifest(backup)
        backup_has_0009=any(m["version"]==9 for m in manifest["migrations"])
        events,new_namespaces,anchor_receipt=verify_delta(Path(args.revoke_delta),raw,base,args.trusted_revocations_db,backup,backup_has_0009=backup_has_0009)
        temp.mkdir(mode=0o700)
        for entry in [manifest["database"],*manifest["blobs"]]:
            source=safe_member(backup,entry["path"]);target=temp/entry["path"]
            directory=temp
            for part in PurePosixPath(entry["path"]).parts[:-1]:
                directory=directory/part
                if not directory.exists(): directory.mkdir(mode=0o700)
            # Open final component with O_NOFOLLOW and verify the copied bytes again.
            fd=open_member(backup,entry["path"])
            with os.fdopen(fd,"rb") as reader, os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as writer:
                info=os.fstat(reader.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
                    raise IsolationError("member changed during copy")
                shutil.copyfileobj(reader,writer);writer.flush();os.fsync(writer.fileno())
            if target.stat().st_size!=entry["bytes"] or sha256_file(target)!=entry["sha256"]:
                raise IsolationError("copied member digest differs")
        # A backup on a strict migration prefix is upgraded here, inside the private copy,
        # before the anchor comparison, the delta replay and publication (plan §11).
        source_versions=[m["version"] for m in manifest["migrations"]]
        anchor_installed_on=read_anchor_migration_timestamps(args.trusted_revocations_db) if not backup_has_0009 else None
        applied=apply_missing_migrations(temp/"rsia.sqlite3",source_versions,anchor_installed_on)
        # Re-read the independent anchor immediately before applying/publishing.
        latest_events,latest_namespaces,latest_anchor=verify_delta(Path(args.revoke_delta),raw,base,args.trusted_revocations_db,backup,temp/"rsia.sqlite3",backup_has_0009=backup_has_0009)
        if events!=latest_events or new_namespaces!=latest_namespaces or anchor_receipt["control_plane_digest"]!=latest_anchor["control_plane_digest"]:
            raise IsolationError("trusted anchor changed during restore")
        anchor_receipt=latest_anchor
        replay_delta(temp/"rsia.sqlite3",events)
        upgraded_from=BACKUP_SCHEMA_V2 if manifest["schema_version"]==BACKUP_SCHEMA_V2 else None
        receipt_doc={"schema_version":"rsia.restore_receipt.v3","backup_manifest_sha256":hashlib.sha256(raw).hexdigest(),"replayed_revoke_events":len(events),"isolated":False,"trusted_anchor":anchor_receipt,"receipt_scope":"local_only_not_for_export","new_namespaces":new_namespaces}
        if upgraded_from is not None:
            receipt_doc["upgraded_from"]=upgraded_from
        with os.fdopen(os.open(temp/"restore.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as receipt:
            receipt.write(json.dumps(receipt_doc)+"\n")
            receipt.flush();os.fsync(receipt.fileno())
        if applied:
            # Operator-facing side record; restore.json and the startup gate are unchanged.
            migrations_doc={"schema":MIGRATIONS_RECORD_SCHEMA,"source_versions":source_versions,"applied":applied,"current_versions":KNOWN_MIGRATIONS}
            if upgraded_from is not None:
                migrations_doc["upgraded_from"]=upgraded_from
            with os.fdopen(os.open(temp/"restore.migrations.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as record:
                record.write(json.dumps(migrations_doc)+"\n")
                record.flush();os.fsync(record.fileno())
        if rsia_bin is not None:
            run_restore_scrub(rsia_bin, temp, args.trusted_revocations_db, scrub_timeout)
        if args.trusted_revocations_db is not None:
            # Verify 0009 projection immutable columns against the trusted anchor
            # after Rust backfill and before publication (plan2:A1-03). When a v2
            # backup skips backfill (--defer-scrub or a defective --rsia-bin),
            # any non-empty projection table on the live anchor isolates here.
            restored_projections = read_projection_immutable_facts(
                temp / "rsia.sqlite3", immutable_uri=True
            )
            trusted_projections = read_projection_immutable_facts(
                Path(args.trusted_revocations_db), immutable_uri=False
            )
            if restored_projections != trusted_projections:
                raise IsolationError(
                    "consumed query/alpha/dispatch/accounting facts changed; make a fresh backup"
                )
        for directory,_,_ in os.walk(temp,topdown=False):
            directory_fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(directory_fd)
            finally: os.close(directory_fd)
        publish_exclusive(temp,dest)
    except (IsolationError,OSError,sqlite3.Error,subprocess.SubprocessError,ValueError,KeyError,TypeError) as error:
        shutil.rmtree(temp,ignore_errors=True)
        print(f"ISOLATE {error}; not mounting",file=sys.stderr);return 1
    for ns in new_namespaces:
        # JSON quoting keeps any name on its own line.
        print(f"NEW_NAMESPACE {json.dumps(ns)}")
    print(f"RESTORE_OK events={len(events)} migrations_applied={','.join(str(m['version']) for m in applied) or 'none'}")
    if args.defer_scrub:
        anchor_arg = str(Path(args.trusted_revocations_db).resolve()) if args.trusted_revocations_db else "<trusted-revocations-db>"
        print(
            f"SCRUB_DEFERRED service cannot start until offline scrub completes; "
            f"next run: rsia restore-scrub --data-dir {dest} --trusted-revocations-db {anchor_arg}"
        )
    return 0

if __name__=="__main__":
    os.umask(0o077)
    raise SystemExit(main())
