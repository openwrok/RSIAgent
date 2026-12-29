//! Normative JSON schema, error-code registry, route manifest, and JCS helpers
//! loaded directly from the checked-in contract files (plan2:D-64, plan2:D-107).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("evo-bridge crate sits two levels below workspace root")
        .to_path_buf()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// RFC 8785 (JCS) canonical JSON serialization for integer/string/bool/null/array/object values.
pub fn jcs_canonical(value: &Value) -> String {
    let mut out = String::new();
    write_jcs(value, &mut out);
    out
}

fn write_jcs(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 sorts object keys by UTF-16 code unit sequence.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs(v, out);
            }
            out.push('}');
        }
    }
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Computes `schema_digests` directly from `crates/evo-storage/migrations/*.sql`
/// without depending on `evo-storage`.
pub fn migration_schema_digests() -> BTreeMap<String, String> {
    let dir = repo_root().join("crates/evo-storage/migrations");
    let mut digests = BTreeMap::new();
    for entry in fs::read_dir(&dir).expect("read migrations dir") {
        let entry = entry.expect("migration dir entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("sql") {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("utf-8 migration filename")
                .to_string();
            let raw = fs::read(&path).expect("read migration sql");
            digests.insert(name, sha256_hex(&raw));
        }
    }
    digests
}

/// Standard JSON Schema Draft 2020-12 keywords recognized by [`SchemaStore`].
/// Any keyword outside this list and the `x-*` registries below causes a hard
/// schema error rather than being silently ignored.
const RECOGNIZED_STANDARD_KEYWORDS: &[&str] = &[
    // Enforced validation keywords:
    "$ref",
    "type",
    "const",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "minItems",
    "maxItems",
    "uniqueItems",
    "prefixItems",
    "items",
    "contains",
    "minProperties",
    "maxProperties",
    "required",
    "propertyNames",
    "properties",
    "patternProperties",
    "additionalProperties",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    // Non-constraining metadata and definition containers:
    "$schema",
    "$defs",
    "title",
    "default",
];

/// Extension (`x-*`) keywords actively enforced by [`SchemaStore`].
const ENFORCED_X_KEYWORDS: &[&str] = &["x-maxBytes"];

/// Known extension (`x-*`) keywords present in the normative route schemas that
/// carry documentation or cross-cutting metadata not enforced by the generic
/// JSON Schema node walker. Each entry documents why it is not enforced here.
pub const KNOWN_UNENFORCED_X_KEYWORDS: &[(&str, &str)] = &[
    (
        "x-anchors",
        "normative specification clause anchor metadata",
    ),
    ("x-cases", "example accept/reject documentation cases"),
    (
        "x-consecutive",
        "cross-element sequential event_index rule; not enforced by generic schema walker",
    ),
    (
        "x-idempotency-preimage",
        "idempotency hash preimage documentation",
    ),
    ("x-known-values", "non-exhaustive advisory value list"),
    ("x-location", "transport parameter location metadata"),
    (
        "x-normalizedForbidden",
        "NFKC/casefold echo-tag documentation; ASCII and fullwidth forms are enforced via `pattern`",
    ),
    ("x-note", "human-readable explanatory note"),
    (
        "x-request-digest-preimage",
        "request digest preimage documentation",
    ),
];

/// Distinguishes ordinary instance validation mismatches from malformed or
/// unsupported schemas so combinators (`not`, `oneOf`, `anyOf`, `if`,
/// `contains`) never swallow schema errors as non-matches.
#[derive(Debug, Clone)]
enum ValidateErr {
    Mismatch(String),
    SchemaError(String),
}

impl ValidateErr {
    fn into_message(self) -> String {
        match self {
            Self::Mismatch(msg) | Self::SchemaError(msg) => msg,
        }
    }
}

fn check_recognized_keywords(
    obj: &serde_json::Map<String, Value>,
    path: &str,
) -> Result<(), ValidateErr> {
    for key in obj.keys() {
        let recognized = RECOGNIZED_STANDARD_KEYWORDS.contains(&key.as_str())
            || ENFORCED_X_KEYWORDS.contains(&key.as_str())
            || KNOWN_UNENFORCED_X_KEYWORDS
                .iter()
                .any(|(known, _)| *known == key.as_str());
        if !recognized {
            return Err(ValidateErr::SchemaError(format!(
                "{path}: unrecognized schema keyword {key:?}"
            )));
        }
    }
    Ok(())
}

/// Loaded JSON Schema store for `docs/phase2/norms/n4-http-routes/schemas/`.
#[derive(Debug, Clone)]
pub struct SchemaStore {
    files: BTreeMap<String, Value>,
}

impl SchemaStore {
    pub fn load_default() -> Self {
        let dir = repo_root().join("docs/phase2/norms/n4-http-routes/schemas");
        let mut files = BTreeMap::new();
        for entry in fs::read_dir(&dir).expect("read n4 schemas dir") {
            let entry = entry.expect("schema entry");
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("utf-8 schema filename")
                    .to_string();
                let raw = fs::read_to_string(&path).expect("read schema json");
                let parsed: Value = serde_json::from_str(&raw)
                    .unwrap_or_else(|e| panic!("invalid JSON in {name}: {e}"));
                files.insert(name, parsed);
            }
        }
        Self { files }
    }

    pub fn validate(&self, schema_file: &str, value: &Value) -> Result<(), String> {
        let schema = self
            .files
            .get(schema_file)
            .ok_or_else(|| format!("unknown schema file: {schema_file}"))?;
        self.validate_node(schema_file, schema, value, "$")
            .map_err(ValidateErr::into_message)
    }

    /// Validates a value against an inline JSON Schema document (used by unit
    /// tests verifying keyword recognition and combinator error propagation).
    pub fn validate_inline(&self, schema: &Value, value: &Value) -> Result<(), String> {
        self.validate_node("<inline>", schema, value, "$")
            .map_err(ValidateErr::into_message)
    }

    /// Walks every loaded normative schema file and verifies that every schema
    /// node uses only recognized keywords, valid `$ref` targets, valid `type`
    /// names, and supported `pattern` / `patternProperties` regexes.
    pub fn audit_all_schemas(&self) -> Result<(), String> {
        for (file, doc) in &self.files {
            self.audit_schema_node(file, doc, file)
                .map_err(ValidateErr::into_message)?;
        }
        Ok(())
    }

    fn audit_schema_node(
        &self,
        current_file: &str,
        schema: &Value,
        path: &str,
    ) -> Result<(), ValidateErr> {
        if schema.is_boolean() {
            return Ok(());
        }
        let Some(obj) = schema.as_object() else {
            return Err(ValidateErr::SchemaError(format!(
                "{path}: schema node is not an object or boolean"
            )));
        };
        check_recognized_keywords(obj, path)?;

        if let Some(reference) = obj.get("$ref") {
            let ref_str = reference.as_str().ok_or_else(|| {
                ValidateErr::SchemaError(format!("{path}: $ref must be a string"))
            })?;
            let _ = self.resolve_ref(current_file, ref_str)?;
        }
        if let Some(expected_type) = obj.get("type") {
            validate_type_keyword(expected_type, path)?;
        }
        if let Some(pattern) = obj.get("pattern") {
            let pat_str = pattern.as_str().ok_or_else(|| {
                ValidateErr::SchemaError(format!("{path}: pattern must be a string"))
            })?;
            let _ = match_schema_pattern(pat_str, "")?;
        }
        if let Some(defs) = obj.get("$defs").and_then(Value::as_object) {
            for (name, sub) in defs {
                self.audit_schema_node(current_file, sub, &format!("{path}.$defs.{name}"))?;
            }
        }
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            for (name, sub) in props {
                self.audit_schema_node(current_file, sub, &format!("{path}.properties.{name}"))?;
            }
        }
        if let Some(pat_props) = obj.get("patternProperties").and_then(Value::as_object) {
            for (pat, sub) in pat_props {
                let _ = match_schema_pattern(pat, "")?;
                self.audit_schema_node(
                    current_file,
                    sub,
                    &format!("{path}.patternProperties[{pat:?}]"),
                )?;
            }
        }
        for key in [
            "items",
            "additionalProperties",
            "contains",
            "not",
            "if",
            "then",
            "propertyNames",
        ] {
            if let Some(sub) = obj.get(key) {
                self.audit_schema_node(current_file, sub, &format!("{path}.{key}"))?;
            }
        }
        for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for (idx, sub) in arr.iter().enumerate() {
                    self.audit_schema_node(current_file, sub, &format!("{path}.{key}[{idx}]"))?;
                }
            }
        }
        Ok(())
    }

    fn resolve_ref<'a>(
        &'a self,
        current_file: &str,
        reference: &str,
    ) -> Result<(&'a str, &'a Value), ValidateErr> {
        let (target_file, pointer) = match reference.split_once('#') {
            Some(("", ptr)) => (current_file, ptr),
            Some((file, ptr)) => (file, ptr),
            None => (reference, ""),
        };
        let (stored_name, doc) = self.files.get_key_value(target_file).ok_or_else(|| {
            ValidateErr::SchemaError(format!("unresolved $ref file: {reference}"))
        })?;
        if pointer.is_empty() {
            return Ok((stored_name.as_str(), doc));
        }
        let resolved = doc.pointer(pointer).ok_or_else(|| {
            ValidateErr::SchemaError(format!("unresolved $ref pointer: {reference}"))
        })?;
        Ok((stored_name.as_str(), resolved))
    }

    fn validate_node(
        &self,
        current_file: &str,
        schema: &Value,
        value: &Value,
        path: &str,
    ) -> Result<(), ValidateErr> {
        if let Some(b) = schema.as_bool() {
            return if b {
                Ok(())
            } else {
                Err(ValidateErr::Mismatch(format!(
                    "{path}: disallowed by false schema"
                )))
            };
        }
        let Some(obj) = schema.as_object() else {
            return Err(ValidateErr::SchemaError(format!(
                "{path}: schema node is not an object"
            )));
        };
        check_recognized_keywords(obj, path)?;

        if let Some(reference) = obj.get("$ref") {
            let ref_str = reference.as_str().ok_or_else(|| {
                ValidateErr::SchemaError(format!("{path}: $ref must be a string"))
            })?;
            let (target_file, target_schema) = self.resolve_ref(current_file, ref_str)?;
            self.validate_node(target_file, target_schema, value, path)?;
        }

        if let Some(expected_type) = obj.get("type") {
            check_type(expected_type, value, path)?;
        }

        if let Some(const_val) = obj.get("const")
            && !json_equals_strict(value, const_val)
        {
            return Err(ValidateErr::Mismatch(format!(
                "{path}: expected const {const_val}, got {value}"
            )));
        }

        if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array)
            && !enum_vals.iter().any(|e| json_equals_strict(value, e))
        {
            return Err(ValidateErr::Mismatch(format!(
                "{path}: value {value} not in enum {enum_vals:?}"
            )));
        }

        if let Some(s) = value.as_str() {
            let char_len = s.chars().count();
            if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
                && (char_len as u64) < min_len
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: string length {char_len} < minLength {min_len}"
                )));
            }
            if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64)
                && (char_len as u64) > max_len
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: string length {char_len} > maxLength {max_len}"
                )));
            }
            if let Some(max_bytes) = obj.get("x-maxBytes").and_then(Value::as_u64)
                && (s.len() as u64) > max_bytes
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: byte length {} > x-maxBytes {max_bytes}",
                    s.len()
                )));
            }
            if let Some(pattern) = obj.get("pattern") {
                let pat_str = pattern.as_str().ok_or_else(|| {
                    ValidateErr::SchemaError(format!("{path}: pattern must be a string"))
                })?;
                if !match_schema_pattern(pat_str, s)? {
                    return Err(ValidateErr::Mismatch(format!(
                        "{path}: string {s:?} failed pattern {pat_str:?}"
                    )));
                }
            }
        }

        if let Some(n) = value.as_number() {
            let as_f = n.as_f64().ok_or_else(|| {
                ValidateErr::Mismatch(format!("{path}: non-representable number {n}"))
            })?;
            if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
                && as_f < min
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: number {n} < minimum {min}"
                )));
            }
            if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
                && as_f > max
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: number {n} > maximum {max}"
                )));
            }
        }

        if let Some(arr) = value.as_array() {
            if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
                && (arr.len() as u64) < min_items
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: array len {} < minItems {min_items}",
                    arr.len()
                )));
            }
            if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
                && (arr.len() as u64) > max_items
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: array len {} > maxItems {max_items}",
                    arr.len()
                )));
            }
            if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for i in 0..arr.len() {
                    for j in (i + 1)..arr.len() {
                        if json_equals_strict(&arr[i], &arr[j]) {
                            return Err(ValidateErr::Mismatch(format!(
                                "{path}: duplicate array item at indices {i} and {j}"
                            )));
                        }
                    }
                }
            }
            let prefix_len = if let Some(prefix_items) =
                obj.get("prefixItems").and_then(Value::as_array)
            {
                for (idx, (item, subschema)) in arr.iter().zip(prefix_items.iter()).enumerate() {
                    self.validate_node(current_file, subschema, item, &format!("{path}[{idx}]"))?;
                }
                prefix_items.len()
            } else {
                0
            };
            if let Some(items_schema) = obj.get("items") {
                for (idx, item) in arr.iter().enumerate().skip(prefix_len) {
                    self.validate_node(
                        current_file,
                        items_schema,
                        item,
                        &format!("{path}[{idx}]"),
                    )?;
                }
            }
            if let Some(contains_schema) = obj.get("contains") {
                let mut any_ok = false;
                for (idx, item) in arr.iter().enumerate() {
                    match self.validate_node(
                        current_file,
                        contains_schema,
                        item,
                        &format!("{path}[{idx}]"),
                    ) {
                        Ok(()) => {
                            any_ok = true;
                        }
                        Err(ValidateErr::Mismatch(_)) => {}
                        Err(err @ ValidateErr::SchemaError(_)) => return Err(err),
                    }
                }
                if !any_ok {
                    return Err(ValidateErr::Mismatch(format!(
                        "{path}: array did not satisfy contains constraint"
                    )));
                }
            }
            if let Some(max_bytes) = obj.get("x-maxBytes").and_then(Value::as_u64) {
                let bytes = jcs_canonical(value).len() as u64;
                if bytes > max_bytes {
                    return Err(ValidateErr::Mismatch(format!(
                        "{path}: JCS byte len {bytes} > x-maxBytes {max_bytes}"
                    )));
                }
            }
        }

        if let Some(map) = value.as_object() {
            if let Some(min_props) = obj.get("minProperties").and_then(Value::as_u64)
                && (map.len() as u64) < min_props
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: object properties {} < minProperties {min_props}",
                    map.len()
                )));
            }
            if let Some(max_props) = obj.get("maxProperties").and_then(Value::as_u64)
                && (map.len() as u64) > max_props
            {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: object properties {} > maxProperties {max_props}",
                    map.len()
                )));
            }
            if let Some(required) = obj.get("required").and_then(Value::as_array) {
                for key in required {
                    let key_str = key.as_str().ok_or_else(|| {
                        ValidateErr::SchemaError(format!("{path}: required entry must be a string"))
                    })?;
                    if !map.contains_key(key_str) {
                        return Err(ValidateErr::Mismatch(format!(
                            "{path}: missing required key {key_str:?}"
                        )));
                    }
                }
            }
            if let Some(prop_names) = obj.get("propertyNames") {
                for key in map.keys() {
                    self.validate_node(
                        current_file,
                        prop_names,
                        &Value::String(key.clone()),
                        &format!("{path}.<key:{key}>"),
                    )?;
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            let pat_props = obj.get("patternProperties").and_then(Value::as_object);
            let additional = obj.get("additionalProperties");
            for (k, v) in map {
                let mut matched = false;
                if let Some(p_map) = props
                    && let Some(sub) = p_map.get(k)
                {
                    matched = true;
                    self.validate_node(current_file, sub, v, &format!("{path}.{k}"))?;
                }
                if let Some(pp_map) = pat_props {
                    for (pat, sub) in pp_map {
                        if match_schema_pattern(pat, k)? {
                            matched = true;
                            self.validate_node(current_file, sub, v, &format!("{path}.{k}"))?;
                        }
                    }
                }
                if !matched && let Some(add_schema) = additional {
                    self.validate_node(current_file, add_schema, v, &format!("{path}.{k}"))?;
                }
            }
            if let Some(max_bytes) = obj.get("x-maxBytes").and_then(Value::as_u64) {
                let bytes = jcs_canonical(value).len() as u64;
                if bytes > max_bytes {
                    return Err(ValidateErr::Mismatch(format!(
                        "{path}: object JCS byte len {bytes} > x-maxBytes {max_bytes}"
                    )));
                }
            }
        }

        if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
            for sub in all_of {
                self.validate_node(current_file, sub, value, path)?;
            }
        }

        if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
            let mut errs = Vec::new();
            let mut ok = false;
            for sub in any_of {
                match self.validate_node(current_file, sub, value, path) {
                    Ok(()) => {
                        ok = true;
                    }
                    Err(ValidateErr::Mismatch(e)) => errs.push(e),
                    Err(err @ ValidateErr::SchemaError(_)) => return Err(err),
                }
            }
            if !ok {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: failed all anyOf branches: {errs:?}"
                )));
            }
        }

        if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
            let mut matched = 0usize;
            for sub in one_of {
                match self.validate_node(current_file, sub, value, path) {
                    Ok(()) => matched += 1,
                    Err(ValidateErr::Mismatch(_)) => {}
                    Err(err @ ValidateErr::SchemaError(_)) => return Err(err),
                }
            }
            if matched != 1 {
                return Err(ValidateErr::Mismatch(format!(
                    "{path}: expected exactly 1 oneOf branch, matched {matched}"
                )));
            }
        }

        if let Some(not_schema) = obj.get("not") {
            match self.validate_node(current_file, not_schema, value, path) {
                Ok(()) => {
                    return Err(ValidateErr::Mismatch(format!(
                        "{path}: matched forbidden `not` schema"
                    )));
                }
                Err(ValidateErr::Mismatch(_)) => {}
                Err(err @ ValidateErr::SchemaError(_)) => return Err(err),
            }
        }

        if let Some(if_schema) = obj.get("if") {
            match self.validate_node(current_file, if_schema, value, path) {
                Ok(()) => {
                    if let Some(then_schema) = obj.get("then") {
                        self.validate_node(current_file, then_schema, value, path)?;
                    }
                }
                Err(ValidateErr::Mismatch(_)) => {}
                Err(err @ ValidateErr::SchemaError(_)) => return Err(err),
            }
        }

        Ok(())
    }
}

fn validate_type_keyword(expected: &Value, path: &str) -> Result<(), ValidateErr> {
    let is_valid = |ty: &str| {
        matches!(
            ty,
            "null" | "boolean" | "string" | "array" | "object" | "integer" | "number"
        )
    };
    if let Some(ty) = expected.as_str() {
        if !is_valid(ty) {
            return Err(ValidateErr::SchemaError(format!(
                "{path}: unknown JSON Schema type {ty:?}"
            )));
        }
        return Ok(());
    }
    if let Some(types) = expected.as_array() {
        for item in types {
            let Some(ty) = item.as_str() else {
                return Err(ValidateErr::SchemaError(format!(
                    "{path}: type array entry must be a string"
                )));
            };
            if !is_valid(ty) {
                return Err(ValidateErr::SchemaError(format!(
                    "{path}: unknown JSON Schema type {ty:?}"
                )));
            }
        }
        return Ok(());
    }
    Err(ValidateErr::SchemaError(format!(
        "{path}: type keyword must be a string or array of strings"
    )))
}

fn check_type(expected: &Value, value: &Value, path: &str) -> Result<(), ValidateErr> {
    validate_type_keyword(expected, path)?;
    let matches_one = |ty: &str| match ty {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => {
            // Wire floats like 2.0 must fail strict integer checks (plan2:D-64).
            value.as_number().is_some_and(|n| n.is_i64() || n.is_u64())
        }
        "number" => value.is_number(),
        _ => false,
    };
    if let Some(ty) = expected.as_str() {
        if !matches_one(ty) {
            return Err(ValidateErr::Mismatch(format!(
                "{path}: expected type {ty}, got {value}"
            )));
        }
    } else if let Some(types) = expected.as_array()
        && !types.iter().filter_map(Value::as_str).any(matches_one)
    {
        return Err(ValidateErr::Mismatch(format!(
            "{path}: expected one of types {types:?}, got {value}"
        )));
    }
    Ok(())
}

/// Strict equality that distinguishes integer `2` from float `2.0`.
fn json_equals_strict(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                ia == ib
            } else if let (Some(ua), Some(ub)) = (na.as_u64(), nb.as_u64()) {
                ua == ub
            } else {
                na == nb && na.is_f64() == nb.is_f64()
            }
        }
        _ => a == b,
    }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_non_whitespace_char(ch: char) -> bool {
    !matches!(
        ch,
        '\t'..='\r'
            | ' '
            | '\u{0085}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

fn fold_echo_tag_char(ch: char) -> char {
    match ch {
        '＜' => '<',
        '＞' => '>',
        '／' => '/',
        '＿' => '_',
        'Ａ'..='Ｚ' => ((ch as u32 - 'Ａ' as u32) as u8 + b'a') as char,
        'ａ'..='ｚ' => ((ch as u32 - 'ａ' as u32) as u8 + b'a') as char,
        'A'..='Z' => ch.to_ascii_lowercase(),
        other => other,
    }
}

fn matches_echo_tag_pattern(s: &str) -> bool {
    let folded: String = s.chars().map(fold_echo_tag_char).collect();
    [
        "<rsia_memory_context",
        "<rsia_skill_context",
        "<rsia_notice",
        "</rsia_memory_context>",
        "</rsia_skill_context>",
        "</rsia_notice>",
    ]
    .iter()
    .any(|tag| folded.contains(tag))
}

fn match_schema_pattern(pattern: &str, s: &str) -> Result<bool, ValidateErr> {
    let matched = match pattern {
        r"^([0-9a-f]{40}|unknown)(?![\s\S])" => s == "unknown" || is_lower_hex(s, 40),
        r"^([0-9a-f]{64}|none)(?![\s\S])" => s == "none" || is_lower_hex(s, 64),
        r"^[0-9a-f]{32}(?![\s\S])" => is_lower_hex(s, 32),
        r"^[0-9a-f]{64}(?![\s\S])" => is_lower_hex(s, 64),
        r"^[A-Za-z0-9._:-]+(?![\s\S])" => {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        }
        r"^[a-z0-9-]{1,32}(?![\s\S])" => {
            (1..=32).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }
        r"^[a-z0-9_]+(\.[a-z0-9_]+)?(?![\s\S])" => {
            let is_seg = |seg: &str| {
                !seg.is_empty()
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            };
            match s.split_once('.') {
                Some((a, b)) => !b.contains('.') && is_seg(a) && is_seg(b),
                None => is_seg(s),
            }
        }
        r"^[0-9]{4}_[a-z0-9_]+\.sql(?![\s\S])" => {
            if let Some(stem) = s.strip_suffix(".sql")
                && stem.len() >= 6
            {
                let bytes = stem.as_bytes();
                bytes[0..4].iter().all(u8::is_ascii_digit)
                    && bytes[4] == b'_'
                    && bytes[5..]
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            } else {
                false
            }
        }
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z(?![\s\S])" => {
            let b = s.as_bytes();
            b.len() == 20
                && b[0..4].iter().all(u8::is_ascii_digit)
                && b[4] == b'-'
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[7] == b'-'
                && b[8..10].iter().all(u8::is_ascii_digit)
                && b[10] == b'T'
                && b[11..13].iter().all(u8::is_ascii_digit)
                && b[13] == b':'
                && b[14..16].iter().all(u8::is_ascii_digit)
                && b[16] == b':'
                && b[17..19].iter().all(u8::is_ascii_digit)
                && b[19] == b'Z'
        }
        r"^rec_[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("rec_").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^lin_[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("lin_").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^thr_[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("thr_").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^snap_[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("snap_").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^rcpt_[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("rcpt_").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^macc-[0-9a-f]{32}(?![\s\S])" => {
            s.strip_prefix("macc-").is_some_and(|r| is_lower_hex(r, 32))
        }
        r"^sess:" => s.starts_with("sess:"),
        r"^(sess:|@session(?![\s\S]))" => s.starts_with("sess:") || s == "@session",
        r"^active_capacity_skipped:" => s.starts_with("active_capacity_skipped:"),
        r"[^\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]" => {
            s.chars().any(is_non_whitespace_char)
        }
        r"\u0000" => s.contains('\0'),
        r#"^<rsia_memory_context watermark="rsia-derived:[0-9a-f]{64}">\n[\s\S]*\n</rsia_memory_context>(?![\s\S])"# => {
            if let Some(rest) = s.strip_prefix(r#"<rsia_memory_context watermark="rsia-derived:"#)
                && rest.len() >= 64 + 3 + "\n</rsia_memory_context>".len()
            {
                let (hex, tail) = rest.split_at(64);
                is_lower_hex(hex, 64)
                    && tail.starts_with("\">\n")
                    && tail.ends_with("\n</rsia_memory_context>")
            } else {
                false
            }
        }
        r"^(echo_[a-z_]+(:.+)?|(orphan_tool_result|candidates_truncated|output_tripwire|human_record_protected|lineage_restarted|active_capacity_skipped|fragment_budget_skipped):.+|code_round_skipped)(?![\s\S])" => {
            if s == "code_round_skipped" {
                true
            } else if let Some(rest) = s.strip_prefix("echo_") {
                match rest.split_once(':') {
                    Some((name, detail)) => {
                        !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                            && !detail.is_empty()
                    }
                    None => {
                        !rest.is_empty()
                            && rest.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    }
                }
            } else {
                [
                    "orphan_tool_result:",
                    "candidates_truncated:",
                    "output_tripwire:",
                    "human_record_protected:",
                    "lineage_restarted:",
                    "active_capacity_skipped:",
                    "fragment_budget_skipped:",
                ]
                .iter()
                .any(|prefix| s.strip_prefix(prefix).is_some_and(|d| !d.is_empty()))
            }
        }
        r"[<＜][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][mMｍＭ][eEｅＥ][mMｍＭ][oOｏＯ][rRｒＲ][yYｙＹ][_＿][cCｃＣ][oOｏＯ][nNｎＮ][tTｔＴ][eEｅＥ][xXｘＸ][tTｔＴ]|[<＜][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][sSｓＳ][kKｋＫ][iIｉＩ][lLｌＬ][lLｌＬ][_＿][cCｃＣ][oOｏＯ][nNｎＮ][tTｔＴ][eEｅＥ][xXｘＸ][tTｔＴ]|[<＜][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][nNｎＮ][oOｏＯ][tTｔＴ][iIｉＩ][cCｃＣ][eEｅＥ]|[<＜][/／][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][mMｍＭ][eEｅＥ][mMｍＭ][oOｏＯ][rRｒＲ][yYｙＹ][_＿][cCｃＣ][oOｏＯ][nNｎＮ][tTｔＴ][eEｅＥ][xXｘＸ][tTｔＴ][>＞]|[<＜][/／][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][sSｓＳ][kKｋＫ][iIｉＩ][lLｌＬ][lLｌＬ][_＿][cCｃＣ][oOｏＯ][nNｎＮ][tTｔＴ][eEｅＥ][xXｘＸ][tTｔＴ][>＞]|[<＜][/／][rRｒＲ][sSｓＳ][iIｉＩ][aAａＡ][_＿][nNｎＮ][oOｏＯ][tTｔＴ][iIｉＩ][cCｃＣ][eEｅＥ][>＞]" => {
            matches_echo_tag_pattern(s)
        }
        other => {
            return Err(ValidateErr::SchemaError(format!(
                "unsupported schema regex pattern: {other:?}"
            )));
        }
    };
    Ok(matched)
}

#[derive(Debug, Clone)]
pub struct ErrorCodeEntry {
    pub http_status: Option<u16>,
    pub interfaces: BTreeSet<String>,
}

/// Parsed registry from `governance/error-codes.toml` (plan2:D-107).
#[derive(Debug, Clone)]
pub struct ErrorCodeRegistry {
    entries: BTreeMap<String, ErrorCodeEntry>,
}

impl ErrorCodeRegistry {
    pub fn load_default() -> Self {
        let path = repo_root().join("governance/error-codes.toml");
        let raw = fs::read_to_string(&path).expect("read governance/error-codes.toml");
        Self::parse(&raw)
    }

    fn parse(raw: &str) -> Self {
        let mut entries = BTreeMap::new();
        let mut cur_code: Option<String> = None;
        let mut cur_status: Option<Option<u16>> = None;
        let mut cur_interfaces: Option<BTreeSet<String>> = None;
        let mut in_subtable = false;

        let flush = |entries: &mut BTreeMap<String, ErrorCodeEntry>,
                     code: &mut Option<String>,
                     status: &mut Option<Option<u16>>,
                     interfaces: &mut Option<BTreeSet<String>>| {
            if let Some(c) = code.take() {
                let st = status.take().expect("error code missing http_status");
                let ifaces = interfaces.take().unwrap_or_default();
                entries.insert(
                    c,
                    ErrorCodeEntry {
                        http_status: st,
                        interfaces: ifaces,
                    },
                );
            }
        };

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "[[codes]]" {
                flush(
                    &mut entries,
                    &mut cur_code,
                    &mut cur_status,
                    &mut cur_interfaces,
                );
                in_subtable = false;
                continue;
            }
            if trimmed.starts_with('[') {
                in_subtable = true;
                continue;
            }
            if in_subtable {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let key = key.trim();
                let val = val.trim();
                match key {
                    "code" => {
                        cur_code = Some(parse_toml_string(val));
                    }
                    "http_status" => {
                        if val == "\"none\"" {
                            cur_status = Some(None);
                        } else {
                            let parsed: u16 = val
                                .parse()
                                .unwrap_or_else(|e| panic!("invalid http_status {val}: {e}"));
                            cur_status = Some(Some(parsed));
                        }
                    }
                    "interfaces" => {
                        cur_interfaces = Some(parse_toml_string_array(val));
                    }
                    _ => {}
                }
            }
        }
        flush(
            &mut entries,
            &mut cur_code,
            &mut cur_status,
            &mut cur_interfaces,
        );
        Self { entries }
    }

    pub fn validate_error(
        &self,
        route: &str,
        status: u16,
        body: &Value,
        schemas: &SchemaStore,
    ) -> Result<(), String> {
        schemas.validate("error-body.schema.json", body)?;
        let code = body
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .ok_or_else(|| "missing error.code".to_string())?;
        let entry = self
            .entries
            .get(code)
            .ok_or_else(|| format!("unregistered error code: {code}"))?;
        if entry.http_status != Some(status) {
            return Err(format!(
                "error code {code} expects HTTP status {:?}, got {status}",
                entry.http_status
            ));
        }
        let allowed = entry.interfaces.contains(route)
            || entry.interfaces.contains("all-routes")
            || (route != "GET /healthz" && entry.interfaces.contains("all-authenticated-routes"))
            || (route.starts_with("POST ") && entry.interfaces.contains("all-body-routes"))
            || (code == "payload_too_large"
                && matches!(route, "GET /healthz" | "GET /v1/health" | "GET /v2/health"));
        if !allowed {
            return Err(format!(
                "error code {code} is not registered for route {route} (allowed: {:?})",
                entry.interfaces
            ));
        }
        Ok(())
    }
}

fn parse_toml_string(val: &str) -> String {
    serde_json::from_str::<String>(val)
        .unwrap_or_else(|e| panic!("invalid TOML string literal {val}: {e}"))
}

fn parse_toml_string_array(val: &str) -> BTreeSet<String> {
    let items: Vec<String> = serde_json::from_str(val)
        .unwrap_or_else(|e| panic!("invalid TOML string array {val}: {e}"));
    items.into_iter().collect()
}

pub fn load_routes_manifest() -> BTreeSet<(String, String)> {
    let path = repo_root().join("docs/phase2/norms/n4-http-routes/routes.json");
    let raw = fs::read_to_string(&path).expect("read n4 routes.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse n4 routes.json");
    let mut routes = BTreeSet::new();
    for item in doc["routes"].as_array().expect("routes array") {
        let method = item["method"].as_str().expect("route method").to_string();
        let path = item["path"].as_str().expect("route path").to_string();
        routes.insert((method, path));
    }
    routes
}

pub fn load_capture_cli_routes() -> BTreeSet<(String, String)> {
    let path = repo_root().join("docs/phase2/norms/n8-client-local-formats/cli.json");
    let raw = fs::read_to_string(&path).expect("read n8 cli.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse n8 cli.json");
    let mut routes = BTreeSet::new();
    for entry in doc["commands"]["rsia capture"]["routes"]
        .as_array()
        .expect("capture routes array")
    {
        let s = entry.as_str().expect("route string");
        let (method, path) = s.split_once(' ').expect("METHOD /path");
        routes.insert((method.to_string(), path.to_string()));
    }
    routes
}
