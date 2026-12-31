//! Read-only view handler for `view.reports.list` (`plan2:AM-27`, `plan2:D-69`,
//! `plan2:D-75`, `plan2:H1-03`, `plan2:H1-04`, `plan2:H1-05`, `plan2:H1-06`,
//! `plan2:RV-137`).
//!
//! Runs inside a single namespace-bound [`evo_storage::views::ReadOnlyTx`]
//! opened from [`ViewContext`] and [`ReadOnlyStore`], pages `view_report_index`
//! in descending `(created_at_ms, seq)` order via row-value keyset predicates,
//! projects 5-field `applicable_config` (with `environment_signature_digest`
//! computed after stripping `id`, `subject`, and `created_at_ms`), marks
//! legacy unsigned reports `environment_unrecorded: true`, flags unknown host
//! models `model_unverified: true`, and emits revoked stubs with zero leakage.

use super::candidates::check_two_stage_revocation;
use super::{
    Key, PAGED, Paged, Row, ViewContext, assemble_page, invalid_cursor, invalid_input,
    page_request, revoked_stub,
};
use evo_core::{Error, Result, canonical_fingerprint, fingerprint};
use evo_storage::views::{ReadOnlyStore, ReadOnlyTx, ViewReportRow};
use serde_json::{Map, Value, json};

fn paged_spec() -> Result<&'static Paged> {
    PAGED
        .iter()
        .find(|entry| entry.name == "view.reports.list")
        .ok_or(Error::Internal)
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn optional_report_kind(object: &Map<String, Value>) -> Result<Option<&str>> {
    match object.get("kind") {
        None => Ok(None),
        Some(value) => {
            let kind = value.as_str().ok_or_else(invalid_input)?;
            match kind {
                "formal" | "descriptive" => Ok(Some(kind)),
                _ => Err(invalid_input()),
            }
        }
    }
}

/// Project the 5-field `applicable_config` object from an environment
/// signature JSON object (`plan2:H1-03`, `plan2:RV-137`).
///
/// `environment_signature_digest` equals
/// `hex(SHA-256(JCS(record minus {id, subject, created_at_ms})))`, so two
/// reports produced under the same environment yield the exact same digest.
pub fn project_applicable_config(env_signature: &Value) -> Result<Value> {
    let map = env_signature
        .as_object()
        .ok_or_else(|| Error::Conflict("report_applicable_config_invalid".into()))?;
    let host_class = map
        .get("host_class")
        .ok_or_else(|| Error::Conflict("report_applicable_config_invalid".into()))?
        .clone();
    let host_model = map
        .get("host_model")
        .ok_or_else(|| Error::Conflict("report_applicable_config_invalid".into()))?
        .clone();
    let exec_profile_digest = map
        .get("execution_profile_sha256")
        .ok_or_else(|| Error::Conflict("report_applicable_config_invalid".into()))?
        .clone();
    let routing_policy_digest = map
        .get("routing_policy_digest")
        .ok_or_else(|| Error::Conflict("report_applicable_config_invalid".into()))?
        .clone();

    let mut stripped = map.clone();
    stripped.remove("id");
    stripped.remove("subject");
    stripped.remove("created_at_ms");
    let environment_signature_digest = canonical_fingerprint(&Value::Object(stripped))?;

    Ok(json!({
        "host_class": host_class,
        "host_model": host_model,
        "exec_profile_digest": exec_profile_digest,
        "routing_policy_digest": routing_policy_digest,
        "environment_signature_digest": environment_signature_digest,
    }))
}

fn is_preprojected_applicable_config(map: &Map<String, Value>) -> bool {
    map.len() == 5
        && map.contains_key("host_class")
        && map.contains_key("host_model")
        && map.contains_key("exec_profile_digest")
        && map.contains_key("routing_policy_digest")
        && map
            .get("environment_signature_digest")
            .and_then(Value::as_str)
            .is_some_and(is_hex64)
}

fn parse_applicable_config(raw_json: &str) -> Result<Option<Value>> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|_| Error::Conflict("report_applicable_config_invalid".into()))?;
    match parsed {
        Value::Null => Ok(None),
        Value::Object(map) => {
            if is_preprojected_applicable_config(&map) {
                Ok(Some(Value::Object(map)))
            } else if map.contains_key("execution_profile_sha256") {
                Ok(Some(project_applicable_config(&Value::Object(map))?))
            } else {
                Err(Error::Conflict("report_applicable_config_invalid".into()))
            }
        }
        _ => Err(Error::Conflict("report_applicable_config_invalid".into())),
    }
}

/// Fail-closed revocation check for a projected report row (`plan2:H1-05`).
async fn is_listed_report_revoked(
    tx: &mut ReadOnlyTx,
    row: &ViewReportRow,
    has_tombstone: bool,
) -> Result<bool> {
    if row.state == "revoked" {
        return Ok(true);
    }
    let formal_phys_id = format!(
        "e05-{}",
        fingerprint(&(row.record_kind.as_str(), row.report_id.as_str()))?
    );
    if tx
        .revocation_dependency("artifact", &row.report_id)
        .await?
        .is_some()
        || tx
            .revocation_dependency("artifact", &formal_phys_id)
            .await?
            .is_some()
    {
        return Ok(true);
    }
    if !has_tombstone {
        return Ok(false);
    }
    let roots = vec![
        ("artifact".to_owned(), row.report_id.clone()),
        ("artifact".to_owned(), formal_phys_id),
        ("report".to_owned(), row.report_id.clone()),
    ];
    match check_two_stage_revocation(tx, &roots).await {
        Ok(revoked) => Ok(revoked),
        Err(_) => Ok(true),
    }
}

fn report_item_json(row: &ViewReportRow) -> Result<Value> {
    let applicable_config = parse_applicable_config(&row.applicable_config_json)?;
    let host_model_unknown = applicable_config
        .as_ref()
        .and_then(|cfg| cfg.get("host_model"))
        .and_then(Value::as_str)
        == Some("unknown");
    let model_unverified = row.model_unverified || host_model_unknown;

    let mut obj = Map::new();
    obj.insert("report_id".into(), Value::String(row.report_id.clone()));
    obj.insert(
        "report_digest".into(),
        Value::String(row.report_digest.clone()),
    );
    obj.insert("record_kind".into(), Value::String(row.record_kind.clone()));
    obj.insert("report_kind".into(), Value::String(row.report_kind.clone()));
    obj.insert("verdict".into(), Value::String(row.verdict.clone()));
    obj.insert("created_at_ms".into(), json!(row.created_at_ms));
    match applicable_config {
        Some(cfg) => {
            obj.insert("applicable_config".into(), cfg);
        }
        None => {
            obj.insert("applicable_config".into(), Value::Null);
            obj.insert("environment_unrecorded".into(), Value::Bool(true));
        }
    }
    obj.insert("model_unverified".into(), Value::Bool(model_unverified));
    if let Some(isolation) = &row.grader_isolation {
        obj.insert("grader_isolation".into(), Value::String(isolation.clone()));
    }
    Ok(Value::Object(obj))
}

/// Execute `view.reports.list` inside a single read-only transaction scoped to
/// `ctx.namespace()` (`plan2:AM-27`, `plan2:D-69`, `plan2:H1-03`, `plan2:H1-04`,
/// `plan2:H1-05`, `plan2:H1-06`).
pub(super) async fn reports_list(
    ctx: &ViewContext,
    store: &ReadOnlyStore,
    request: &Value,
    request_bytes: usize,
    as_of_ms: i64,
) -> Result<Value> {
    let spec = paged_spec()?;
    let page_req = page_request(spec, request, request_bytes, &["kind"])?;
    let object = request.as_object().ok_or_else(invalid_input)?;
    let kind = optional_report_kind(object)?;

    let after = match page_req.after.as_deref() {
        None => None,
        Some([Key::Int(ms), Key::Int(seq)]) => Some((*ms, *seq)),
        Some(_) => return Err(invalid_cursor()),
    };

    let limit = page_req.page_size.checked_add(1).ok_or(Error::Internal)?;
    let mut tx = ctx.begin_read(store).await?;
    let loaded = async {
        let rows = tx.list_reports(kind, after, limit).await?;
        let has_tombstone = if rows.is_empty() {
            false
        } else {
            tx.has_any_tombstone().await?
        };
        let mut pairs = Vec::with_capacity(rows.len());
        for row in rows {
            let revoked = is_listed_report_revoked(&mut tx, &row, has_tombstone).await?;
            pairs.push((row, revoked));
        }
        Ok::<_, Error>(pairs)
    }
    .await;
    tx.close().await?;
    let pairs = loaded?;

    let mut out_rows = Vec::with_capacity(pairs.len());
    for (row, revoked) in pairs {
        let key = vec![Key::Int(row.created_at_ms), Key::Int(row.seq)];
        let item = if revoked {
            revoked_stub(&row.report_id)
        } else {
            report_item_json(&row)?
        };
        out_rows.push(Row { item, key });
    }

    assemble_page(spec, &page_req, out_rows, as_of_ms, Map::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use evo_core::hash;

    #[test]
    fn project_applicable_config_strips_only_id_subject_and_created_at_ms() {
        let base = |id: &str, subj: &str, ts: i64, effort: &str| {
            json!({
                "id": id,
                "created_at_ms": ts,
                "subject": {"kind": "formal_report", "id": subj, "digest": hash(subj.as_bytes())},
                "host_class": "claude-code",
                "host_model": "model-alpha-v1",
                "effort": effort,
                "execution_profile_sha256": hash(b"exec-1"),
                "routing_policy_digest": hash(b"route-1"),
            })
        };
        let p1 = project_applicable_config(&base("envsig-1", "rep-1", 1000, "unknown")).unwrap();
        let p2 = project_applicable_config(&base("envsig-2", "rep-2", 9999, "unknown")).unwrap();
        let p3 = project_applicable_config(&base("envsig-3", "rep-3", 9999, "high")).unwrap();

        assert_eq!(
            p1["environment_signature_digest"],
            p2["environment_signature_digest"]
        );
        assert_ne!(
            p1["environment_signature_digest"],
            p3["environment_signature_digest"]
        );
        assert_eq!(p1.as_object().unwrap().len(), 5);
        assert_eq!(p1["exec_profile_digest"], hash(b"exec-1"));

        // Missing required key fails closed.
        let bad = json!({"host_class": "claude-code", "host_model": "m"});
        assert!(matches!(
            project_applicable_config(&bad),
            Err(Error::Conflict(_))
        ));
    }

    #[test]
    fn parse_applicable_config_handles_null_preprojected_raw_and_rejects_malformed() {
        assert_eq!(parse_applicable_config("null").unwrap(), None);

        let pre = json!({
            "host_class": "reference-host",
            "host_model": "unknown",
            "exec_profile_digest": Value::Null,
            "routing_policy_digest": Value::Null,
            "environment_signature_digest": hash(b"sig-pre"),
        });
        assert_eq!(
            parse_applicable_config(&pre.to_string()).unwrap(),
            Some(pre)
        );

        assert!(matches!(
            parse_applicable_config("{}"),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            parse_applicable_config("123"),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            parse_applicable_config("not-json"),
            Err(Error::Conflict(_))
        ));
    }
}
