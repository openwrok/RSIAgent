use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Verifies that opening an archived database leaves every historical object
/// intact without pinning the total table count of later migrations.
pub fn assert_historical_objects_preserved(historical: &Value, current: &Value) {
    let hist_tables = historical["tables"]
        .as_array()
        .expect("historical catalog must carry tables");
    let curr_tables = current["tables"]
        .as_array()
        .expect("current catalog must carry tables");
    assert!(
        !hist_tables.is_empty(),
        "historical catalog must contain at least one table"
    );

    let curr_by_name: BTreeMap<&str, &Value> = curr_tables
        .iter()
        .map(|entry| (entry[0].as_str().unwrap(), entry))
        .collect();
    assert_eq!(
        curr_by_name.len(),
        curr_tables.len(),
        "current catalog has duplicate table names"
    );

    let mut historical_names = BTreeSet::new();
    for hist_table in hist_tables {
        let name = hist_table[0].as_str().unwrap();
        assert!(
            historical_names.insert(name),
            "historical catalog has duplicate table {name}"
        );
        let curr_table = curr_by_name
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("historical table {name} disappeared after open"));
        assert_eq!(
            curr_table[1], hist_table[1],
            "historical table {name} metadata changed after open"
        );
        if name == "_sqlx_migrations" {
            let curr_rows = curr_table[2].as_array().unwrap();
            for hist_row in hist_table[2].as_array().unwrap() {
                assert!(
                    curr_rows.contains(hist_row),
                    "historical _sqlx_migrations row disappeared or changed: {hist_row}"
                );
            }
        } else {
            assert_eq!(
                curr_table[2], hist_table[2],
                "historical table {name} rows changed after open"
            );
        }
    }

    // Any table added by migrations after the archive must start empty.
    for curr_table in curr_tables {
        let name = curr_table[0].as_str().unwrap();
        if !historical_names.contains(name) {
            assert!(
                curr_table[2].as_array().unwrap().is_empty(),
                "migration-added table {name} was not empty after open: {curr_table}"
            );
        }
    }

    if let Some(hist_xinfo) = historical.get("xinfo").and_then(Value::as_array) {
        let curr_xinfo = current["xinfo"]
            .as_array()
            .expect("current catalog must carry xinfo when historical catalog does");
        let curr_xinfo_by_name: BTreeMap<&str, &Value> = curr_xinfo
            .iter()
            .map(|entry| (entry[0].as_str().unwrap(), entry))
            .collect();
        for entry in hist_xinfo {
            let name = entry[0].as_str().unwrap();
            let curr_entry = curr_xinfo_by_name
                .get(name)
                .copied()
                .unwrap_or_else(|| panic!("historical xinfo for {name} disappeared after open"));
            assert_eq!(
                curr_entry, entry,
                "historical xinfo for {name} changed after open"
            );
        }
    }

    let hist_schema = historical["schema"]
        .as_array()
        .expect("historical catalog must carry schema");
    let curr_schema = current["schema"]
        .as_array()
        .expect("current catalog must carry schema");
    for entry in hist_schema {
        assert!(
            curr_schema.contains(entry),
            "historical schema object disappeared or changed after open: {entry}"
        );
    }

    if let Some(hist_pins) = historical.get("raw_object_sha256") {
        assert_eq!(
            current.get("raw_object_sha256"),
            Some(hist_pins),
            "historical raw_object_sha256 changed after open"
        );
    }
}
