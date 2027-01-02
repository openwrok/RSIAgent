//! Extended layer sets for later catalogs (plan2:A4-01, plan2:LC-06b).
use evo_core::evaluation::config_precedence_generator::*;
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::evaluation::{ControlledTaskCommitmentV1, DataUse};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

// Taken from the catalog as it was before the extension: every commitment,
// material, answer, cluster id, use and anchor, without the source digests.
const CURRENT_CATALOG_PIN: &str =
    "2639d8796516952064a53f25fd6cfbc11446710de5a046eb0ebe92539e151f51";

fn task_selector(task: &ControlledTaskCommitmentV1) -> Value {
    let parts: Vec<&str> = task.task_id.split('-').collect();
    json!({"template":parts[0],"layer_count":parts[1][1..].parse::<u64>().unwrap(),
        "key_type":parts[2],"placement":parts[3],"seed":parts[4][1..].parse::<u64>().unwrap()})
}

fn cluster_digest(template: Template, layers: Layers, key: KeyType) -> String {
    evo_core::canonical_fingerprint(&json!({
        "domain":"rsia.controlled_task_cluster.v1","profile_id":"config_precedence.v1",
        "template_id":template.template_id(),"layer_combination":layers.names(),
        "key_type":key.registration(),
    }))
    .unwrap()
}

fn extended_sets() -> Vec<Layers> {
    Layers::all()
        .filter(|set| matches!(set, Layers::Extended(_)))
        .collect()
}

fn every_extended_selector() -> Vec<ClosedCaseSelector> {
    let mut all = Vec::new();
    for template in TEMPLATES {
        for layer_count in extended_sets() {
            for key_type in KEY_TYPES {
                for placement in PLACEMENTS {
                    for seed in SEEDS {
                        all.push(ClosedCaseSelector::Task {
                            template,
                            layer_count,
                            key_type,
                            placement,
                            seed,
                        });
                    }
                }
            }
        }
    }
    all
}

#[test]
fn current_catalog_is_unchanged() {
    let (profile, materials) = build_descriptive_catalog().unwrap();
    assert_eq!(profile.task_commitments.len(), 180);
    let rows: Vec<Value> = profile
        .task_commitments
        .iter()
        .map(|task| {
            let case = generate_case(parse_case_selector(&task_selector(task)).unwrap()).unwrap();
            json!({"commitment":task,"material":case.material(),
                "answer":oracle_answer(&case).unwrap(),
                "cluster":profile.registered_cluster_id_against(&materials, &task.task_id).unwrap()})
        })
        .collect();
    let all = json!({"rows":rows,"tasks":materials.task_materials,
        "anchors":materials.anchor_materials,"catalog":profile.template_catalog_digest,
        "anchor_digest":profile.anchor_material_digest,"layer_order":profile.layer_order});
    assert_eq!(
        evo_core::canonical_fingerprint(&all).unwrap(),
        CURRENT_CATALOG_PIN
    );
}

#[test]
fn clusters_cover_both_later_catalogs_beside_the_current_one() {
    let (profile, materials) = build_descriptive_catalog().unwrap();
    let current: BTreeSet<String> = profile
        .task_commitments
        .iter()
        .map(|task| {
            profile
                .registered_cluster_id_against(&materials, &task.task_id)
                .unwrap()
        })
        .collect();
    assert_eq!(current.len(), 30);
    let (mut own, mut extended) = (BTreeSet::new(), BTreeSet::new());
    for set in Layers::all() {
        for template in TEMPLATES {
            for key in KEY_TYPES {
                let digest = cluster_digest(template, set, key);
                let inserted = match set {
                    Layers::Extended(_) => extended.insert(digest),
                    _ => own.insert(digest),
                };
                assert!(inserted, "two layer sets share a cluster");
            }
        }
    }
    // The local digest rule is the registered one.
    assert_eq!(own, current);
    assert_eq!(extended.len(), 360);
    assert!(extended.is_disjoint(&current));
    // 27 + 24 for A-4 and 177 x 1 for promotion, all beside the current 30.
    assert!(extended.len() >= 27 + 24 + 177);
}

#[test]
fn task_ids_are_unique_across_old_and_new() {
    let (profile, _) = build_descriptive_catalog().unwrap();
    let mut ids: BTreeSet<String> = profile
        .task_commitments
        .iter()
        .map(|task| task.task_id.clone())
        .collect();
    for selector in every_extended_selector() {
        assert!(ids.insert(generate_case(selector).unwrap().task_id().into()));
    }
    assert_eq!(ids.len(), 180 + 24 * 90);
}

#[test]
fn extended_cases_are_deterministic_and_unambiguous() {
    for selector in every_extended_selector() {
        let case = generate_case(selector).unwrap();
        assert_eq!(case.material(), generate_case(selector).unwrap().material());
        let ClosedCaseSelector::Task {
            template,
            layer_count,
            key_type,
            placement,
            ..
        } = selector
        else {
            unreachable!()
        };
        // The stated order is a subsequence of the one global order.
        let names = layer_count.names();
        let ranks: Vec<usize> = names
            .iter()
            .map(|name| LAYER_ORDER.iter().position(|n| n == name).unwrap())
            .collect();
        assert!(ranks.len() >= 2 && ranks.windows(2).all(|r| r[0] < r[1]));
        assert_eq!(case.material()["layers"], json!(names));
        let mut values = Vec::new();
        for (file, layer) in case.files().iter().zip(names) {
            assert_eq!(file.logical_id(), *layer);
            assert_eq!(file.components().join("/"), file.source_path());
            let document = decode_config_document(template, file.raw_utf8().as_bytes()).unwrap();
            let mut node = Some(&document);
            for segment in case.query_segments() {
                node = node.and_then(|n| n.get(*segment));
            }
            values.extend(node.cloned());
        }
        assert_eq!(case.files().len(), names.len());
        // No two layers hold the same non-boolean value, so order is observable.
        if key_type != KeyType::B {
            let distinct: BTreeSet<String> = values.iter().map(Value::to_string).collect();
            assert_eq!(distinct.len(), values.len());
        }
        let answer = oracle_answer(&case).unwrap();
        let source = match placement {
            Placement::Z => Value::Null,
            Placement::M => json!(names[names.len() - 1]),
            Placement::E if key_type == KeyType::H => json!(names[1]),
            Placement::E => json!(names[0]),
        };
        assert_eq!(answer.source_layer, source);
    }
}

#[test]
fn selector_forms_accept_exactly_one_spelling_per_set() {
    let base = json!({"template":"F","key_type":"B","placement":"E","seed":0});
    let with = |field: &str, value: Value| {
        let mut selector = base.clone();
        selector[field] = value;
        parse_case_selector(&selector)
    };
    for set in extended_sets() {
        let parsed = with("layers", json!(set.names())).unwrap();
        assert!(
            matches!(parsed, ClosedCaseSelector::Task { layer_count, .. } if layer_count == set)
        );
    }
    for (count, set) in [(2, Layers::L2), (3, Layers::L3)] {
        let parsed = with("layer_count", json!(count)).unwrap();
        assert!(
            matches!(parsed, ClosedCaseSelector::Task { layer_count, .. } if layer_count == set)
        );
        // This catalog's sets keep their one spelling.
        assert!(with("layers", json!(set.names())).is_err());
    }
    for bad in [
        json!([]),
        json!(["local"]),
        json!(["defaults", "local"]),
        json!(["local", "local"]),
        json!(["local", "system"]),
        json!(["local", 1]),
        json!("local"),
        Value::Null,
    ] {
        assert!(with("layers", bad.clone()).is_err(), "{bad}");
    }
    for count in [json!(4), json!(5)] {
        assert!(with("layer_count", count).is_err());
    }
    let both = json!({"template":"F","key_type":"B","placement":"E","seed":0,
        "layer_count":2,"layers":["local","defaults"]});
    assert!(parse_case_selector(&both).is_err());
    assert!(parse_case_selector(&base).is_err());
}

#[test]
fn only_extended_clusters_take_a_catalog_assigned_use() {
    let selector = |layer_count| ClosedCaseSelector::Task {
        template: Template::F,
        layer_count,
        key_type: KeyType::B,
        placement: Placement::E,
        seed: Seed::Zero,
    };
    let mut uses = BTreeMap::new();
    for set in extended_sets() {
        uses.insert(set.code(), generate_case(selector(set)).unwrap().data_use());
        for data_use in [DataUse::Development, DataUse::AcceptanceEpoch] {
            let case = generate_case_for_use(selector(set), data_use).unwrap();
            assert_eq!(case.data_use(), data_use);
            assert_eq!(case.material()["data_use"], json!(data_use));
        }
        for data_use in [DataUse::ReplayTrain, DataUse::ReplaySelect] {
            assert!(generate_case_for_use(selector(set), data_use).is_err());
        }
    }
    assert_eq!(uses.len(), 24);
    assert!(uses.values().all(|u| *u == DataUse::AcceptanceEpoch));
    for set in LAYER_COUNTS {
        assert!(generate_case_for_use(selector(set), DataUse::Development).is_err());
    }
    assert!(
        generate_case_for_use(
            ClosedCaseSelector::Anchor(Anchor::False),
            DataUse::Development
        )
        .is_err()
    );
}
