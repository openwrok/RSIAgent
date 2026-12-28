//! `ResolvedBundleV4` against the checked-in vectors (plan2:AM-48,
//! plan2:D-107, plan2:A1-18). V3 bytes are pinned here as well.
use evo_core::contract::*;
use evo_core::memory_policy::{MemoryPolicyPatch, MemoryPolicyV1};
use evo_core::{Error, hash};
use serde_json::{Value, json};
use std::collections::BTreeSet;

macro_rules! vector {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../conformance-vectors/resolved-bundle/",
            $name,
            ".json"
        )))
        .unwrap()
    };
}

fn take<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap()
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

/// The frozen profile content has no `Deserialize`; mirror it field by field.
fn baseline(v: &Value) -> FrozenCompilerProfileContentV2 {
    assert_eq!(v["dependencies"], json!([]));
    FrozenCompilerProfileContentV2 {
        id: text(&v["id"]),
        schema_version: text(&v["schema_version"]),
        namespace: text(&v["namespace"]),
        profile_id: text(&v["profile_id"]),
        version: v["version"].as_u64().unwrap(),
        host_registration_id: text(&v["host_registration_id"]),
        provider_registration_id: text(&v["provider_registration_id"]),
        resource_instrumentation_id: take(&v["resource_instrumentation_id"]),
        system_snapshot: take(&v["system_snapshot"]),
        capabilities: take(&v["capabilities"]),
        environment_digest: text(&v["environment_digest"]),
        baseline_skill: take(&v["baseline_skill"]),
        baseline_strategy: take(&v["baseline_strategy"]),
        dependencies: vec![],
        purpose: take(&v["purpose"]),
        application_order: take(&v["application_order"]),
        authorized_by: text(&v["authorized_by"]),
    }
}

fn empty_root(v: &Value) -> EmptyRootContentV1 {
    EmptyRootContentV1 {
        id: text(&v["id"]),
        schema_version: text(&v["schema_version"]),
        namespace: text(&v["namespace"]),
        profile_registration_id: text(&v["profile_registration_id"]),
        profile_digest: text(&v["profile_digest"]),
        host_registration_id: text(&v["host_registration_id"]),
        skill: take(&v["skill"]),
        strategy: take(&v["strategy"]),
        authorized_by: text(&v["authorized_by"]),
    }
}

fn parent_v4(v: &Value) -> ParentContentV4 {
    if v["kind"] == "empty_root" {
        ParentContentV4::EmptyRoot(empty_root(&v["root"]))
    } else if v["bundle"]["schema_version"] == BUNDLE_SCHEMA_V3 {
        ParentContentV4::BundleV3(take(&v["bundle"]))
    } else {
        ParentContentV4::BundleV4(take(&v["bundle"]))
    }
}

fn proof_v4(replay: &Value) -> CompleteProfileContentProofV4 {
    CompleteProfileContentProofV4::from_content(
        take(&replay["profile"]),
        parent_v4(&replay["parent"]),
        baseline(&replay["baseline"]),
    )
    .unwrap()
}

fn compile_v4(replay: &Value) -> ResolvedBundleV4 {
    compile_complete_bundle_v4(CompleteCompilePartsV4 {
        content: &proof_v4(replay),
        skill_patch: &take(&replay["skill_patch"]),
        improver_patch: &take(&replay["improver_patch"]),
        memory_policy_patch: &take::<MemoryPolicyPatch>(&replay["memory_policy_patch"]),
        revoked: &take(&replay["revoked"]),
    })
    .unwrap()
}

fn accepted_v4(vector: &Value) {
    let id = &vector["id"];
    let replay = &vector["input"]["replay"];
    let expect = &vector["expect"];
    assert_eq!(expect["result"], "accepted");
    let bundle: ResolvedBundleV4 = take(&vector["input"]["bundle"]);
    validate_resolved_bundle_v4(&bundle).unwrap();
    replay_complete_resolved_bundle_v4(&bundle, &proof_v4(replay), &BTreeSet::new()).unwrap();
    assert_eq!(resolved_bundle_digest_v4(&bundle).unwrap(), bundle.digest);
    assert_eq!(expect["digest"], bundle.digest.as_str(), "{id}");
    let policy = bundle.memory_policy.as_ref().map(|p| p.digest().unwrap());
    assert_eq!(expect["memory_policy_digest"], json!(policy), "{id}");
    // The compiler writes the same bytes the vector holds.
    let compiled = compile_v4(replay);
    assert_eq!(
        serde_json::to_string(&compiled).unwrap(),
        serde_json::to_string(&bundle).unwrap(),
        "{id}"
    );
    assert_eq!(compiled.origins.len(), 9);
    assert_eq!(
        serde_json::to_value(&compiled).unwrap(),
        vector["input"]["bundle"]
    );
}

fn outcome(vector: &Value) -> evo_core::Result<()> {
    let bundle: ResolvedBundleV4 = take(&vector["input"]["bundle"]);
    let replay = &vector["input"]["replay"];
    replay_complete_resolved_bundle_v4(&bundle, &proof_v4(replay), &BTreeSet::new())
}

#[test]
fn v4_accepted_vectors() {
    for vector in [
        vector!("g2-v4-null-policy"),
        vector!("g3-v4-with-policy"),
        vector!("g6-v4-parent-v4-child"),
        vector!("g7-ninth-inherit"),
        vector!("g7-ninth-reset-to-baseline"),
        vector!("g7-ninth-set-null"),
        vector!("g7-ninth-set-policy"),
        vector!("x1-v3-parent-v4-child"),
    ] {
        accepted_v4(&vector);
    }
}

#[test]
fn a_missing_ninth_origin_is_invalid() {
    let vector = vector!("g4-v4-missing-ninth-origin");
    assert_eq!(vector["expect"]["error_code"], "invalid_input");
    assert!(matches!(outcome(&vector), Err(Error::Invalid(_))));
}

#[test]
fn reordered_origins_and_a_policy_on_a_baseline_origin_are_rejected() {
    for vector in [
        vector!("x4-v4-origins-reversed"),
        vector!("x5-v4-ninth-baseline-with-policy"),
    ] {
        assert_eq!(vector["expect"]["result"], "rejected");
        assert!(matches!(outcome(&vector), Err(Error::Conflict(_))));
    }
}

#[test]
fn strict_structure_and_origin_set() {
    let vector = vector!("x3-v4-strict-and-origin-set");
    let cases = vector["input"]["cases"].as_array().unwrap();
    let expected = vector["expect"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    assert_eq!(expected.len(), 5);
    for (case, expect) in cases.iter().zip(expected) {
        assert_eq!(case["case"], expect["case"]);
        let read = serde_json::from_value::<ResolvedBundleV4>(case["bundle"].clone());
        let code = expect["error_code"].as_str();
        match (read, code) {
            (Err(_), None) => {}
            (Ok(bundle), Some(code)) => {
                let error = validate_resolved_bundle_v4(&bundle).unwrap_err();
                match code {
                    "conflict" => assert!(matches!(error, Error::Conflict(_)), "{error}"),
                    "invalid_input" => assert!(matches!(error, Error::Invalid(_)), "{error}"),
                    other => panic!("unexpected code {other}"),
                }
            }
            (read, code) => panic!("{}: {read:?} {code:?}", case["case"]),
        }
    }
}

#[test]
fn v3_vector_replays_and_its_bytes_are_unchanged() {
    let vector = vector!("g1-v3-replay");
    let replay = &vector["input"]["replay"];
    let bundle: ResolvedBundleV3 = take(&vector["input"]["bundle"]);
    let proof = CompleteProfileContentProofV3::from_content(
        take(&replay["profile"]),
        ParentContentV3::EmptyRoot(empty_root(&replay["parent"]["root"])),
        baseline(&replay["baseline"]),
    )
    .unwrap();
    replay_complete_resolved_bundle_v3(&bundle, &proof, &BTreeSet::new()).unwrap();
    assert_eq!(vector["expect"]["digest"], bundle.digest.as_str());
    let compiled = compile_complete_bundle_v3(CompleteCompilePartsV3 {
        content: &proof,
        skill_patch: &take(&replay["skill_patch"]),
        improver_patch: &take(&replay["improver_patch"]),
        revoked: &BTreeSet::new(),
    })
    .unwrap();

    let stable = vector!("x2-v3-bytes-stable");
    let wire = stable["input"]["wire"].as_str().unwrap();
    assert_eq!(stable["expect"]["sha256_of_wire"], hash(wire.as_bytes()));
    let read: ResolvedBundleV3 = serde_json::from_str(wire).unwrap();
    assert_eq!(serde_json::to_string(&read).unwrap(), wire);
    assert_eq!(serde_json::to_string(&compiled).unwrap(), wire);
    assert_eq!(serde_json::to_string(&bundle).unwrap(), wire);
}

#[test]
fn each_version_reads_only_its_own_shape() {
    let v3 = vector!("g1-v3-replay")["input"]["bundle"].clone();
    let v4 = vector!("g2-v4-null-policy")["input"]["bundle"].clone();
    assert!(serde_json::from_value::<ResolvedBundleV4>(v3).is_err());
    assert!(serde_json::from_value::<ResolvedBundleV3>(v4.clone()).is_err());
    let written = serde_json::to_string(&take::<ResolvedBundleV4>(&v4)).unwrap();
    assert!(written.contains("\"memory_policy\":null,\"origins\":"));
}

fn default_policy() -> Value {
    json!({
        "schema": "rsia.memory_policy.v1",
        "bm25plus": {"k1_milli": 1200, "b_milli": 750, "delta_milli": 1000},
        "max_delivered": 5,
        "max_context_bytes": 4096
    })
}

#[test]
fn memory_policy_ranges_and_shape() {
    take::<MemoryPolicyV1>(&default_policy())
        .validate()
        .unwrap();
    for (path, low, high) in [
        ("/bm25plus/k1_milli", 500, 2000),
        ("/bm25plus/b_milli", 0, 1000),
        ("/bm25plus/delta_milli", 0, 2000),
        ("/max_delivered", 1, 5),
        ("/max_context_bytes", 512, 4096),
    ] {
        let at = |n: i64| {
            let mut policy = default_policy();
            *policy.pointer_mut(path).unwrap() = json!(n);
            serde_json::from_value::<MemoryPolicyV1>(policy).is_ok_and(|p| p.validate().is_ok())
        };
        assert!(at(low) && at(high), "{path}");
        assert!(!at(low - 1) && !at(high + 1), "{path}");
    }
    let mut other = default_policy();
    other["schema"] = json!("rsia.memory_policy.v2");
    assert!(take::<MemoryPolicyV1>(&other).validate().is_err());
    for path in ["", "/bm25plus"] {
        let mut extra = default_policy();
        extra.pointer_mut(path).unwrap()["extra"] = json!(1);
        assert!(serde_json::from_value::<MemoryPolicyV1>(extra).is_err());
    }
}

#[test]
fn an_altered_v4_parent_is_not_accepted() {
    let replay = vector!("g6-v4-parent-v4-child")["input"]["replay"].clone();
    let mut parent: ResolvedBundleV4 = take(&replay["parent"]["bundle"]);
    // Recompute the outer identity so that the ninth origin alone disagrees.
    parent.memory_policy = Some(take(&default_policy()));
    parent.digest = resolved_bundle_digest_v4(&parent).unwrap();
    let mut profile: Profile = take(&replay["profile"]);
    profile.parent_digest = parent.digest.clone();
    assert!(matches!(
        CompleteProfileContentProofV4::from_content(
            profile,
            ParentContentV4::BundleV4(parent),
            baseline(&replay["baseline"]),
        ),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn an_out_of_range_policy_cannot_be_compiled() {
    let replay = vector!("g3-v4-with-policy")["input"]["replay"].clone();
    let mut patch = replay["memory_policy_patch"].clone();
    patch["memory_policy"]["value"]["max_delivered"] = json!(6);
    let result = compile_complete_bundle_v4(CompleteCompilePartsV4 {
        content: &proof_v4(&replay),
        skill_patch: &take(&replay["skill_patch"]),
        improver_patch: &take(&replay["improver_patch"]),
        memory_policy_patch: &take(&patch),
        revoked: &BTreeSet::new(),
    });
    assert!(matches!(result, Err(Error::Invalid(_))));
}

/// The refusal message of a V4 content proof over a V4 parent.
fn parent_conflict(
    profile: Profile,
    parent: ResolvedBundleV4,
    baseline: FrozenCompilerProfileContentV2,
) -> String {
    match CompleteProfileContentProofV4::from_content(
        profile,
        ParentContentV4::BundleV4(parent),
        baseline,
    ) {
        Err(Error::Conflict(message)) => message,
        Err(other) => panic!("unexpected error {other}"),
        Ok(_) => panic!("the parent was accepted"),
    }
}

#[test]
fn a_parent_other_than_the_named_one_is_not_accepted() {
    let replay = vector!("g6-v4-parent-v4-child")["input"]["replay"].clone();
    let parent: ResolvedBundleV4 = take(&replay["parent"]["bundle"]);
    let mut profile: Profile = take(&replay["profile"]);
    profile.parent_digest = hash(b"another parent");
    assert_eq!(
        parent_conflict(profile, parent, baseline(&replay["baseline"])),
        "parent content digest mismatch"
    );
}

#[test]
fn a_parent_of_another_profile_is_not_accepted() {
    let replay = vector!("g6-v4-parent-v4-child")["input"]["replay"].clone();
    let mut parent: ResolvedBundleV4 = take(&replay["parent"]["bundle"]);
    // The parent stays valid and the profile names it; only its owner differs.
    parent.profile_id.push_str("-other");
    parent.digest = resolved_bundle_digest_v4(&parent).unwrap();
    validate_resolved_bundle_v4(&parent).unwrap();
    let mut profile: Profile = take(&replay["profile"]);
    profile.parent_digest = parent.digest.clone();
    assert_eq!(
        parent_conflict(profile, parent, baseline(&replay["baseline"])),
        "parent bundle profile mismatch"
    );
}
