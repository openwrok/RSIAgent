//! Conformance, serialization, parent-version branching, and replay tests for
//! `rsia.authenticated_bundle.v4` (plan2:A1-18, plan2:AM-48, plan2:D-56,
//! plan2:D-81, plan2:D-107, plan2:D-122).

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    BUNDLE_COMPILER_VERSION_V4, BUNDLE_SCHEMA_V3, BUNDLE_SCHEMA_V4, CompleteCompilePartsV3,
    CompleteProfileContentProofV3, EmptyRootContentV1, HostCapabilities, ImproverPatch,
    ParentContentV3, PatchOp, Profile, ResolvedBundleV3, SkillPatch, SkillSnapshot,
    SystemSnapshotV3, ToolSourceV1, compile_complete_bundle_v3,
};
use evo_core::evidence::Purpose;
use evo_core::memory_policy::{Bm25PlusV1, MemoryPolicyPatch, MemoryPolicyV1};
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::candidate_id::{bundle_credential_id, derive_candidate_id};
use evo_engine::compiler::{
    AUTHENTICATED_BUNDLE_SCHEMA_V3, AUTHENTICATED_BUNDLE_SCHEMA_V4, ApprovedReleaseParentBundle,
    AuthenticatedBundleRecordV3, AuthenticatedBundleRecordV4, CredentialIdScope, ParentMaterialV4,
    compile_authenticated_bundle_v4_from_material, credential_id_for_scope,
    validate_credential_id_for_scope, validate_credential_id_shape,
};
use evo_engine::formal_authority::{
    CURRENT_BINDING_SCHEMA, CompilerInputRequest, CurrentFormalCompilerInputBinding,
    CurrentParentMaterial, EmptyRootAuthorization, FrozenCompilerProfileV2, PROFILE_SCHEMA_V2,
    ROOT_SCHEMA, TypedContentClosure, TypedContentEdge, TypedContentRef,
    build_authenticated_bundle_v4_in_session, empty_root_strategy, project_complete_frozen_profile,
    replay_v4_record_material_in_session, resolve_current_compiler_inputs,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn sample_policy(max_delivered: u32, max_context_bytes: u32) -> MemoryPolicyV1 {
    MemoryPolicyV1 {
        schema: evo_core::memory_policy::MEMORY_POLICY_SCHEMA.into(),
        bm25plus: Bm25PlusV1 {
            k1_milli: 1200,
            b_milli: 750,
            delta_milli: 1000,
        },
        max_delivered,
        max_context_bytes,
    }
}

fn fixture_baseline() -> FrozenCompilerProfileV2 {
    let snapshot = SystemSnapshotV3 {
        schema_version: "rsia.system_snapshot.v3".into(),
        profile_id: "profile-v4-fixture".into(),
        host_id: "reference".into(),
        host_version: "0.1.0".into(),
        model_id: "fixture-model".into(),
        tools: vec![],
        mandatory_context_digest: hash(b"v4-authenticated-bundle-fixture-mandatory-context"),
        tool_source: ToolSourceV1 {
            schema_version: "rsia.tool_source.v1".into(),
            domain: "registered_chat_wire_v1_adapter".into(),
            producer_id: "evo-engine.RegisteredExternalTransport".into(),
            producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
            definitions: vec![],
        },
    };
    let capabilities = HostCapabilities {
        available: ["cap.read".into(), "cap.write".into()]
            .into_iter()
            .collect(),
        granted: ["cap.read".into()].into_iter().collect(),
    };
    let environment_digest = snapshot.environment_digest(&capabilities).unwrap();
    let mut profile = FrozenCompilerProfileV2 {
        id: String::new(),
        schema_version: PROFILE_SCHEMA_V2.into(),
        namespace: "v4-fixture-ns".into(),
        profile_id: "profile-v4-fixture".into(),
        version: 1,
        host_registration_id: "formal-host-v2-fixture".into(),
        provider_registration_id: "provider-v3-fixture".into(),
        resource_instrumentation_id: Some("meter-v1-fixture".into()),
        system_snapshot: snapshot,
        capabilities,
        environment_digest,
        baseline_skill: SkillSnapshot {
            content: "Baseline skill text.".into(),
            applicability: "Baseline applicability.".into(),
            counterexample: "Baseline counterexample.".into(),
            required_capabilities: vec![],
            dependencies: vec![],
        },
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: "admin-fixture".into(),
    };
    profile.id = profile.recompute_id().unwrap();
    profile
}

fn fixture_empty_root(baseline: &FrozenCompilerProfileV2) -> EmptyRootAuthorization {
    EmptyRootAuthorization {
        id: "empty-root-v4-fixture".into(),
        schema_version: ROOT_SCHEMA.into(),
        namespace: baseline.namespace.clone(),
        profile_registration_id: baseline.id.clone(),
        profile_digest: fingerprint(baseline).unwrap(),
        host_registration_id: baseline.host_registration_id.clone(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: "admin-fixture".into(),
    }
}

fn fixture_binding(
    baseline: &FrozenCompilerProfileV2,
    parent: &ParentMaterialV4,
    watermark_seq: i64,
) -> CurrentFormalCompilerInputBinding {
    let baseline_digest = fingerprint(baseline).unwrap();
    let parent_digest = parent.digest().unwrap();
    let parent_skill_digest = fingerprint(parent.skill()).unwrap();
    let parent_strategy_digest = fingerprint(parent.strategy()).unwrap();

    let mut nodes = vec![
        TypedContentRef {
            kind: "artifact".into(),
            id: baseline.id.clone(),
            schema_version: PROFILE_SCHEMA_V2.into(),
            content_digest: baseline_digest.clone(),
        },
        TypedContentRef {
            kind: "formal_parent".into(),
            id: parent_digest.clone(),
            schema_version: "rsia.formal_parent_selection.v1".into(),
            content_digest: hash(format!("parent-selection:{parent_digest}").as_bytes()),
        },
    ];
    let mut edges = Vec::new();
    match parent {
        ParentMaterialV4::EmptyRoot { root } => {
            nodes.push(TypedContentRef {
                kind: "artifact".into(),
                id: root.id.clone(),
                schema_version: ROOT_SCHEMA.into(),
                content_digest: parent_digest.clone(),
            });
            edges.push(TypedContentEdge {
                from_kind: "formal_parent".into(),
                from_id: parent_digest.clone(),
                to_kind: "artifact".into(),
                to_id: root.id.clone(),
            });
            edges.push(TypedContentEdge {
                from_kind: "artifact".into(),
                from_id: root.id.clone(),
                to_kind: "artifact".into(),
                to_id: baseline.id.clone(),
            });
        }
        ParentMaterialV4::ApprovedRelease { release_id, bundle } => {
            nodes.push(TypedContentRef {
                kind: "release".into(),
                id: release_id.clone(),
                schema_version: "rsia.persistent_release.v1".into(),
                content_digest: hash(
                    format!("release:{release_id}:{}", bundle.digest()).as_bytes(),
                ),
            });
            edges.push(TypedContentEdge {
                from_kind: "formal_parent".into(),
                from_id: parent_digest.clone(),
                to_kind: "release".into(),
                to_id: release_id.clone(),
            });
        }
    }
    nodes.sort_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));
    edges.sort();
    let closure_digest = fingerprint(&(&nodes, &edges)).unwrap();
    let mut binding = CurrentFormalCompilerInputBinding {
        schema_version: CURRENT_BINDING_SCHEMA.into(),
        namespace: baseline.namespace.clone(),
        profile_registration_id: baseline.id.clone(),
        profile_digest: baseline_digest.clone(),
        parent_digest,
        baseline_digest,
        parent_skill_digest: parent_skill_digest.clone(),
        parent_strategy_digest: parent_strategy_digest.clone(),
        search_parent_skill_digest: parent_skill_digest,
        search_parent_strategy_digest: parent_strategy_digest,
        baseline_skill_digest: fingerprint(&baseline.baseline_skill).unwrap(),
        baseline_strategy_digest: fingerprint(&baseline.baseline_strategy).unwrap(),
        environment_digest: baseline.environment_digest.clone(),
        capabilities_digest: fingerprint(&baseline.capabilities).unwrap(),
        purpose: baseline.purpose,
        application_order: baseline.application_order.clone(),
        watermark: Some((
            watermark_seq,
            hash(format!("wm:{watermark_seq}").as_bytes()),
        )),
        live_profile_pointer_digest: None,
        closure: TypedContentClosure {
            nodes,
            edges,
            digest: closure_digest,
        },
        binding_digest: String::new(),
    };
    binding.binding_digest = fingerprint(&binding).unwrap();
    binding
}

fn fixture_v3_parent_bundle(
    baseline: &FrozenCompilerProfileV2,
    root: &EmptyRootAuthorization,
) -> ResolvedBundleV3 {
    let profile = Profile {
        id: baseline.profile_id.clone(),
        evolution_enabled: true,
        parent_digest: fingerprint(root).unwrap(),
        baseline_digest: fingerprint(baseline).unwrap(),
    };
    let proof = CompleteProfileContentProofV3::from_content(
        profile,
        ParentContentV3::EmptyRoot(EmptyRootContentV1 {
            id: root.id.clone(),
            schema_version: root.schema_version.clone(),
            namespace: root.namespace.clone(),
            profile_registration_id: root.profile_registration_id.clone(),
            profile_digest: root.profile_digest.clone(),
            host_registration_id: root.host_registration_id.clone(),
            skill: root.skill.clone(),
            strategy: root.strategy.clone(),
            authorized_by: root.authorized_by.clone(),
        }),
        project_complete_frozen_profile(baseline).unwrap(),
    )
    .unwrap();
    let skill_patch = SkillPatch {
        content: PatchOp::Set {
            value: "Approved V3 parent skill guidance.".into(),
        },
        applicability: PatchOp::Set {
            value: "Applies when upgrading from a V3 parent release.".into(),
        },
        counterexample: PatchOp::Set {
            value: "Do not apply outside matching tool invocations.".into(),
        },
        required_capabilities: PatchOp::Set {
            value: vec!["cap.read".into()],
        },
        dependencies: PatchOp::Inherit,
    };
    let improver_patch = ImproverPatch {
        instruction: PatchOp::ResetToBaseline,
        max_candidates: PatchOp::ResetToBaseline,
        max_rounds: PatchOp::ResetToBaseline,
    };
    compile_complete_bundle_v3(CompleteCompilePartsV3 {
        content: &proof,
        skill_patch: &skill_patch,
        improver_patch: &improver_patch,
        revoked: &BTreeSet::new(),
    })
    .unwrap()
}

fn assert_record_matches_v4_schema_shape(value: &Value, expected_scope: CredentialIdScope<'_>) {
    let obj = value.as_object().expect("credential must be JSON object");
    let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        keys.len(),
        7,
        "authenticated_bundle.v4 must have exactly 7 top-level keys"
    );
    for required in [
        "id",
        "schema_version",
        "bundle",
        "input",
        "binding",
        "original_baseline",
        "original_parent",
    ] {
        assert!(obj.contains_key(required), "missing key {required}");
    }
    assert_eq!(obj["schema_version"], AUTHENTICATED_BUNDLE_SCHEMA_V4);
    let bundle = obj["bundle"].as_object().unwrap();
    assert_eq!(bundle.len(), 10);
    assert!(
        bundle.contains_key("memory_policy"),
        "memory_policy key is mandatory even when null"
    );
    assert_eq!(bundle["schema_version"], BUNDLE_SCHEMA_V4);
    assert_eq!(bundle["compiler_version"], BUNDLE_COMPILER_VERSION_V4);
    assert_eq!(bundle["origins"].as_array().unwrap().len(), 9);
    let digest = bundle["digest"].as_str().unwrap();
    let expected_id = credential_id_for_scope(digest, expected_scope).unwrap();
    assert_eq!(obj["id"].as_str().unwrap(), expected_id);
    assert!(obj["id"].as_str().unwrap().len() <= 111);
}

#[test]
fn empty_root_v3_parent_and_v4_parent_compile_serialize_and_replay() {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);

    // 1) EmptyRoot -> zero-skill V4 bundle (memory_policy: null, no id suffix).
    let empty_parent = ParentMaterialV4::EmptyRoot { root: root.clone() };
    let empty_binding = fixture_binding(&baseline, &empty_parent, 7);
    let zero_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        empty_parent,
        &empty_binding,
        &SkillPatch::default(),
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::ZeroSkill,
    )
    .unwrap();
    assert_eq!(
        zero_record.id,
        bundle_credential_id(&zero_record.bundle.digest, None).unwrap()
    );
    assert!(zero_record.bundle.memory_policy.is_none());
    let zero_json = serde_json::to_value(&zero_record).unwrap();
    assert_record_matches_v4_schema_shape(&zero_json, CredentialIdScope::ZeroSkill);
    let zero_roundtrip: AuthenticatedBundleRecordV4 =
        serde_json::from_str(&serde_json::to_string(&zero_record).unwrap()).unwrap();
    zero_roundtrip
        .validate_and_replay(CredentialIdScope::ZeroSkill)
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&zero_roundtrip).unwrap(),
        serde_json::to_vec(&zero_record).unwrap()
    );

    // 2) V3 ApprovedRelease parent -> V4 candidate child with non-null memory_policy.
    let v3_parent_bundle = fixture_v3_parent_bundle(&baseline, &root);
    let v3_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v3-parent-1".into(),
        bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle.clone()),
    };
    let v3_binding = fixture_binding(&baseline, &v3_parent, 8);
    let v3_child_policy = sample_policy(5, 4096);
    let v3_child_skill = SkillPatch {
        content: PatchOp::Set {
            value: "V4 child refined from approved V3 parent.".into(),
        },
        ..SkillPatch::default()
    };
    let v3_child_cand_id = derive_candidate_id(
        &baseline.namespace,
        "episode-v3-to-v4",
        0,
        &v3_parent_bundle.digest,
    )
    .unwrap();
    let v3_child_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v3_parent,
        &v3_binding,
        &v3_child_skill,
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Set {
            value: Some(v3_child_policy.clone()),
        }),
        CredentialIdScope::Candidate(&v3_child_cand_id),
    )
    .unwrap();
    assert_eq!(
        v3_child_record.id,
        bundle_credential_id(&v3_child_record.bundle.digest, Some(&v3_child_cand_id)).unwrap()
    );
    assert_eq!(
        v3_child_record.bundle.memory_policy.as_ref(),
        Some(&v3_child_policy)
    );
    match &v3_child_record.original_parent {
        ParentMaterialV4::ApprovedRelease { release_id, bundle } => {
            assert_eq!(release_id, "release-v3-parent-1");
            assert_eq!(bundle.schema_version(), BUNDLE_SCHEMA_V3);
            assert!(bundle.v3().is_some());
            assert!(bundle.v4().is_none());
        }
        other => panic!("expected ApprovedRelease V3 parent, got {other:?}"),
    }
    let v3_child_json = serde_json::to_value(&v3_child_record).unwrap();
    assert_record_matches_v4_schema_shape(
        &v3_child_json,
        CredentialIdScope::Candidate(&v3_child_cand_id),
    );
    let v3_child_rt: AuthenticatedBundleRecordV4 =
        serde_json::from_str(&serde_json::to_string(&v3_child_record).unwrap()).unwrap();
    v3_child_rt
        .validate_and_replay(CredentialIdScope::Candidate(&v3_child_cand_id))
        .unwrap();

    // 3) V4 ApprovedRelease parent -> V4 candidate child inheriting memory_policy.
    let v4_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v4-parent-2".into(),
        bundle: ApprovedReleaseParentBundle::V4(v3_child_record.bundle.clone()),
    };
    let v4_binding = fixture_binding(&baseline, &v4_parent, 9);
    let v4_child_skill = SkillPatch {
        applicability: PatchOp::Set {
            value: "Applies to V4-parent-to-V4-child lineage.".into(),
        },
        ..SkillPatch::default()
    };
    let v4_child_cand_id = derive_candidate_id(
        &baseline.namespace,
        "episode-v4-to-v4",
        1,
        &v3_child_record.bundle.digest,
    )
    .unwrap();
    let v4_child_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v4_parent,
        &v4_binding,
        &v4_child_skill,
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::Candidate(&v4_child_cand_id),
    )
    .unwrap();
    assert_eq!(
        v4_child_record.bundle.memory_policy.as_ref(),
        Some(&v3_child_policy)
    );
    match &v4_child_record.original_parent {
        ParentMaterialV4::ApprovedRelease { release_id, bundle } => {
            assert_eq!(release_id, "release-v4-parent-2");
            assert_eq!(bundle.schema_version(), BUNDLE_SCHEMA_V4);
            assert!(bundle.v4().is_some());
            assert!(bundle.v3().is_none());
        }
        other => panic!("expected ApprovedRelease V4 parent, got {other:?}"),
    }
    let v4_child_json = serde_json::to_value(&v4_child_record).unwrap();
    assert_record_matches_v4_schema_shape(
        &v4_child_json,
        CredentialIdScope::Candidate(&v4_child_cand_id),
    );
    let v4_child_rt: AuthenticatedBundleRecordV4 =
        serde_json::from_str(&serde_json::to_string(&v4_child_record).unwrap()).unwrap();
    v4_child_rt
        .validate_and_replay(CredentialIdScope::Candidate(&v4_child_cand_id))
        .unwrap();
}

#[test]
fn v3_authenticated_bundle_record_keeps_v3_bundle_and_v3_parent_only() {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);
    let empty_parent = ParentMaterialV4::EmptyRoot { root: root.clone() };
    let binding = fixture_binding(&baseline, &empty_parent, 7);
    let v4_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        empty_parent,
        &binding,
        &SkillPatch::default(),
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::ZeroSkill,
    )
    .unwrap();

    // A V3 credential record cannot carry a V4 bundle.
    let mut disguised_v3 = serde_json::to_value(&v4_record).unwrap();
    disguised_v3["schema_version"] = json!(AUTHENTICATED_BUNDLE_SCHEMA_V3);
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV3>(disguised_v3).is_err());

    // CurrentParentMaterial::ApprovedRelease remains fixed to ResolvedBundleV3 and rejects V4.
    let v4_parent_json = json!({
        "authority": "approved_release",
        "release_id": "release-v4-1",
        "bundle": serde_json::to_value(&v4_record.bundle).unwrap(),
    });
    assert!(serde_json::from_value::<CurrentParentMaterial>(v4_parent_json).is_err());
}

#[test]
fn negative_tamper_schema_id_scope_and_strict_json_checks_are_rejected() {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);
    let v3_parent_bundle = fixture_v3_parent_bundle(&baseline, &root);
    let v3_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v3-neg".into(),
        bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle.clone()),
    };
    let binding = fixture_binding(&baseline, &v3_parent, 12);
    let cand_id = "cand_0123456789abcdef0123456789abcdef";
    let record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v3_parent,
        &binding,
        &SkillPatch {
            content: PatchOp::Set {
                value: "Negative test child.".into(),
            },
            ..SkillPatch::default()
        },
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Set {
            value: Some(sample_policy(3, 2048)),
        }),
        CredentialIdScope::Candidate(cand_id),
    )
    .unwrap();
    let good = serde_json::to_value(&record).unwrap();

    // Wrong credential scope must return Conflict, never source_revoked.
    assert!(matches!(
        record.validate_and_replay(CredentialIdScope::ZeroSkill),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        record.validate_and_replay(CredentialIdScope::Candidate(
            "cand_ffffffffffffffffffffffffffffffff"
        )),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        validate_credential_id_for_scope(
            &record.bundle.digest,
            CredentialIdScope::ZeroSkill,
            &record.id,
        ),
        Err(Error::Conflict(_))
    ));

    // Credential ID shape rejections.
    assert!(validate_credential_id_shape(&record.bundle.digest, &record.id).is_ok());
    assert!(
        validate_credential_id_shape(
            &record.bundle.digest,
            &format!("formal-bundle-{}", record.bundle.digest),
        )
        .is_ok()
    );
    for bad_id in [
        format!(
            "formal-bundle-{}-ABCDEF01234567890123456789abcdef",
            record.bundle.digest
        ),
        format!(
            "formal-bundle-{}-0123456789abcdef0123456789abcde",
            record.bundle.digest
        ),
        format!(
            "formal-bundle-{}-0123456789abcdef0123456789abcdef0",
            record.bundle.digest
        ),
        format!("formal-bundle-{}\n", record.bundle.digest),
        format!("formal-bundle-{}", "0".repeat(64)),
    ] {
        assert!(
            matches!(
                validate_credential_id_shape(&record.bundle.digest, &bad_id),
                Err(Error::Conflict(_))
            ),
            "expected Conflict for bad id {bad_id:?}"
        );
    }

    // Wrong schema_version (including dev credential schema & v3 schema).
    for bad_schema in [
        "rsia.authenticated_bundle.v3",
        "rsia.authenticated_bundle.v2",
        "rsia.dev_authenticated_bundle.v1",
        "rsia.authenticated_bundle.v99",
    ] {
        let mut tampered = good.clone();
        tampered["schema_version"] = json!(bad_schema);
        assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(tampered).is_err());
    }

    // Duplicate top-level key rejected.
    let raw = serde_json::to_string(&record).unwrap();
    let dup = format!(
        "{},\"schema_version\":\"{AUTHENTICATED_BUNDLE_SCHEMA_V4}\"}}",
        &raw[..raw.len() - 1]
    );
    assert!(serde_json::from_str::<AuthenticatedBundleRecordV4>(&dup).is_err());

    // Extra unknown fields at top-level, bundle, parent, baseline, binding.
    for path in [
        vec!["extra"],
        vec!["bundle", "extra"],
        vec!["original_parent", "extra"],
        vec!["original_parent", "bundle", "extra"],
        vec!["original_baseline", "extra"],
        vec!["binding", "extra"],
        vec!["input", "extra"],
    ] {
        let mut tampered = good.clone();
        let mut cursor = &mut tampered;
        for seg in &path[..path.len() - 1] {
            cursor = &mut cursor[*seg];
        }
        cursor[path[path.len() - 1]] = json!("unexpected");
        assert!(
            serde_json::from_value::<AuthenticatedBundleRecordV4>(tampered).is_err(),
            "expected extra field at {path:?} to be rejected"
        );
    }

    // Missing memory_policy key, missing 9th origin, tampered binding / input / parent / baseline.
    let mut no_policy_key = good.clone();
    no_policy_key["bundle"]
        .as_object_mut()
        .unwrap()
        .remove("memory_policy");
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(no_policy_key).is_err());

    let mut missing_origin = good.clone();
    missing_origin["bundle"]["origins"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(missing_origin).is_err());

    let mut bad_binding_digest = good.clone();
    bad_binding_digest["binding"]["binding_digest"] = json!("0".repeat(64));
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_binding_digest).is_err());

    // Tamper closure digest AND re-seal binding_digest so closure verification
    // itself (not just the outer binding seal) must reject the credential.
    let mut bad_closure_binding = record.binding.clone();
    bad_closure_binding.closure.digest = "0".repeat(64);
    bad_closure_binding.binding_digest.clear();
    bad_closure_binding.binding_digest = fingerprint(&bad_closure_binding).unwrap();
    let mut bad_closure_digest = good.clone();
    bad_closure_digest["binding"] = serde_json::to_value(&bad_closure_binding).unwrap();
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_closure_digest).is_err());

    let mut bad_watermark = good.clone();
    bad_watermark["input"]["revoke_watermark"] = json!(999);
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_watermark).is_err());

    let mut bad_env = good.clone();
    bad_env["input"]["environment_digest"] = json!("f".repeat(64));
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_env).is_err());

    let mut bad_caps = good.clone();
    bad_caps["input"]["capabilities"]["granted"] = json!(["cap.read", "cap.write"]);
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_caps).is_err());

    let mut bad_expected_strategy = good.clone();
    bad_expected_strategy["input"]["expected_parent_strategy_digest"] = Value::Null;
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_expected_strategy).is_err());

    let mut bad_baseline_schema = good.clone();
    bad_baseline_schema["original_baseline"]["schema_version"] =
        json!("rsia.frozen_compiler_profile.v1");
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_baseline_schema).is_err());

    let mut bad_parent_schema = good.clone();
    bad_parent_schema["original_parent"]["bundle"]["schema_version"] =
        json!("rsia.resolved_bundle.v1");
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_parent_schema).is_err());

    let mut bad_parent_digest = good.clone();
    bad_parent_digest["original_parent"]["bundle"]["digest"] = json!("a".repeat(64));
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(bad_parent_digest).is_err());

    // Custom non-builtin improver strategy rejected with Error::Forbidden.
    let bad_improver_patch = ImproverPatch {
        instruction: PatchOp::Set {
            value: "Arbitrary custom non-builtin improver strategy.".into(),
        },
        ..Default::default()
    };
    let custom_err = compile_authenticated_bundle_v4_from_material(
        &baseline,
        ParentMaterialV4::ApprovedRelease {
            release_id: "release-v3-neg".into(),
            bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle),
        },
        &binding,
        &SkillPatch::default(),
        &bad_improver_patch,
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::Candidate(cand_id),
    );
    assert!(matches!(custom_err, Err(Error::Forbidden)));
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedBundleVectorExpected {
    baseline_digest: String,
    parent_digest: String,
    bundle_digest: String,
    memory_policy_digest: Option<String>,
    credential_id: String,
    closure_digest: String,
    binding_digest: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedBundleVectorPatches {
    skill_patch: SkillPatch,
    improver_patch: ImproverPatch,
    memory_policy_patch: MemoryPolicyPatch,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedBundleVectorFile {
    anchor: String,
    case: String,
    candidate_id: Option<String>,
    credential: AuthenticatedBundleRecordV4,
    patches: AuthenticatedBundleVectorPatches,
    expected: AuthenticatedBundleVectorExpected,
}

fn build_conformance_vector_files() -> Vec<(&'static str, AuthenticatedBundleVectorFile)> {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);
    let baseline_digest = fingerprint(&baseline).unwrap();

    // 1) EmptyRoot -> zero-skill V4 bundle (memory_policy = null, no suffix).
    let empty_parent = ParentMaterialV4::EmptyRoot { root: root.clone() };
    let empty_parent_digest = empty_parent.digest().unwrap();
    let empty_binding = fixture_binding(&baseline, &empty_parent, 7);
    let zero_skill_patch = SkillPatch::default();
    let zero_improver_patch = ImproverPatch::default();
    let zero_policy_patch = MemoryPolicyPatch::new(PatchOp::Inherit);
    let zero_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        empty_parent,
        &empty_binding,
        &zero_skill_patch,
        &zero_improver_patch,
        &zero_policy_patch,
        CredentialIdScope::ZeroSkill,
    )
    .unwrap();
    let v1 = AuthenticatedBundleVectorFile {
        anchor: "plan2:A1-18".into(),
        case: "empty_root_zero_skill_v4".into(),
        candidate_id: None,
        expected: AuthenticatedBundleVectorExpected {
            baseline_digest: baseline_digest.clone(),
            parent_digest: empty_parent_digest,
            bundle_digest: zero_record.bundle.digest.clone(),
            memory_policy_digest: None,
            credential_id: zero_record.id.clone(),
            closure_digest: zero_record.binding.closure.digest.clone(),
            binding_digest: zero_record.binding.binding_digest.clone(),
        },
        credential: zero_record,
        patches: AuthenticatedBundleVectorPatches {
            skill_patch: zero_skill_patch,
            improver_patch: zero_improver_patch,
            memory_policy_patch: zero_policy_patch,
        },
    };

    // 2) Approved V3 parent -> V4 candidate child with non-null memory_policy.
    let v3_parent_bundle = fixture_v3_parent_bundle(&baseline, &root);
    let v3_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v3-parent-1".into(),
        bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle.clone()),
    };
    let v3_parent_digest = v3_parent.digest().unwrap();
    let v3_binding = fixture_binding(&baseline, &v3_parent, 8);
    let v3_child_skill = SkillPatch {
        content: PatchOp::Set {
            value: "V4 child refined from approved V3 parent.".into(),
        },
        ..SkillPatch::default()
    };
    let v3_child_improver = ImproverPatch::default();
    let v3_child_policy = sample_policy(5, 4096);
    let v3_child_policy_patch = MemoryPolicyPatch::new(PatchOp::Set {
        value: Some(v3_child_policy.clone()),
    });
    let v3_cand_id = derive_candidate_id(
        &baseline.namespace,
        "episode-v3-to-v4",
        0,
        &v3_parent_bundle.digest,
    )
    .unwrap();
    let v3_child_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v3_parent,
        &v3_binding,
        &v3_child_skill,
        &v3_child_improver,
        &v3_child_policy_patch,
        CredentialIdScope::Candidate(&v3_cand_id),
    )
    .unwrap();
    let v4_parent_bundle = v3_child_record.bundle.clone();
    let v2 = AuthenticatedBundleVectorFile {
        anchor: "plan2:A1-18".into(),
        case: "v3_parent_v4_child_candidate".into(),
        candidate_id: Some(v3_cand_id),
        expected: AuthenticatedBundleVectorExpected {
            baseline_digest: baseline_digest.clone(),
            parent_digest: v3_parent_digest,
            bundle_digest: v3_child_record.bundle.digest.clone(),
            memory_policy_digest: Some(v3_child_policy.digest().unwrap()),
            credential_id: v3_child_record.id.clone(),
            closure_digest: v3_child_record.binding.closure.digest.clone(),
            binding_digest: v3_child_record.binding.binding_digest.clone(),
        },
        credential: v3_child_record,
        patches: AuthenticatedBundleVectorPatches {
            skill_patch: v3_child_skill,
            improver_patch: v3_child_improver,
            memory_policy_patch: v3_child_policy_patch,
        },
    };

    // 3) Approved V4 parent (with policy) -> V4 candidate child inheriting policy.
    let v4_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v4-parent-2".into(),
        bundle: ApprovedReleaseParentBundle::V4(v4_parent_bundle.clone()),
    };
    let v4_parent_digest = v4_parent.digest().unwrap();
    let v4_binding = fixture_binding(&baseline, &v4_parent, 9);
    let v4_child_skill = SkillPatch {
        applicability: PatchOp::Set {
            value: "Applies to V4-parent-to-V4-child lineage.".into(),
        },
        ..SkillPatch::default()
    };
    let v4_child_improver = ImproverPatch::default();
    let v4_child_policy_patch = MemoryPolicyPatch::new(PatchOp::Inherit);
    let v4_cand_id = derive_candidate_id(
        &baseline.namespace,
        "episode-v4-to-v4",
        1,
        &v4_parent_bundle.digest,
    )
    .unwrap();
    let v4_child_record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v4_parent,
        &v4_binding,
        &v4_child_skill,
        &v4_child_improver,
        &v4_child_policy_patch,
        CredentialIdScope::Candidate(&v4_cand_id),
    )
    .unwrap();
    let v3 = AuthenticatedBundleVectorFile {
        anchor: "plan2:A1-18".into(),
        case: "v4_parent_v4_child_candidate".into(),
        candidate_id: Some(v4_cand_id),
        expected: AuthenticatedBundleVectorExpected {
            baseline_digest,
            parent_digest: v4_parent_digest,
            bundle_digest: v4_child_record.bundle.digest.clone(),
            memory_policy_digest: Some(v3_child_policy.digest().unwrap()),
            credential_id: v4_child_record.id.clone(),
            closure_digest: v4_child_record.binding.closure.digest.clone(),
            binding_digest: v4_child_record.binding.binding_digest.clone(),
        },
        credential: v4_child_record,
        patches: AuthenticatedBundleVectorPatches {
            skill_patch: v4_child_skill,
            improver_patch: v4_child_improver,
            memory_policy_patch: v4_child_policy_patch,
        },
    };

    vec![
        ("empty-root-zero-skill-v4.json", v1),
        ("v3-parent-v4-child-candidate.json", v2),
        ("v4-parent-v4-child-candidate.json", v3),
    ]
}

#[test]
fn checked_in_vectors_deserialize_replay_and_match_compiler_output() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance-vectors/authenticated-bundle-v4");
    let built = build_conformance_vector_files();
    if std::env::var_os("RSIA_WRITE_AUTH_V4_VECTORS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, vector) in &built {
            let text = format!("{}\n", serde_json::to_string_pretty(vector).unwrap());
            std::fs::write(dir.join(name), text).unwrap();
        }
    }
    for (name, expected_built) in built {
        let path = dir.join(name);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed reading {}: {err}", path.display()));
        let parsed: AuthenticatedBundleVectorFile = serde_json::from_str(&raw).unwrap();
        let scope = match parsed.candidate_id.as_deref() {
            Some(id) => CredentialIdScope::Candidate(id),
            None => CredentialIdScope::ZeroSkill,
        };
        parsed.credential.validate_and_replay(scope).unwrap();
        let credential_value = serde_json::to_value(&parsed.credential).unwrap();
        assert_record_matches_v4_schema_shape(&credential_value, scope);

        let rebuilt = compile_authenticated_bundle_v4_from_material(
            &parsed.credential.original_baseline,
            parsed.credential.original_parent.clone(),
            &parsed.credential.binding,
            &parsed.patches.skill_patch,
            &parsed.patches.improver_patch,
            &parsed.patches.memory_policy_patch,
            scope,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&rebuilt).unwrap(),
            serde_json::to_vec(&parsed.credential).unwrap(),
            "rebuilt bytes differed for {name}"
        );
        let expected_text = format!(
            "{}\n",
            serde_json::to_string_pretty(&expected_built).unwrap()
        );
        assert_eq!(raw, expected_text, "checked-in JSON drifted for {name}");
    }
}

#[tokio::test]
async fn session_compile_and_replay_v4_credentials_with_live_store_and_legacy_profile_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("v4-session.sqlite3"))
        .await
        .unwrap();

    // 1) Complete FrozenCompilerProfileV2 + EmptyRoot -> zero-skill and candidate V4 credentials.
    let complete = trusted_compiler_inputs::complete_v2_inputs(
        "v4-session-ns",
        "v4-profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: ["cap.read".into()].into_iter().collect(),
            granted: ["cap.read".into()].into_iter().collect(),
        },
        &hash(b"v4-session-env"),
    );
    trusted_compiler_inputs::install_complete_v2(&store, &complete)
        .await
        .unwrap();
    let worker = Context::new("v4-session-ns", "worker", Role::Worker).unwrap();
    let request = CompilerInputRequest {
        profile: complete.profile.clone(),
        search_parent: complete.root.skill.clone(),
        baseline: complete.frozen.baseline_skill.clone(),
        search_parent_strategy: complete.root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&complete.root.strategy).unwrap()),
        baseline_strategy: complete.frozen.baseline_strategy.clone(),
        capabilities: complete.frozen.capabilities.clone(),
        environment_digest: complete.frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: 0,
    };

    let mut session = store.session().await.unwrap();
    let (zero_bundle, zero_record, _) = build_authenticated_bundle_v4_in_session(
        &mut session,
        &worker,
        &request,
        &SkillPatch::default(),
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::ZeroSkill,
    )
    .await
    .unwrap();
    assert!(zero_bundle.memory_policy.is_none());
    assert_eq!(
        zero_record.id,
        bundle_credential_id(&zero_bundle.digest, None).unwrap()
    );
    // Nothing was persisted to objects before candidate v3 / cleanup wiring.
    assert!(
        session
            .get::<Value>(&worker, "artifact", &zero_record.id)
            .await
            .unwrap()
            .is_none()
    );

    let mut visiting = BTreeSet::new();
    replay_v4_record_material_in_session(
        &mut session,
        &worker,
        &zero_record,
        CredentialIdScope::ZeroSkill,
        &mut visiting,
    )
    .await
    .unwrap();

    // ZeroSkill scope must reject non-empty skill even from an EmptyRoot parent.
    assert!(matches!(
        build_authenticated_bundle_v4_in_session(
            &mut session,
            &worker,
            &request,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "Forbidden skill on zero-skill scope.".into(),
                },
                ..SkillPatch::default()
            },
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
            CredentialIdScope::ZeroSkill,
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // Candidate-scoped V4 bundle with non-null memory_policy + compile_search_edit_v4.
    let cand_id = "cand_fedcba9876543210fedcba9876543210";
    let policy = sample_policy(4, 3072);
    let (cand_bundle, cand_record, output_inputs) = build_authenticated_bundle_v4_in_session(
        &mut session,
        &worker,
        &request,
        &SkillPatch {
            content: PatchOp::Set {
                value: "Session-compiled V4 candidate.".into(),
            },
            ..SkillPatch::default()
        },
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Set {
            value: Some(policy.clone()),
        }),
        CredentialIdScope::Candidate(cand_id),
    )
    .await
    .unwrap();
    assert_eq!(cand_bundle.memory_policy.as_ref(), Some(&policy));
    assert_eq!(
        cand_record.id,
        bundle_credential_id(&cand_bundle.digest, Some(cand_id)).unwrap()
    );
    output_inputs.replay_v4(&cand_bundle).unwrap();
    let edit_bundle = output_inputs
        .compile_search_edit_v4(
            &SkillSnapshot {
                content: "Search-edit V4 candidate.".into(),
                ..SkillSnapshot::empty()
            },
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Set {
                value: Some(policy.clone()),
            }),
        )
        .unwrap();
    assert_eq!(edit_bundle.schema_version, BUNDLE_SCHEMA_V4);
    assert_eq!(edit_bundle.memory_policy.as_ref(), Some(&policy));
    output_inputs.replay_v4(&edit_bundle).unwrap();

    replay_v4_record_material_in_session(
        &mut session,
        &worker,
        &cand_record,
        CredentialIdScope::Candidate(cand_id),
        &mut visiting,
    )
    .await
    .unwrap();

    // Wrong scope, wrong namespace, or tampered live profile must fail closed.
    assert!(matches!(
        replay_v4_record_material_in_session(
            &mut session,
            &worker,
            &cand_record,
            CredentialIdScope::ZeroSkill,
            &mut visiting,
        )
        .await,
        Err(Error::Conflict(_))
    ));
    let other_ns = Context::new("other-v4-ns", "worker", Role::Worker).unwrap();
    assert!(matches!(
        replay_v4_record_material_in_session(
            &mut session,
            &other_ns,
            &cand_record,
            CredentialIdScope::Candidate(cand_id),
            &mut visiting,
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // Unattested live profile mutation in the uncommitted session must fail closed.
    let mut tampered_profile = complete.frozen.clone();
    tampered_profile.baseline_skill.content = "Tampered live profile.".into();
    session
        .put(
            &worker,
            "artifact",
            &complete.frozen.id,
            worker.actor(),
            &tampered_profile,
        )
        .await
        .unwrap();
    assert!(matches!(
        replay_v4_record_material_in_session(
            &mut session,
            &worker,
            &cand_record,
            CredentialIdScope::Candidate(cand_id),
            &mut visiting,
        )
        .await,
        Err(Error::Conflict(ref msg))
            if msg == "missing authenticated content authorization; quarantine"
    ));
    drop(session);

    // Install a validly attested fixture on a second store with the same frozen
    // profile and empty-root id, differing only in `root.authorized_by` (which
    // passes both `attested_read` and `EmptyRootAuthorization::validate`), so
    // `exact_root_projection` must reject with `full empty root projection differs`.
    {
        let store_b = Store::open(&dir.path().join("v4-session-alt-root.sqlite3"))
            .await
            .unwrap();
        let mut alt_complete = complete.clone();
        alt_complete.root.authorized_by = "other-fixture-admin".into();
        alt_complete.profile.parent_digest = alt_complete.root.digest().unwrap();
        trusted_compiler_inputs::install_complete_v2(&store_b, &alt_complete)
            .await
            .unwrap();
        let mut s_alt = store_b.session().await.unwrap();
        assert!(matches!(
            replay_v4_record_material_in_session(
                &mut s_alt,
                &worker,
                &cand_record,
                CredentialIdScope::Candidate(cand_id),
                &mut visiting,
            )
            .await,
            Err(Error::Conflict(ref msg)) if msg == "full empty root projection differs"
        ));
        drop(s_alt);
        store_b.close().await;
    }

    // 2) Legacy v1 FrozenCompilerProfile must refuse V4 compilation.
    let legacy = trusted_compiler_inputs::inputs(
        "legacy-v1-ns",
        "legacy-v1-profile",
        SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        &hash(b"legacy-v1-env"),
    );
    trusted_compiler_inputs::install(&store, &legacy)
        .await
        .unwrap();
    let legacy_worker = Context::new("legacy-v1-ns", "worker", Role::Worker).unwrap();
    let legacy_request = CompilerInputRequest {
        profile: legacy.profile.clone(),
        search_parent: legacy.root.skill.clone(),
        baseline: legacy.frozen.baseline_skill.clone(),
        search_parent_strategy: legacy.root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&legacy.root.strategy).unwrap()),
        baseline_strategy: legacy.frozen.baseline_strategy.clone(),
        capabilities: legacy.frozen.capabilities.clone(),
        environment_digest: legacy.frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: 0,
    };
    let mut legacy_session = store.session().await.unwrap();
    let legacy_verified =
        resolve_current_compiler_inputs(&mut legacy_session, &legacy_worker, &legacy_request)
            .await
            .unwrap();
    assert!(matches!(
        legacy_verified.compile_v4(
            &SkillPatch::default(),
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        legacy_verified.original_material_v4(),
        Err(Error::Conflict(_))
    ));
    drop(legacy_session);
    store.close().await;
}

fn clear_all_skill_fields_patch() -> SkillPatch {
    SkillPatch {
        content: PatchOp::Set {
            value: String::new(),
        },
        applicability: PatchOp::Set {
            value: String::new(),
        },
        counterexample: PatchOp::Set {
            value: String::new(),
        },
        required_capabilities: PatchOp::Set { value: vec![] },
        dependencies: PatchOp::Set { value: vec![] },
    }
}

#[test]
fn zero_skill_scope_enforces_empty_root_and_empty_skill_positive_and_negative() {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);

    // Positive: EmptyRoot with empty root.skill and empty resolved skill passes ZeroSkill.
    let empty_parent = ParentMaterialV4::EmptyRoot { root: root.clone() };
    let empty_binding = fixture_binding(&baseline, &empty_parent, 5);
    let zero_ok = compile_authenticated_bundle_v4_from_material(
        &baseline,
        empty_parent.clone(),
        &empty_binding,
        &SkillPatch::default(),
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::ZeroSkill,
    )
    .unwrap();
    assert_eq!(
        fingerprint(&zero_ok.bundle.skill).unwrap(),
        fingerprint(&SkillSnapshot::empty()).unwrap()
    );
    zero_ok
        .validate_and_replay(CredentialIdScope::ZeroSkill)
        .unwrap();
    let zero_json = serde_json::to_value(&zero_ok).unwrap();
    let zero_roundtrip: AuthenticatedBundleRecordV4 = serde_json::from_value(zero_json).unwrap();
    assert_eq!(zero_roundtrip.id, zero_ok.id);

    // Negative A (ApprovedRelease parent must be rejected under ZeroSkill even when
    // the resolved skill is cleared to SkillSnapshot::empty()).
    let v3_parent_bundle = fixture_v3_parent_bundle(&baseline, &root);
    let v3_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v3-zero-reject".into(),
        bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle),
    };
    let v3_binding = fixture_binding(&baseline, &v3_parent, 6);
    let clear_patch = clear_all_skill_fields_patch();
    assert!(matches!(
        compile_authenticated_bundle_v4_from_material(
            &baseline,
            v3_parent.clone(),
            &v3_binding,
            &clear_patch,
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
            CredentialIdScope::ZeroSkill,
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        compile_authenticated_bundle_v4_from_material(
            &baseline,
            v3_parent.clone(),
            &v3_binding,
            &SkillPatch::default(),
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
            CredentialIdScope::ZeroSkill,
        ),
        Err(Error::Conflict(_))
    ));

    // Compile the empty-skill ApprovedRelease record under Candidate scope, then forge
    // an unsuffixed ZeroSkill credential ID and verify self-contained/replay/Deserialize refuse.
    let cand_id = "cand_11112222333344445555666677778888";
    let v3_empty_cand = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v3_parent,
        &v3_binding,
        &clear_patch,
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::Candidate(cand_id),
    )
    .unwrap();
    assert_eq!(
        fingerprint(&v3_empty_cand.bundle.skill).unwrap(),
        fingerprint(&SkillSnapshot::empty()).unwrap()
    );
    let mut forged_v3_zero = v3_empty_cand.clone();
    forged_v3_zero.id =
        credential_id_for_scope(&forged_v3_zero.bundle.digest, CredentialIdScope::ZeroSkill)
            .unwrap();
    assert!(matches!(
        forged_v3_zero.validate_self_contained(),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        forged_v3_zero.validate_and_replay(CredentialIdScope::ZeroSkill),
        Err(Error::Conflict(_))
    ));
    let forged_v3_json = serde_json::to_value(&forged_v3_zero).unwrap();
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(forged_v3_json).is_err());

    // Same check for an ApprovedRelease carrying a V4 parent bundle.
    let v4_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v4-zero-reject".into(),
        bundle: ApprovedReleaseParentBundle::V4(v3_empty_cand.bundle.clone()),
    };
    let v4_binding = fixture_binding(&baseline, &v4_parent, 7);
    assert!(matches!(
        compile_authenticated_bundle_v4_from_material(
            &baseline,
            v4_parent,
            &v4_binding,
            &SkillPatch::default(),
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
            CredentialIdScope::ZeroSkill,
        ),
        Err(Error::Conflict(_))
    ));

    // Negative B: EmptyRoot + any non-empty resolved skill field is rejected under ZeroSkill.
    let non_empty_patches = [
        SkillPatch {
            content: PatchOp::Set {
                value: "non-empty content".into(),
            },
            ..SkillPatch::default()
        },
        SkillPatch {
            applicability: PatchOp::Set {
                value: "non-empty applicability".into(),
            },
            ..SkillPatch::default()
        },
        SkillPatch {
            counterexample: PatchOp::Set {
                value: "non-empty counterexample".into(),
            },
            ..SkillPatch::default()
        },
        SkillPatch {
            required_capabilities: PatchOp::Set {
                value: vec!["cap.read".into()],
            },
            ..SkillPatch::default()
        },
        SkillPatch {
            dependencies: PatchOp::Set {
                value: vec!["dep-skill-1".into()],
            },
            ..SkillPatch::default()
        },
    ];
    for patch in &non_empty_patches {
        assert!(matches!(
            compile_authenticated_bundle_v4_from_material(
                &baseline,
                empty_parent.clone(),
                &empty_binding,
                patch,
                &ImproverPatch::default(),
                &MemoryPolicyPatch::new(PatchOp::Inherit),
                CredentialIdScope::ZeroSkill,
            ),
            Err(Error::Conflict(_))
        ));
    }
    let nonempty_root_cand = compile_authenticated_bundle_v4_from_material(
        &baseline,
        empty_parent,
        &empty_binding,
        &non_empty_patches[0],
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::Candidate(cand_id),
    )
    .unwrap();
    let mut forged_nonempty_zero = nonempty_root_cand;
    forged_nonempty_zero.id = credential_id_for_scope(
        &forged_nonempty_zero.bundle.digest,
        CredentialIdScope::ZeroSkill,
    )
    .unwrap();
    assert!(matches!(
        forged_nonempty_zero.validate_self_contained(),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        forged_nonempty_zero.validate_and_replay(CredentialIdScope::ZeroSkill),
        Err(Error::Conflict(_))
    ));
    let forged_nonempty_json = serde_json::to_value(&forged_nonempty_zero).unwrap();
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(forged_nonempty_json).is_err());

    // Negative C: EmptyRoot with non-empty root.skill is rejected under ZeroSkill even if
    // the patch clears the resolved bundle skill back to empty.
    let mut non_empty_root = root;
    non_empty_root.skill.content = "non-empty root skill".into();
    let non_empty_root_parent = ParentMaterialV4::EmptyRoot {
        root: non_empty_root,
    };
    let non_empty_root_binding = fixture_binding(&baseline, &non_empty_root_parent, 8);
    assert!(matches!(
        compile_authenticated_bundle_v4_from_material(
            &baseline,
            non_empty_root_parent,
            &non_empty_root_binding,
            &clear_patch,
            &ImproverPatch::default(),
            &MemoryPolicyPatch::new(PatchOp::Inherit),
            CredentialIdScope::ZeroSkill,
        ),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn resealed_parent_skill_digest_mismatch_is_rejected() {
    let baseline = fixture_baseline();
    let root = fixture_empty_root(&baseline);
    let v3_parent_bundle = fixture_v3_parent_bundle(&baseline, &root);
    let v3_parent = ParentMaterialV4::ApprovedRelease {
        release_id: "release-v3-seal-check".into(),
        bundle: ApprovedReleaseParentBundle::V3(v3_parent_bundle),
    };
    let binding = fixture_binding(&baseline, &v3_parent, 14);
    let cand_id = "cand_99998888777766665555444433332222";
    let record = compile_authenticated_bundle_v4_from_material(
        &baseline,
        v3_parent,
        &binding,
        &SkillPatch {
            content: PatchOp::Set {
                value: "Seal parent_skill_digest test.".into(),
            },
            ..SkillPatch::default()
        },
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Inherit),
        CredentialIdScope::Candidate(cand_id),
    )
    .unwrap();

    // Mutate only binding.parent_skill_digest and recompute binding.binding_digest so
    // every other seal/input check passes and only parent_skill_digest catches the tamper.
    let mut bad_binding = record.binding.clone();
    bad_binding.parent_skill_digest = "0".repeat(64);
    bad_binding.binding_digest.clear();
    bad_binding.binding_digest = fingerprint(&bad_binding).unwrap();

    let mut tampered_record = record;
    tampered_record.binding = bad_binding;
    assert!(matches!(
        tampered_record.validate_self_contained(),
        Err(Error::Conflict(_))
    ));
    let tampered_json = serde_json::to_value(&tampered_record).unwrap();
    assert!(serde_json::from_value::<AuthenticatedBundleRecordV4>(tampered_json).is_err());
}

#[tokio::test]
async fn session_compile_and_replay_v4_child_from_approved_v3_release_parent() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("activated-v4-parent.sqlite3");
    std::fs::copy(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build/activated.sqlite3"),
        &db_path,
    )
    .unwrap();
    let store = Store::open(&db_path).await.unwrap();
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();

    let profile_id_obj =
        "formal-profile-v2-70c57bb022d4d352c802027fb98c0b911ca82876f3daa94a15bcbf36d424df0b";
    let release_id = "release-78a283d02c8c0ee92257f2d562f01b36";
    let parent_candidate_id = "ee0d9386066e152b94902b121e73a7ec5e324927197c6e0bde384a701cbead37";

    let mut session = store.session().await.unwrap();
    let frozen: FrozenCompilerProfileV2 = session
        .need(&worker, "artifact", profile_id_obj)
        .await
        .unwrap();
    let parent_candidate_value: Value = session
        .need(&worker, "artifact", parent_candidate_id)
        .await
        .unwrap();
    let parent_v3_bundle: ResolvedBundleV3 =
        serde_json::from_value(parent_candidate_value["bundle"].clone()).unwrap();
    assert_eq!(
        parent_v3_bundle.digest,
        "7edb8a5aee693538508ef82ab12327ab13074c32d5bb5b01bcae2d7678d5ee1e"
    );
    let (wm_seq, _) = session.watermark(&worker).await.unwrap().unwrap();
    let request = CompilerInputRequest {
        profile: Profile {
            id: frozen.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: parent_v3_bundle.digest.clone(),
            baseline_digest: fingerprint(&frozen).unwrap(),
        },
        search_parent: parent_v3_bundle.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: parent_v3_bundle.improver.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&parent_v3_bundle.improver).unwrap()),
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: frozen.environment_digest.clone(),
        purpose: frozen.purpose,
        revoke_watermark: u64::try_from(wm_seq).unwrap(),
    };

    // Direct CurrentVerifiedCompilerInputs::compile_v4 must reject a custom non-builtin strategy.
    let verified = resolve_current_compiler_inputs(&mut session, &worker, &request)
        .await
        .unwrap();
    let bad_improver_patch = ImproverPatch {
        instruction: PatchOp::Set {
            value: "Arbitrary custom non-builtin strategy for compile_v4.".into(),
        },
        ..Default::default()
    };
    assert!(matches!(
        verified.compile_v4(
            &SkillPatch::default(),
            &bad_improver_patch,
            &MemoryPolicyPatch::new(PatchOp::Inherit),
        ),
        Err(Error::Forbidden)
    ));

    // ZeroSkill scope must be refused against an ApprovedRelease parent in live session,
    // both when inheriting parent skill and when clearing all skill fields to empty.
    for skill_patch in [SkillPatch::default(), clear_all_skill_fields_patch()] {
        assert!(matches!(
            build_authenticated_bundle_v4_in_session(
                &mut session,
                &worker,
                &request,
                &skill_patch,
                &ImproverPatch::default(),
                &MemoryPolicyPatch::new(PatchOp::Inherit),
                CredentialIdScope::ZeroSkill,
            )
            .await,
            Err(Error::Conflict(_))
        ));
    }

    // Candidate-scoped V4 compilation from the approved V3 release parent exercises
    // content_v4, original_material_v4, and replay_v4_record_material_in_session ApprovedRelease arms.
    let child_cand_id = derive_candidate_id(
        &frozen.namespace,
        "episode-live-v3-parent-to-v4",
        0,
        &parent_v3_bundle.digest,
    )
    .unwrap();
    let child_policy = sample_policy(4, 2048);
    let (child_bundle, child_record, output_inputs) = build_authenticated_bundle_v4_in_session(
        &mut session,
        &worker,
        &request,
        &SkillPatch {
            content: PatchOp::Set {
                value: "Live V4 child derived from approved V3 release parent.".into(),
            },
            ..SkillPatch::default()
        },
        &ImproverPatch::default(),
        &MemoryPolicyPatch::new(PatchOp::Set {
            value: Some(child_policy.clone()),
        }),
        CredentialIdScope::Candidate(&child_cand_id),
    )
    .await
    .unwrap();
    assert_eq!(child_bundle.schema_version, BUNDLE_SCHEMA_V4);
    assert_eq!(child_bundle.parent_digest, parent_v3_bundle.digest);
    assert_eq!(child_bundle.memory_policy.as_ref(), Some(&child_policy));
    assert_eq!(
        child_record.id,
        bundle_credential_id(&child_bundle.digest, Some(&child_cand_id)).unwrap()
    );
    match &child_record.original_parent {
        ParentMaterialV4::ApprovedRelease {
            release_id: got_release_id,
            bundle: ApprovedReleaseParentBundle::V3(got_v3),
        } => {
            assert_eq!(got_release_id, release_id);
            assert_eq!(got_v3.digest, parent_v3_bundle.digest);
        }
        other => panic!("expected ApprovedRelease V3 parent, got {other:?}"),
    }
    output_inputs.replay_v4(&child_bundle).unwrap();

    let mut visiting = BTreeSet::new();
    replay_v4_record_material_in_session(
        &mut session,
        &worker,
        &child_record,
        CredentialIdScope::Candidate(&child_cand_id),
        &mut visiting,
    )
    .await
    .unwrap();

    // Negative replay checks on the live approved V3 parent: wrong candidate ID and
    // uncommitted tamper of the stored V3 parent candidate bundle must fail closed.
    assert!(matches!(
        replay_v4_record_material_in_session(
            &mut session,
            &worker,
            &child_record,
            CredentialIdScope::Candidate("cand_00000000000000000000000000000000"),
            &mut visiting,
        )
        .await,
        Err(Error::Conflict(_))
    ));
    let mut tampered_candidate = parent_candidate_value.clone();
    tampered_candidate["bundle"]["skill"]["content"] = json!("Tampered stored V3 parent skill.");
    session
        .put(
            &admin,
            "artifact",
            parent_candidate_id,
            admin.actor(),
            &tampered_candidate,
        )
        .await
        .unwrap();
    assert!(matches!(
        replay_v4_record_material_in_session(
            &mut session,
            &worker,
            &child_record,
            CredentialIdScope::Candidate(&child_cand_id),
            &mut visiting,
        )
        .await,
        Err(Error::Conflict(_))
    ));
    drop(session);
    store.close().await;
}
