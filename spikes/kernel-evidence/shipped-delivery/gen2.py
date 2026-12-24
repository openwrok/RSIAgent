# Builds the test file: harness + new_registration.rs + the "shipped rsia" tests below.
import re
S='/tmp/claude-0/s/679736282002/scratchpad/'
base=open(S+'rev20/keep/new_registration.rs').read()
harness=open(S+'d20/harness.final.rs').read()
a=base.index('#[tokio::test]\nasync fn r_new_registration()'); b=base.index('/// What the page does not say:')
fn=base[a:b]
# the evaluation part of r_new_registration, unchanged except for the reads of the old release
i=fn.index('    let Records { provider, meter, frozen, root, environment: new_env } = records;')
j=fn.index('    old_check(&db, &old, "after activate of the new release").await;')
chain=fn[i:j]
chain=re.sub(r'\n[^\n]*old_check\([^\n]*\n','\n',chain)
chain=re.sub(r'\n[^\n]*old_check\([^\n]*\n','\n',chain)
assert 'old_check' not in chain
assert chain.count('"set":set,')==1; chain=chain.replace('"set":set,','"set":at.set,')
x='assert_eq!(stored["schema_version"], "rsia.authenticated_bundle.v3");'
assert chain.count(x)==1; chain=chain.replace(x,'')
new='''
// ---- Review: can the shipped `rsia` deliver a formally approved release? ----

/// What the real `rsia mcp` / `rsia serve` stored for their own prepares.
fn rsia_sends(which: &str) -> (evo_core::contract::SystemSnapshotV3, HostCapabilities, String) {
    let all: Value = serde_json::from_slice(&std::fs::read(std::env::var("REV_RSIA_SENDS").unwrap()).unwrap()).unwrap();
    let v = &all[which];
    (
        serde_json::from_value(v["snapshot"].clone()).unwrap(),
        serde_json::from_value(v["capabilities"].clone()).unwrap(),
        v["environment"].as_str().unwrap().into(),
    )
}

fn sealed(
    mut host: evo_engine::formal_authority::RegisteredFormalHostV2,
    mut set: RegisteredPrincipalSet,
) -> (evo_engine::formal_authority::RegisteredFormalHostV2, RegisteredPrincipalSet) {
    host.host_id = host.snapshot.host_id.clone();
    host.host_version = host.snapshot.host_version.clone();
    host.id = host.recompute_id().unwrap();
    set.id = format!("formal-principals-{}", host.id);
    set.host_registration_id = host.id.clone();
    (host, set)
}

/// The older record formats (host v1, profile v1), which the operator socket
/// still takes. `environment` is written into the profile as it is given.
fn legacy_records(
    host: &evo_engine::formal_authority::RegisteredFormalHostV2,
    set: &RegisteredPrincipalSet,
    environment: &str,
) -> (
    evo_engine::formal_authority::RegisteredFormalHost,
    RegisteredPrincipalSet,
    evo_engine::formal_authority::RegisteredExternalProviderV3,
    RegisteredResourceInstrumentation,
    evo_engine::formal_authority::FrozenCompilerProfile,
    evo_engine::formal_authority::EmptyRootAuthorization,
) {
    let snapshot = json!({"schema_version":"rsia.system_snapshot.v2","profile_id":"default","host_id":host.host_id,
        "host_version":host.host_version,"model_id":host.snapshot.model_id,"tools":[],
        "mandatory_context_digest":host.snapshot.mandatory_context_digest});
    let mut set = set.clone();
    set.id = "formal-principals-formal-host-v1-default".into();
    set.host_registration_id = "formal-host-v1-default".into();
    let mut old = serde_json::to_value(host).unwrap();
    old["schema_version"] = json!("rsia.registered_formal_host.v1");
    old["id"] = json!("formal-host-v1-default");
    old["snapshot"] = snapshot.clone();
    old["credential_binding_digest"] = json!(set.binding_digest().unwrap());
    let old: evo_engine::formal_authority::RegisteredFormalHost = serde_json::from_value(old).unwrap();
    set.validate(&old).unwrap();
    let mut named = host.clone();
    named.id = old.id.clone();
    let r = new_records(&named, "default", "legacy");
    let mut frozen = serde_json::to_value(&r.frozen).unwrap();
    frozen["schema_version"] = json!("rsia.frozen_compiler_profile.v1");
    frozen["id"] = json!("profile-v1-default");
    frozen["system_snapshot"] = snapshot;
    frozen["environment_digest"] = json!(environment);
    let frozen: evo_engine::formal_authority::FrozenCompilerProfile = serde_json::from_value(frozen).unwrap();
    let mut root = r.root;
    root.profile_registration_id = frozen.id.clone();
    root.profile_digest = fingerprint(&frozen).unwrap();
    (old, set, r.provider, r.meter, frozen, root)
}

/// Registers profile_id "default", runs an evaluation to `activate`, asks for
/// it like a custom host does, and leaves the database for the real `rsia`.
/// REV_RECORDS=current: host v2 and profile v2. legacy-http / legacy-mcp: host
/// v1 and profile v1 whose environment_digest is the one `rsia` sends.
#[tokio::test]
async fn r_default() {
    let Ok(save_to) = std::env::var("REV_DEFAULT_OUT") else {
        return;
    };
    let kind = std::env::var("REV_RECORDS").unwrap();
    let (_dir, db, old) = restore(Path::new(&std::env::var("REV_NEWREG_DB").unwrap()));
    let (host2, set2) = new_host(&old, "default");
    let admin_role = "administrator";
    let host: evo_engine::formal_authority::LoadedRegisteredFormalHost;
    let at: Registered;
    struct Any {
        provider: evo_engine::formal_authority::RegisteredExternalProviderV3,
        meter: RegisteredResourceInstrumentation,
        frozen: evo_engine::formal_authority::LoadedFrozenCompilerProfile,
        root: evo_engine::formal_authority::EmptyRootAuthorization,
        environment: String,
    }
    type Records = Any;
    let (records, freeze) = if kind == "current" {
        let r = new_records(&host2, "default", "default");
        at = Registered { host: serde_json::to_value(&host2).unwrap(), set: serde_json::to_value(&set2).unwrap() };
        host = host2.clone().into();
        let freeze = FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(r.frozen.clone()) };
        (Any { provider: r.provider, meter: r.meter, frozen: r.frozen.into(), root: r.root, environment: r.environment }, freeze)
    } else {
        let (_, _, environment) = rsia_sends(kind.strip_prefix("legacy-").unwrap());
        let (old_host, set, provider, meter, frozen, root) = legacy_records(&host2, &set2, &environment);
        at = Registered { host: serde_json::to_value(&old_host).unwrap(), set: serde_json::to_value(&set).unwrap() };
        host = old_host.into();
        let freeze = FormalOperatorCommand::FreezeProfile { profile: Box::new(frozen.clone()) };
        (Any { provider, meter, frozen: frozen.into(), root, environment }, freeze)
    };
    println!("REV records {kind}, profile environment_digest {}", records.environment);
    assert!(attempt(&db, &at, admin_role, "bootstrap", &FormalOperatorCommand::Bootstrap));
    assert!(attempt(&db, &at, admin_role, "register_provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(records.provider.clone()) }));
    assert!(attempt(&db, &at, admin_role, "register_meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(records.meter.clone()) }));
    assert!(attempt(&db, &at, admin_role, "freeze_profile", &freeze));
    assert!(attempt(&db, &at, admin_role, "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(records.root.clone()) }));
@CHAIN@
    let own = evo_core::contract::SystemSnapshotV3 { profile_id: "default".into(), ..v2_snapshot() };
    println!("REV control, custom host under \\"default\\": prepare {}", prepare_for(&db, "default-control", own).await);
    std::fs::create_dir_all(&save_to).unwrap();
    for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ag095.sqlite3") {
            std::fs::copy(entry.path(), Path::new(&save_to).join(&name)).unwrap();
        }
    }
    std::fs::write(Path::new(&save_to).join("meta.json"), serde_json::to_vec(&meta2).unwrap()).unwrap();
    println!("REV saved");
}

/// Same database after `rsia` ran on it: the custom-host call once more.
#[tokio::test]
async fn r_default_control() {
    let Ok(db) = std::env::var("REV_CONTROL_DB") else {
        return;
    };
    let own = evo_core::contract::SystemSnapshotV3 { profile_id: "default".into(), ..v2_snapshot() };
    println!("REV control after rsia: prepare {}", prepare_for(Path::new(&db), "default-control-2", own).await);
}

/// The error text behind the public code `conflict`: the library call with the
/// exact configuration the real `rsia` used on this database.
#[tokio::test]
async fn r_text() {
    let Ok(db) = std::env::var("REV_TEXT_DB") else {
        return;
    };
    for which in ["http", "mcp"] {
        let (snapshot, caps, _) = rsia_sends(which);
        let store = Store::open(Path::new(&db)).await.unwrap();
        let service = evo_engine::service::HostService::new(store.clone(), ctx(Role::Host, "gateway-host")).unwrap();
        let config = evo_engine::service::CompleteHostPrepareConfig {
            profile_id: "default".into(),
            host_surface_id: format!("rsia-{which}-structural-surface-v3"),
            system_snapshot: snapshot,
            host_capabilities: caps,
            evolution_enabled: true,
            capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
        };
        let request = evo_core::Prepare { request_key: format!("text-{which}"), goal: "cleanup probe goal".into(), capabilities: vec![] };
        let out = service.prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config).await;
        println!("REV text, rsia's own {which} configuration: {:?}", out.map(|p| p.skills.iter().map(|s| s.content.clone()).collect::<Vec<_>>()));
        drop(service);
        store.close().await;
    }
}

/// Which registrations `bootstrap` and `freeze_profile` take, compared with
/// what `rsia` sends.
#[tokio::test]
async fn r_match() {
    let Ok(dir) = std::env::var("REV_MATCH_DB") else {
        return;
    };
    let admin = "administrator";
    let wire = evo_core::model_protocol::registered_chat_wire_v1_tool_source();
    for which in ["http", "mcp"] {
        let (sent, caps, environment) = rsia_sends(which);
        assert_eq!(sent.environment_digest(&caps).unwrap(), environment);
        println!("REV == {which}: rsia sends environment_digest {environment}");
        let (_dir, db, old) = restore(Path::new(&dir));
        let (base, set) = new_host(&old, "default");

        // 1. A complete host with exactly the snapshot rsia sends.
        let mut exact = base.clone();
        exact.snapshot = sent.clone();
        exact.capabilities = caps.clone();
        let (exact, exact_set) = sealed(exact, set.clone());
        println!("REV validate_content -> {:?}", exact.validate_content());
        let at = Registered { host: serde_json::to_value(&exact).unwrap(), set: serde_json::to_value(&exact_set).unwrap() };
        attempt(&db, &at, admin, "bootstrap, host v2 with rsia's exact snapshot", &FormalOperatorCommand::Bootstrap);

        // 2. The nearest complete host: only the tool source (and its names) differ.
        let mut near = exact.clone();
        near.snapshot.tool_source = wire.clone();
        near.snapshot.tools = vec![];
        let (near, near_set) = sealed(near, set.clone());
        println!("REV nearest host v2: environment_digest {}", near.snapshot.environment_digest(&caps).unwrap());
        let at = Registered { host: serde_json::to_value(&near).unwrap(), set: serde_json::to_value(&near_set).unwrap() };
        if attempt(&db, &at, admin, "bootstrap, nearest host v2", &FormalOperatorCommand::Bootstrap) {
            let mut r = new_records(&near, "default", which);
            attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(r.provider.clone()) });
            attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(r.meter.clone()) });
            r.frozen.capabilities = caps.clone();
            for (label, snapshot, digest) in [
                ("freeze profile v2 with rsia's snapshot", sent.clone(), environment.clone()),
                ("freeze profile v2 with the host's snapshot but rsia's digest", near.snapshot.clone(), environment.clone()),
                ("freeze profile v2, all from the host", near.snapshot.clone(), near.snapshot.environment_digest(&caps).unwrap()),
            ] {
                let mut p = r.frozen.clone();
                p.system_snapshot = snapshot;
                p.environment_digest = digest;
                p.id = String::new();
                p.id = p.recompute_id().unwrap();
                attempt(&db, &at, admin, label, &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(p) });
            }
        }

        // 3. The older record formats.
        let (_dir, db, _) = restore(Path::new(&dir));
        let (old_host, old_set, provider, meter, frozen, root) = legacy_records(&base, &set, &environment);
        let at = Registered { host: serde_json::to_value(&old_host).unwrap(), set: serde_json::to_value(&old_set).unwrap() };
        attempt(&db, &at, admin, "bootstrap, host v1", &FormalOperatorCommand::Bootstrap);
        attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(provider) });
        attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(meter) });
        attempt(&db, &at, admin, "freeze profile v1 with rsia's digest", &FormalOperatorCommand::FreezeProfile { profile: Box::new(frozen) });
        attempt(&db, &at, admin, "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(root) });
    }
}
'''.replace('@CHAIN@',chain)
open(S+'rev20/keep/shipped-rsia/shipped_rsia.rs','w').write(new)
E=S+'rev20/src/crates/evo-engine/tests/activated_release_delivery_formal.rs'
open(E,'w').write(harness+'\n'+base+'\n'+new)
