/// Review A0A-20: register a second provider under the same host, freeze a new
/// version of the same profile over it, and look at the old release and at a
/// child compiled on it.
#[tokio::test]
async fn r_refreeze() {
    let Ok(dir) = std::env::var("REV_REFREEZE_DB") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&dir));
    let none = || HostCapabilities { available: Default::default(), granted: Default::default() };
    println!("REV before: prepare {}", v2_prepare(&db, "rev-0", v2_snapshot(), none()).await.0);
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    let mut s = store.session().await.unwrap();
    let bundle: Value = s.need(&admin, "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap())).await.unwrap();
    let old: Value = s.need(&admin, "artifact", bundle["binding"]["profile_registration_id"].as_str().unwrap()).await.unwrap();
    let mut provider: Value = s.need(&admin, "artifact", old["provider_registration_id"].as_str().unwrap()).await.unwrap();
    drop(s);
    store.close().await;
    let old_provider = provider["id"].clone();
    {
        let store = Store::open(&db).await.unwrap();
        let before: evo_engine::formal_authority::FrozenCompilerProfileV2 = serde_json::from_value(old.clone()).unwrap();
        child(&store, &admin, &bundle, &before, &old_provider, "control, before any change").await;
        store.close().await;
    }
    provider["id"] = json!("rev-provider-2");
    println!("REV register second provider -> {:?}", op(&db, &meta, "administrator", json!({"operation":"register_provider","provider":provider})).map(|v| v["status"].clone()));
    println!("REV after second provider: prepare {}", v2_prepare(&db, "rev-1", v2_snapshot(), none()).await.0);
    let mut frozen: evo_engine::formal_authority::FrozenCompilerProfileV2 = serde_json::from_value(old).unwrap();
    frozen.provider_registration_id = "rev-provider-2".into();
    frozen.version += 1;
    frozen.id = String::new();
    frozen.id = frozen.recompute_id().unwrap();
    let command = serde_json::to_value(&FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(frozen.clone()) }).unwrap();
    println!("REV freeze new version -> {:?}", op(&db, &meta, "administrator", command).map(|v| v["status"].clone()));
    println!("REV after freeze: prepare {}", v2_prepare(&db, "rev-2", v2_snapshot(), none()).await.0);
    let store = Store::open(&db).await.unwrap();
    for run in meta["runs"].as_array().unwrap() {
        let host = ctx(Role::Host, "gateway-host");
        let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
        println!("REV after freeze: frozen run -> {:?}", service.read_run_snapshot(&host, run[1].as_str().unwrap()).await.map(|_| "ok"));
    }
    child(&store, &admin, &bundle, &frozen, &old_provider, "after").await;
    store.close().await;
}

/// Review A0A-20 with A0A-18: the exact registration again, and the same id
/// with another build's digest.
#[tokio::test]
async fn r_repeat() {
    let Ok(dir) = std::env::var("AG095_REREGISTER_DB") else {
        return;
    };
    let (_dir, db, meta) = restore(Path::new(&dir));
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    let mut s = store.session().await.unwrap();
    let bundle: Value = s.need(&admin, "artifact", &format!("formal-bundle-{}", meta["bundle"].as_str().unwrap())).await.unwrap();
    let profile: Value = s.need(&admin, "artifact", bundle["binding"]["profile_registration_id"].as_str().unwrap()).await.unwrap();
    let provider: Value = s.need(&admin, "artifact", profile["provider_registration_id"].as_str().unwrap()).await.unwrap();
    drop(s);
    store.close().await;
    let none = || HostCapabilities { available: Default::default(), granted: Default::default() };
    let audit = |db: &Path| own_sqlite(db, "import sqlite3,sys\ncon=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)\nprint(con.execute('select count(*) from audit').fetchone()[0])", &[]).trim().to_owned();
    let mut other = provider.clone();
    other["transport_code_digest"] = json!(hash(b"another build"));
    other["model_identity_material"]["transport_code_digest"] = json!(hash(b"another build"));
    other["model_digest"] = json!(evo_core::canonical_fingerprint(&other["model_identity_material"]).unwrap());
    for (label, body) in [("same id, other build's digest", other), ("the exact registration again", provider)] {
        let (before, rows) = (table_dump(&db), audit(&db));
        let out = op(&db, &meta, "administrator", json!({"operation":"register_provider","provider":body}));
        println!("REV repeat [{label}] -> {:?}; tables unchanged={} audit rows {rows} -> {}", out.map(|v| v["status"].clone()), table_dump(&db) == before, audit(&db));
        println!("REV repeat [{label}] prepare {}", v2_prepare(&db, &format!("rev-{}", label.len()), v2_snapshot(), none()).await.0);
    }
}
async fn child(store: &Store, admin: &Context, bundle: &Value, frozen: &evo_engine::formal_authority::FrozenCompilerProfileV2, old_provider: &Value, label: &str) {
    println!("REV child compile [{label}]");
    let loaded = evo_engine::formal_authority::LoadedFrozenCompilerProfile::from(frozen.clone());
    let mut s = store.session().await.unwrap();
    let watermark = s.watermark(admin).await.unwrap().unwrap().0 as u64;
    let parent: evo_core::contract::ResolvedBundleV3 = serde_json::from_value(bundle["bundle"].clone()).unwrap();
    let request = CompilerInputRequest {
        profile: Profile { id: frozen.profile_id.clone(), evolution_enabled: true, parent_digest: parent.digest.clone(), baseline_digest: loaded.baseline_digest().unwrap() },
        search_parent: parent.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: parent.improver.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: v2_env_digest(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let worker = ctx(Role::Worker, PROPOSER);
    match Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request)).await {
        Ok(v) => {
            let ids: Vec<_> = v.binding().closure.nodes.iter().filter(|n| n.schema_version == "rsia.registered_external_provider.v3").map(|n| n.id.clone()).collect();
            println!("REV child of the old release: compile inputs ok, v3 providers in its closure {ids:?} (old {old_provider})");
        }
        Err(e) => println!("REV child of the old release: compile inputs -> Err {e:?}"),
    }
    drop(s);
}
