//! Real `rsia serve` subprocess integration tests for multi-identity loading,
//! pre-bind fail-closed rejection across all 14 error classes, single-identity
//! byte-for-byte preservation, restart token rotation/revocation with queued
//! job completion, and zero-leak credential hygiene
//! (plan2:AM-22, plan2:D-49, plan2:D-51, plan2:D-97, plan2:D-112).

#![cfg(unix)]

use evo_core::{Context, Role, hash};
use evo_engine::dispatch::{ManagementJobState, ManagementJobV2};
use evo_http::{IDENTITIES_SCHEMA_V1, MAX_IDENTITIES_FILE_BYTES, current_effective_uid};
use evo_storage::Store;
use serde_json::{Value, json};
use std::{
    fs::{self, File, Permissions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ALL_AUTH_ENV_KEYS: [&str; 7] = [
    "RSIA_AGENT_IDENTITIES_FILE",
    "RSIA_HTTP_TOKEN",
    "RSIA_HOST_TOKEN",
    "RSIA_ADMIN_TOKEN",
    "RSIA_ADMIN_TOKEN_SHA256",
    "RSIA_EVALUATOR_TOKEN",
    "RSIA_MANAGEMENT_TOKEN",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-id-serve-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private scratch dir");
        Self(path.canonicalize().expect("canonicalize scratch dir"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ServerChild(Child);

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .expect("create fixture file");
    file.write_all(bytes).expect("write fixture file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set file mode");
}

fn base_rsia_command(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.current_dir(cwd).stdin(Stdio::null());
    for key in ALL_AUTH_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd
}

fn assert_no_secrets(bytes: &[u8], secrets: &[&str], context: &str) {
    let text = String::from_utf8_lossy(bytes);
    for secret in secrets {
        assert!(!text.contains(secret), "secret token leaked in {context}");
    }
}

fn read_process_cmdline(pid: u32) -> Vec<u8> {
    #[cfg(target_os = "linux")]
    {
        fs::read(format!("/proc/{pid}/cmdline")).expect("read /proc/<pid>/cmdline")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("ps")
            .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
            .stdin(Stdio::null())
            .output()
            .expect("inspect process cmdline via ps");
        assert!(out.status.success(), "ps must succeed for owned child");
        out.stdout
    }
}

fn check_tree_no_secrets(root: &Path, secrets: &[&str]) {
    for entry in fs::read_dir(root).expect("read dir") {
        let path = entry.unwrap().path();
        if path.is_dir() {
            check_tree_no_secrets(&path, secrets);
        } else if path.is_file() {
            // Skip intentionally written token files themselves when scanning data/log dirs.
            let bytes = fs::read(&path).expect("read artifact file");
            assert_no_secrets(&bytes, secrets, &path.display().to_string());
        }
    }
}

fn stable_id(prefix: &str, ctx: &Context, operation: &str, request_key: &str) -> String {
    let digest = hash(
        format!(
            "{}\0{}\0{}\0{}",
            ctx.namespace(),
            ctx.actor(),
            operation,
            request_key
        )
        .as_bytes(),
    );
    format!("{prefix}-{}", &digest[..24])
}

async fn wait_for_listening_addr(
    server: &mut ServerChild,
    stderr_path: &Path,
    secrets: &[&str],
) -> String {
    for _ in 0..600 {
        let raw = fs::read(stderr_path).unwrap_or_default();
        assert_no_secrets(&raw, secrets, "server stderr");
        let text = String::from_utf8_lossy(&raw);
        if let Some(addr) = text
            .lines()
            .find_map(|line| line.strip_prefix("rsia http listening on "))
        {
            return format!("http://{addr}");
        }
        if let Some(status) = server.0.try_wait().expect("poll child") {
            panic!("rsia serve exited early with {status:?}; stderr={text}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stderr = fs::read_to_string(stderr_path).unwrap_or_default();
    panic!("rsia serve did not bind listening socket; stderr={stderr}");
}

#[test]
fn mt01_all_14_identity_error_classes_fail_before_binding_port_without_leaking_tokens() {
    let scratch = Scratch::new("mt01");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    // Keep a real TCP listener bound to `occupied_addr` for every negative case.
    // If `rsia serve` attempted to bind before validating identities, it would
    // fail with "failed to bind ..." instead of the exact identity error class.
    let occupied_listener = TcpListener::bind("127.0.0.1:0").expect("bind sentinel port");
    let occupied_addr = occupied_listener.local_addr().unwrap().to_string();

    let tok_a = "MT01-SECRET-AGENT-A-0123456789";
    let tok_b = "MT01-SECRET-AGENT-B-0123456789";
    let tok_bad_tab = "MT01-SECRET-BAD-TAB-\t0123456789";
    let tok_admin = "MT01-SECRET-ADMIN---0123456789";
    let tok_eval = "MT01-SECRET-EVAL----0123456789";
    let tok_http = "MT01-SECRET-HTTP----0123456789";
    let tok_host = "MT01-SECRET-HOST----0123456789";
    let all_secrets = [
        tok_a,
        tok_b,
        tok_bad_tab,
        tok_admin,
        tok_eval,
        tok_http,
        tok_host,
    ];

    let tok_a_file = scratch.0.join("tok-a");
    let tok_b_file = scratch.0.join("tok-b");
    write_mode_file(&tok_a_file, format!("{tok_a}\n").as_bytes(), 0o600);
    write_mode_file(&tok_b_file, format!("{tok_b}\n").as_bytes(), 0o600);

    let single_agent_doc = |tok_file: &Path, ns: &str, actor: &str, host_class: &str| {
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": ns,
            "identities": [{
                "role": "agent",
                "actor": actor,
                "token_file": tok_file.to_str().unwrap(),
                "host_class": host_class,
                "ingress": "mcp_bridge"
            }]
        })
        .to_string()
    };

    let valid_id_file = scratch.0.join("valid.json");
    write_mode_file(
        &valid_id_file,
        single_agent_doc(&tok_a_file, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );
    let rel_tok_id = scratch.0.join("rel-tok.json");
    write_mode_file(
        &rel_tok_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [{
                "role": "agent",
                "actor": "claude-code",
                "token_file": "tok-a",
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );

    // 1. identity_file_invalid_permissions (identities file 0644 + token file 0644)
    let bad_perm_id = scratch.0.join("bad-perm.json");
    write_mode_file(
        &bad_perm_id,
        single_agent_doc(&tok_a_file, "default", "claude-code", "claude-code").as_bytes(),
        0o644,
    );
    let bad_perm_tok = scratch.0.join("bad-perm.tok");
    write_mode_file(&bad_perm_tok, format!("{tok_a}\n").as_bytes(), 0o644);
    let id_for_bad_perm_tok = scratch.0.join("id-bad-perm-tok.json");
    write_mode_file(
        &id_for_bad_perm_tok,
        single_agent_doc(&bad_perm_tok, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 2. identity_file_owner_mismatch (works as both non-root and root without skipping)
    let euid = current_effective_uid().expect("resolve current euid");
    let foreign_owned_file = if euid == 0 {
        let p = scratch.0.join("foreign-owner-0600.dat");
        write_mode_file(&p, b"FOREIGN-OWNER-TOKEN-0123456789\n", 0o600);
        if std::os::unix::fs::chown(&p, Some(65534), None).is_err() {
            std::os::unix::fs::chown(&p, Some(1), None)
                .expect("root must chown foreign-owner fixture");
        }
        p
    } else {
        use std::os::unix::fs::MetadataExt;
        ["/etc/master.passwd", "/etc/shadow"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| {
                fs::symlink_metadata(p)
                    .map(|m| m.file_type().is_file() && m.uid() != euid)
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| {
                let p = fs::canonicalize("/etc/hosts").expect("canonical /etc/hosts");
                let meta = fs::symlink_metadata(&p).expect("lstat /etc/hosts");
                assert_ne!(
                    meta.uid(),
                    euid,
                    "fallback foreign fixture must be owned by a different UID"
                );
                p
            })
    };
    let id_for_foreign_tok = scratch.0.join("id-foreign-tok.json");
    write_mode_file(
        &id_for_foreign_tok,
        single_agent_doc(&foreign_owned_file, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 2b. Missing identities file & missing token file (must report invalid_permissions, not symlink)
    let missing_id_file = scratch.0.join("missing-identities.json");
    let missing_tok_file = scratch.0.join("missing.tok");
    let id_for_missing_tok = scratch.0.join("id-missing-tok.json");
    write_mode_file(
        &id_for_missing_tok,
        single_agent_doc(&missing_tok_file, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 2c. Empty token_file, invalid host_class on host, 9th agent, duplicate host host_class
    let empty_tok_field_id = scratch.0.join("empty-tok-field.json");
    write_mode_file(
        &empty_tok_field_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [{
                "role": "agent",
                "actor": "claude-code",
                "token_file": "",
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    let bad_host_hc_id = scratch.0.join("bad-host-hc.json");
    write_mode_file(
        &bad_host_hc_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [
                {
                    "role": "agent",
                    "actor": "claude-code",
                    "token_file": tok_a_file.to_str().unwrap(),
                    "host_class": "claude-code",
                    "ingress": "mcp_bridge"
                },
                {
                    "role": "host",
                    "actor": "bad-host",
                    "token_file": tok_b_file.to_str().unwrap(),
                    "host_class": "Bad_Host"
                }
            ]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    let nine_agents: Vec<Value> = (0..9)
        .map(|i| {
            json!({
                "role": "agent",
                "actor": format!("agent-{i}"),
                "token_file": tok_a_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            })
        })
        .collect();
    let nine_agents_id = scratch.0.join("nine-agents.json");
    write_mode_file(
        &nine_agents_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": nine_agents
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    let dup_host_hc_id = scratch.0.join("dup-host-hc.json");
    write_mode_file(
        &dup_host_hc_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [
                {
                    "role": "agent",
                    "actor": "claude-code",
                    "token_file": tok_a_file.to_str().unwrap(),
                    "host_class": "claude-code",
                    "ingress": "mcp_bridge"
                },
                {
                    "role": "host",
                    "actor": "host-one",
                    "token_file": tok_b_file.to_str().unwrap(),
                    "host_class": "claude-code"
                },
                {
                    "role": "host",
                    "actor": "host-two",
                    "token_file": tok_b_file.to_str().unwrap(),
                    "host_class": "claude-code"
                }
            ]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );

    // 3. identity_file_symlink (identities symlink + token symlink)
    let id_symlink = scratch.0.join("id-symlink.json");
    symlink(&valid_id_file, &id_symlink).unwrap();
    let tok_symlink = scratch.0.join("tok-symlink");
    symlink(&tok_a_file, &tok_symlink).unwrap();
    let id_for_tok_symlink = scratch.0.join("id-tok-symlink.json");
    write_mode_file(
        &id_for_tok_symlink,
        single_agent_doc(&tok_symlink, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 4. identity_schema_invalid (unknown key + oversized > 64 KiB)
    let bad_schema_id = scratch.0.join("bad-schema.json");
    write_mode_file(
        &bad_schema_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "extra": true,
            "identities": [{
                "role": "agent",
                "actor": "claude-code",
                "token_file": tok_a_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    let oversized_id = scratch.0.join("oversized.json");
    let mut big = vec![b' '; MAX_IDENTITIES_FILE_BYTES + 1];
    big[0] = b'{';
    big[MAX_IDENTITIES_FILE_BYTES] = b'}';
    write_mode_file(&oversized_id, &big, 0o600);

    // 5. identity_namespace_mismatch
    let ns_mismatch_id = scratch.0.join("ns-mismatch.json");
    write_mode_file(
        &ns_mismatch_id,
        single_agent_doc(&tok_a_file, "other-ns", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 6. identity_count_out_of_range (0 agents, and host without matching agent)
    let no_agent_id = scratch.0.join("no-agent.json");
    write_mode_file(
        &no_agent_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [{
                "role": "observer",
                "actor": "hub",
                "token_file": tok_a_file.to_str().unwrap()
            }]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );
    let orphan_host_id = scratch.0.join("orphan-host.json");
    write_mode_file(
        &orphan_host_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [
                {
                    "role": "agent",
                    "actor": "claude-code",
                    "token_file": tok_a_file.to_str().unwrap(),
                    "host_class": "claude-code",
                    "ingress": "mcp_bridge"
                },
                {
                    "role": "host",
                    "actor": "codex-host",
                    "token_file": tok_b_file.to_str().unwrap(),
                    "host_class": "codex"
                }
            ]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );

    // 7. identity_duplicate_actor
    let dup_actor_id = scratch.0.join("dup-actor.json");
    write_mode_file(
        &dup_actor_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [
                {
                    "role": "agent",
                    "actor": "claude-code",
                    "token_file": tok_a_file.to_str().unwrap(),
                    "host_class": "claude-code",
                    "ingress": "mcp_bridge"
                },
                {
                    "role": "agent",
                    "actor": "claude-code",
                    "token_file": tok_b_file.to_str().unwrap(),
                    "host_class": "codex",
                    "ingress": "http"
                }
            ]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );

    // 8. identity_reserved_actor (built-in reserved + dynamic --evaluator-actor)
    let reserved_builtin_id = scratch.0.join("reserved-builtin.json");
    write_mode_file(
        &reserved_builtin_id,
        single_agent_doc(&tok_a_file, "default", "rsia-restore-scrub", "claude-code").as_bytes(),
        0o600,
    );
    let reserved_eval_id = scratch.0.join("reserved-eval.json");
    write_mode_file(
        &reserved_eval_id,
        single_agent_doc(&tok_a_file, "default", "custom-eval", "claude-code").as_bytes(),
        0o600,
    );

    // 9. identity_host_class_invalid
    let bad_hc_id = scratch.0.join("bad-hc.json");
    write_mode_file(
        &bad_hc_id,
        single_agent_doc(&tok_a_file, "default", "claude-code", "Claude_Code").as_bytes(),
        0o600,
    );

    // 10. identity_token_invalid (tab control char in token file)
    let bad_tab_file = scratch.0.join("bad-tab.tok");
    write_mode_file(&bad_tab_file, tok_bad_tab.as_bytes(), 0o600);
    let id_bad_tab = scratch.0.join("id-bad-tab.json");
    write_mode_file(
        &id_bad_tab,
        single_agent_doc(&bad_tab_file, "default", "claude-code", "claude-code").as_bytes(),
        0o600,
    );

    // 11. identity_token_duplicate (two entries sharing same token, and entry colliding with admin digest)
    let tok_a_copy_file = scratch.0.join("tok-a-copy");
    write_mode_file(&tok_a_copy_file, tok_a.as_bytes(), 0o600);
    let dup_tok_id = scratch.0.join("dup-tok.json");
    write_mode_file(
        &dup_tok_id,
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": "default",
            "identities": [
                {
                    "role": "agent",
                    "actor": "a1",
                    "token_file": tok_a_file.to_str().unwrap(),
                    "host_class": "claude-code",
                    "ingress": "mcp_bridge"
                },
                {
                    "role": "agent",
                    "actor": "a2",
                    "token_file": tok_a_copy_file.to_str().unwrap(),
                    "host_class": "codex",
                    "ingress": "http"
                }
            ]
        })
        .to_string()
        .as_bytes(),
        0o600,
    );

    type ServeRefusalCase<'a> = (&'a str, Vec<(&'a str, String)>, &'a str);

    let tok_a_digest = hash(tok_a.as_bytes());
    let cases: Vec<ServeRefusalCase<'_>> = vec![
        (
            "perm_identities",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                bad_perm_id.to_str().unwrap().to_owned(),
            )],
            "identity_file_invalid_permissions",
        ),
        (
            "relative_existing_identities",
            vec![("RSIA_AGENT_IDENTITIES_FILE", "valid.json".to_owned())],
            "identity_file_invalid_permissions",
        ),
        (
            "relative_existing_token_file",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                rel_tok_id.to_str().unwrap().to_owned(),
            )],
            "identity_file_invalid_permissions entry=0",
        ),
        (
            "perm_token",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_for_bad_perm_tok.to_str().unwrap().to_owned(),
            )],
            "identity_file_invalid_permissions entry=0",
        ),
        (
            "owner_identities",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                foreign_owned_file.to_str().unwrap().to_owned(),
            )],
            "identity_file_owner_mismatch",
        ),
        (
            "owner_token",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_for_foreign_tok.to_str().unwrap().to_owned(),
            )],
            "identity_file_owner_mismatch entry=0",
        ),
        (
            "missing_identities",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                missing_id_file.to_str().unwrap().to_owned(),
            )],
            "identity_file_invalid_permissions",
        ),
        (
            "missing_token",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_for_missing_tok.to_str().unwrap().to_owned(),
            )],
            "identity_file_invalid_permissions entry=0",
        ),
        (
            "empty_token_file_field",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                empty_tok_field_id.to_str().unwrap().to_owned(),
            )],
            "identity_schema_invalid entry=0",
        ),
        (
            "host_class_invalid_on_host",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                bad_host_hc_id.to_str().unwrap().to_owned(),
            )],
            "identity_host_class_invalid entry=1",
        ),
        (
            "count_ninth_agent_entry_index",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                nine_agents_id.to_str().unwrap().to_owned(),
            )],
            "identity_count_out_of_range entry=8",
        ),
        (
            "count_duplicate_host_class_entry_index",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                dup_host_hc_id.to_str().unwrap().to_owned(),
            )],
            "identity_count_out_of_range entry=2",
        ),
        (
            "bad_admin_env_token_short",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_ADMIN_TOKEN", "short".to_owned()),
            ],
            "identity_token_invalid",
        ),
        (
            "bad_evaluator_env_token_ctrl",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_EVALUATOR_TOKEN", tok_bad_tab.to_owned()),
            ],
            "identity_token_invalid",
        ),
        (
            "empty_identities_with_http_conflict",
            vec![
                ("RSIA_AGENT_IDENTITIES_FILE", String::new()),
                ("RSIA_HTTP_TOKEN", tok_http.to_owned()),
            ],
            "identity_source_conflict",
        ),
        (
            "empty_admin_digest_invalid",
            vec![("RSIA_ADMIN_TOKEN_SHA256", String::new())],
            "admin_token_digest_invalid",
        ),
        (
            "symlink_identities",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_symlink.to_str().unwrap().to_owned(),
            )],
            "identity_file_symlink",
        ),
        (
            "symlink_token",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_for_tok_symlink.to_str().unwrap().to_owned(),
            )],
            "identity_file_symlink entry=0",
        ),
        (
            "schema_unknown_key",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                bad_schema_id.to_str().unwrap().to_owned(),
            )],
            "identity_schema_invalid",
        ),
        (
            "schema_oversized",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                oversized_id.to_str().unwrap().to_owned(),
            )],
            "identity_schema_invalid",
        ),
        (
            "namespace_mismatch",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                ns_mismatch_id.to_str().unwrap().to_owned(),
            )],
            "identity_namespace_mismatch",
        ),
        (
            "count_no_agent",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                no_agent_id.to_str().unwrap().to_owned(),
            )],
            "identity_count_out_of_range",
        ),
        (
            "count_orphan_host",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                orphan_host_id.to_str().unwrap().to_owned(),
            )],
            "identity_count_out_of_range entry=1",
        ),
        (
            "duplicate_actor",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                dup_actor_id.to_str().unwrap().to_owned(),
            )],
            "identity_duplicate_actor entry=1",
        ),
        (
            "reserved_builtin",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                reserved_builtin_id.to_str().unwrap().to_owned(),
            )],
            "identity_reserved_actor entry=0",
        ),
        (
            "reserved_evaluator_actor",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                reserved_eval_id.to_str().unwrap().to_owned(),
            )],
            "identity_reserved_actor entry=0",
        ),
        (
            "host_class_invalid",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                bad_hc_id.to_str().unwrap().to_owned(),
            )],
            "identity_host_class_invalid entry=0",
        ),
        (
            "token_invalid_tab",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                id_bad_tab.to_str().unwrap().to_owned(),
            )],
            "identity_token_invalid entry=0",
        ),
        (
            "token_duplicate_entries",
            vec![(
                "RSIA_AGENT_IDENTITIES_FILE",
                dup_tok_id.to_str().unwrap().to_owned(),
            )],
            "identity_token_duplicate entry=1",
        ),
        (
            "token_duplicate_admin_sha256",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_ADMIN_TOKEN_SHA256", tok_a_digest),
            ],
            "identity_token_duplicate entry=0",
        ),
        (
            "source_conflict_http",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_HTTP_TOKEN", tok_http.to_owned()),
            ],
            "identity_source_conflict",
        ),
        (
            "source_conflict_host",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_HOST_TOKEN", tok_host.to_owned()),
            ],
            "identity_source_conflict",
        ),
        (
            "admin_source_conflict",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                ("RSIA_ADMIN_TOKEN", tok_admin.to_owned()),
                (
                    "RSIA_ADMIN_TOKEN_SHA256",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                ),
            ],
            "admin_credential_source_conflict",
        ),
        (
            "admin_digest_invalid",
            vec![
                (
                    "RSIA_AGENT_IDENTITIES_FILE",
                    valid_id_file.to_str().unwrap().to_owned(),
                ),
                (
                    "RSIA_ADMIN_TOKEN_SHA256",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                ),
            ],
            "admin_token_digest_invalid",
        ),
    ];

    for (label, envs, expected_stderr_line) in cases {
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            &occupied_addr,
            "--namespace",
            "default",
            "--evaluator-actor",
            "custom-eval",
            "--data",
        ])
        .arg(&db_path);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let output = cmd.output().expect("run rsia serve negative case");
        assert!(
            !output.status.success(),
            "case `{label}` must exit non-zero"
        );
        assert!(
            output.stdout.is_empty(),
            "case `{label}` must not write stdout: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.trim(),
            expected_stderr_line,
            "case `{label}` unexpected stderr"
        );
        assert_no_secrets(&output.stderr, &all_secrets, label);
        assert_no_secrets(&output.stdout, &all_secrets, label);
        assert_eq!(
            fs::read_dir(&data_dir).unwrap().count(),
            0,
            "case `{label}` must fail before touching data dir or lock"
        );
    }

    drop(occupied_listener);
}

#[tokio::test]
async fn single_identity_mode_without_identities_file_is_byte_for_byte_unchanged() {
    let scratch = Scratch::new("single-pin");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let warning_prefix = if evo_storage::PLAN2_MIGRATIONS_FROZEN {
        ""
    } else {
        "{\"warning\":\"draft_migrations_not_frozen\"}\n"
    };

    // 1. Short RSIA_HTTP_TOKEN -> exact exit code 1 and exact stderr bytes.
    let short_out = base_rsia_command(&scratch.0)
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "short")
        .output()
        .unwrap();
    assert_eq!(short_out.status.code(), Some(1));
    assert!(short_out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&short_out.stderr),
        format!("{warning_prefix}Error: invalid authentication environment: RSIA_HTTP_TOKEN\n")
    );
    assert_eq!(fs::read_dir(&data_dir).unwrap().count(), 0);

    // 2. Control character in RSIA_HTTP_TOKEN -> exact exit code 1 and exact stderr bytes, no leak.
    let ctrl_secret = "SINGLE-PIN-BAD-TAB-\t0123456789";
    let ctrl_out = base_rsia_command(&scratch.0)
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", ctrl_secret)
        .output()
        .unwrap();
    assert_eq!(ctrl_out.status.code(), Some(1));
    assert!(ctrl_out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&ctrl_out.stderr),
        format!("{warning_prefix}Error: invalid authentication environment: RSIA_HTTP_TOKEN\n")
    );
    assert_no_secrets(&ctrl_out.stderr, &[ctrl_secret], "single-identity ctrl");

    // 3. Duplicate RSIA_HTTP_TOKEN == RSIA_ADMIN_TOKEN -> exact exit code 1 and conflict message.
    let dup_secret = "SINGLE-PIN-DUP-SECRET-0123456789";
    let dup_out = base_rsia_command(&scratch.0)
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", dup_secret)
        .env("RSIA_ADMIN_TOKEN", dup_secret)
        .output()
        .unwrap();
    assert_eq!(dup_out.status.code(), Some(1));
    assert!(dup_out.stdout.is_empty());
    let dup_stderr = String::from_utf8_lossy(&dup_out.stderr);
    assert!(
        dup_stderr.ends_with("Error: state conflict: duplicate auth token\n"),
        "unexpected single-identity duplicate stderr: {dup_stderr}"
    );
    assert_no_secrets(&dup_out.stderr, &[dup_secret], "single-identity dup");

    // 4. Valid legacy single-identity serve starts and maps agent, host, admin, and evaluator roles accurately.
    let agent_tok = "SINGLE-PIN-VALID-AGENT-0123456789";
    let host_tok = "SINGLE-PIN-VALID-HOST--0123456789";
    let admin_tok = "SINGLE-PIN-VALID-ADMIN-0123456789";
    let eval_tok = "SINGLE-PIN-VALID-EVAL--0123456789";
    let legacy_secrets = [agent_tok, host_tok, admin_tok, eval_tok];
    let logs = scratch.0.join("single.stderr");
    let stdout = scratch.0.join("single.stdout");
    let mut serve = base_rsia_command(&scratch.0);
    serve
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--actor",
            "custom-legacy-agent",
            "--evaluator-actor",
            "custom-legacy-eval",
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", agent_tok)
        .env("RSIA_HOST_TOKEN", host_tok)
        .env("RSIA_ADMIN_TOKEN", admin_tok)
        .env("RSIA_EVALUATOR_TOKEN", eval_tok)
        .stdout(File::create(&stdout).unwrap())
        .stderr(File::create(&logs).unwrap());
    let mut server = ServerChild(serve.spawn().unwrap());
    let base = wait_for_listening_addr(&mut server, &logs, &legacy_secrets).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for (tok, expected_caller) in [
        (
            agent_tok,
            json!({
                "actor": "custom-legacy-agent",
                "role": "agent",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            host_tok,
            json!({
                "actor": "reference-host-gateway",
                "role": "host",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            admin_tok,
            json!({
                "actor": "service-admin",
                "role": "admin",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            eval_tok,
            json!({
                "actor": "custom-legacy-eval",
                "role": "evaluator",
                "host_class": null,
                "ingress": null
            }),
        ),
    ] {
        let resp = client
            .get(format!("{base}/v2/health"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["caller"], expected_caller);
    }
    // Legacy evaluator must NOT gain admin privileges.
    let eval_backup = client
        .post(format!("{base}/v1/manage/backup.create"))
        .bearer_auth(eval_tok)
        .json(&json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "legacy-eval-denied",
            "relative_name": "should-deny"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_backup.status().as_u16(), 403);
}

#[tokio::test]
async fn single_identity_with_admin_token_sha256_maps_every_role_and_actor_over_real_serve() {
    let scratch = Scratch::new("single-sha256");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let tok_http = "SHA256-MODE-HTTP-SECRET-0123456789";
    let tok_host = "SHA256-MODE-HOST-SECRET-0123456789";
    let tok_admin = "SHA256-MODE-ADMIN-SECRET-123456789";
    let tok_eval = "SHA256-MODE-EVAL-SECRET-0123456789";
    let admin_digest = hash(tok_admin.as_bytes());
    let all_secrets = [tok_http, tok_host, tok_admin, tok_eval];

    let logs = scratch.0.join("serve.stderr");
    let stdout = scratch.0.join("serve.stdout");
    let mut cmd = base_rsia_command(&scratch.0);
    cmd.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        "single-sha-ns",
        "--actor",
        "custom-sha-agent",
        "--evaluator-actor",
        "custom-sha-eval",
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_http)
    .env("RSIA_HOST_TOKEN", tok_host)
    .env("RSIA_ADMIN_TOKEN_SHA256", &admin_digest)
    .env("RSIA_EVALUATOR_TOKEN", tok_eval)
    .stdout(File::create(&stdout).unwrap())
    .stderr(File::create(&logs).unwrap());

    let mut server = ServerChild(cmd.spawn().unwrap());
    let base = wait_for_listening_addr(&mut server, &logs, &all_secrets).await;
    let cmdline = read_process_cmdline(server.0.id());
    assert_no_secrets(&cmdline, &all_secrets, "single-sha256 cmdline");

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Every configured token resolves to its exact actor and role.
    for (token, expected_caller) in [
        (
            tok_http,
            json!({
                "actor": "custom-sha-agent",
                "role": "agent",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            tok_host,
            json!({
                "actor": "reference-host-gateway",
                "role": "host",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            tok_admin,
            json!({
                "actor": "service-admin",
                "role": "admin",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            tok_eval,
            json!({
                "actor": "custom-sha-eval",
                "role": "evaluator",
                "host_class": null,
                "ingress": null
            }),
        ),
    ] {
        let resp = client
            .get(format!("{base}/v2/health"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "caller={expected_caller}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["caller"], expected_caller);
    }

    // Presenting the raw SHA-256 hex digest as bearer token must return 401.
    let raw_digest_resp = client
        .get(format!("{base}/v2/health"))
        .bearer_auth(&admin_digest)
        .send()
        .await
        .unwrap();
    assert_eq!(raw_digest_resp.status().as_u16(), 401);
    let raw_digest_body: Value = raw_digest_resp.json().await.unwrap();
    assert_eq!(
        raw_digest_body,
        json!({"error": {"code": "invalid_bearer_token"}})
    );

    // Verify route enforcement across all four roles on the live binary.
    let prep = client
        .post(format!("{base}/v1/tools/prepare"))
        .bearer_auth(tok_http)
        .json(&json!({"request_key": "sha-serve-prep", "goal": "actor check", "capabilities": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(prep.status().as_u16(), 200);
    let prep_body: Value = prep.json().await.unwrap();
    assert_eq!(prep_body["run"]["owner"], "custom-sha-agent");
    let run_id = prep_body["run"]["id"].as_str().unwrap();

    let snap = client
        .post(format!("{base}/v1/host/snapshot"))
        .bearer_auth(tok_host)
        .json(&json!({"run_id": run_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status().as_u16(), 200);

    let agent_manage = client
        .get(format!("{base}/v1/manage/jobs/nonexistent"))
        .bearer_auth(tok_http)
        .send()
        .await
        .unwrap();
    assert_eq!(agent_manage.status().as_u16(), 403);

    let admin_manage = client
        .get(format!("{base}/v1/manage/jobs/nonexistent"))
        .bearer_auth(tok_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_manage.status().as_u16(), 404);

    let eval_backup = client
        .post(format!("{base}/v1/manage/backup.create"))
        .bearer_auth(tok_eval)
        .json(&json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "sha-eval-denied",
            "relative_name": "should-deny"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_backup.status().as_u16(), 403);

    let _ = server.0.kill();
    let _ = server.0.wait();
    drop(server);
    assert_no_secrets(&fs::read(&logs).unwrap(), &all_secrets, "serve stderr");
    assert_no_secrets(&fs::read(&stdout).unwrap(), &all_secrets, "serve stdout");
}

#[tokio::test]
async fn mt12_and_mt08_restart_token_rotation_revocation_queued_job_and_zero_leaks() {
    let scratch = Scratch::new("mt12");
    let tokens_dir = scratch.0.join("tokens");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&tokens_dir)
        .unwrap();
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let tok_remove = "MT12-SECRET-REMOVED-AGENT-0001";
    let tok_rotate_old = "MT12-SECRET-ROTATED-OLD---0002";
    let tok_rotate_new = "MT12-SECRET-ROTATED-NEW---0003";
    let tok_added_new = "MT12-SECRET-ADDED-NEW-----0004";
    let tok_host = "MT12-SECRET-HOST-CC-------0005";
    let tok_obs = "MT12-SECRET-OBSERVER-HUB--0006";
    let tok_admin_old = "MT12-SECRET-ADMIN-OLD-----0007";
    let tok_admin_new = "MT12-SECRET-ADMIN-NEW-----0008";
    let tok_eval = "MT12-SECRET-EVALUATOR-----9901";
    let all_secrets = [
        tok_remove,
        tok_rotate_old,
        tok_rotate_new,
        tok_added_new,
        tok_host,
        tok_obs,
        tok_admin_old,
        tok_admin_new,
        tok_eval,
    ];

    let remove_file = tokens_dir.join("agent-remove");
    let rotate_file = tokens_dir.join("agent-rotate");
    let added_file = tokens_dir.join("agent-added");
    let host_file = tokens_dir.join("host-cc");
    let obs_file = tokens_dir.join("hub");
    write_mode_file(&remove_file, format!("{tok_remove}\n").as_bytes(), 0o600);
    write_mode_file(
        &rotate_file,
        format!("{tok_rotate_old}\n").as_bytes(),
        0o600,
    );
    write_mode_file(&host_file, tok_host.as_bytes(), 0o600);
    write_mode_file(&obs_file, format!("{tok_obs}\n").as_bytes(), 0o600);

    let id_file = tokens_dir.join("identities.json");
    let doc_v1 = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": "mt12-ns",
        "identities": [
            {
                "role": "agent",
                "actor": "agent-remove",
                "token_file": remove_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            },
            {
                "role": "agent",
                "actor": "agent-rotate",
                "token_file": rotate_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            },
            {
                "role": "host",
                "actor": "claude-code-host",
                "token_file": host_file.to_str().unwrap(),
                "host_class": "claude-code"
            },
            {
                "role": "observer",
                "actor": "hub",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    write_mode_file(&id_file, doc_v1.as_bytes(), 0o600);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // --- Phase 1: Start serve #1 ---
    let log1 = scratch.0.join("serve1.stderr");
    let out1 = scratch.0.join("serve1.stdout");
    let mut cmd1 = base_rsia_command(&scratch.0);
    cmd1.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        "mt12-ns",
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
    .env("RSIA_ADMIN_TOKEN", tok_admin_old)
    .env("RSIA_EVALUATOR_TOKEN", tok_eval)
    .stdout(File::create(&out1).unwrap())
    .stderr(File::create(&log1).unwrap());
    let mut serve1 = ServerChild(cmd1.spawn().unwrap());
    let base1 = wait_for_listening_addr(&mut serve1, &log1, &all_secrets).await;

    // MT-08: live process cmdline contains zero token bytes.
    let cmdline1 = read_process_cmdline(serve1.0.id());
    assert_no_secrets(&cmdline1, &all_secrets, "serve1 cmdline");

    // Agent to be removed prepares a run; rotated agent prepares a run.
    let prep_rem = client
        .post(format!("{base1}/v1/tools/prepare"))
        .bearer_auth(tok_remove)
        .json(&json!({"request_key": "mt12-rem-1", "goal": "before removal", "capabilities": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(prep_rem.status().as_u16(), 200);
    let prep_rem_body: Value = prep_rem.json().await.unwrap();
    let removed_run_id = prep_rem_body["run"]["id"].as_str().unwrap().to_owned();
    assert_eq!(prep_rem_body["run"]["owner"], "agent-remove");

    let prep_rot = client
        .post(format!("{base1}/v1/tools/prepare"))
        .bearer_auth(tok_rotate_old)
        .json(&json!({"request_key": "mt12-rot-1", "goal": "before rotation", "capabilities": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(prep_rot.status().as_u16(), 200);

    // Host entry maps to reference-host-gateway and reads snapshot over real serve.
    let snap = client
        .post(format!("{base1}/v1/host/snapshot"))
        .bearer_auth(tok_host)
        .json(&json!({"run_id": removed_run_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status().as_u16(), 200);

    // Observer passes /v1/health & /v2/health, gets 403 forbidden on prepare/manage.
    let obs_h = client
        .get(format!("{base1}/v2/health"))
        .bearer_auth(tok_obs)
        .send()
        .await
        .unwrap();
    assert_eq!(obs_h.status().as_u16(), 200);
    assert_eq!(
        obs_h.json::<Value>().await.unwrap()["caller"],
        json!({"actor": "hub", "role": "observer", "host_class": null, "ingress": null})
    );
    let obs_prep = client
        .post(format!("{base1}/v1/tools/prepare"))
        .bearer_auth(tok_obs)
        .json(&json!({"request_key": "obs-deny", "goal": "x", "capabilities": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(obs_prep.status().as_u16(), 403);
    assert_no_secrets(&obs_prep.bytes().await.unwrap(), &all_secrets, "obs 403");

    // Stop serve #1 and wait so `.rsia.lock` is released cleanly.
    let _ = serve1.0.kill();
    let _ = serve1.0.wait();
    drop(serve1);

    // --- Seed a Queued management job persisted before restart ---
    // Exact serialization order of `ParsedRequest::BackupCreate(BackupCreateRequest)`:
    // `#[serde(rename_all = "snake_case", tag = "operation")]`.
    let admin_ctx = Context::new("mt12-ns", "service-admin", Role::Admin).unwrap();
    let operation = "backup.create";
    let request_key = "mt12-queued-before-restart";
    let payload_bytes = format!(
        r#"{{"operation":"backup_create","schema_version":"rsia.management.backup_create.v1","request_key":"{request_key}","relative_name":"mt12-restart-backup"}}"#
    );
    let payload: Value = serde_json::from_str(&payload_bytes).unwrap();
    let payload_digest = hash(payload_bytes.as_bytes());
    let job_id = stable_id("management-job", &admin_ctx, operation, request_key);
    let private_id = stable_id("management-input", &admin_ctx, operation, request_key);
    let private = json!({
        "id": private_id,
        "schema_version": "rsia.management_private_input.v1",
        "operation": operation,
        "payload_digest": payload_digest,
        "payload": payload,
    });
    let queued_job = ManagementJobV2 {
        id: job_id.clone(),
        schema_version: "rsia.management_job.v2".into(),
        operation: operation.into(),
        request_key: request_key.into(),
        payload_digest,
        owner_actor: admin_ctx.actor().into(),
        owner_role: admin_ctx.role(),
        state: ManagementJobState::Queued,
        step: "accepted".into(),
        private_input_ref: private_id.clone(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: evo_core::now().unwrap(),
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };
    {
        let store = Store::open(&db_path).await.unwrap();
        let mut session = store.session().await.unwrap();
        session
            .bump_watermark(&admin_ctx, &hash(b"mt12-initial-watermark"))
            .await
            .unwrap();
        session
            .put(
                &admin_ctx,
                "artifact",
                &private_id,
                admin_ctx.actor(),
                &private,
            )
            .await
            .unwrap();
        session
            .put(&admin_ctx, "job", &job_id, admin_ctx.actor(), &queued_job)
            .await
            .unwrap();
        session
            .put_edge(&admin_ctx, "job", &job_id, "artifact", &private_id)
            .await
            .unwrap();
        session
            .cache(
                &admin_ctx,
                operation,
                request_key,
                &payload,
                &job_id,
                &queued_job,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;
    }

    // --- Phase 2: Edit identities file (remove agent-remove, replace agent-rotate token, add agent-added)
    //     and rotate Admin to RSIA_ADMIN_TOKEN_SHA256, then restart serve #2 ---
    write_mode_file(
        &rotate_file,
        format!("{tok_rotate_new}\n").as_bytes(),
        0o600,
    );
    write_mode_file(&added_file, format!("{tok_added_new}\n").as_bytes(), 0o600);
    let doc_v2 = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": "mt12-ns",
        "identities": [
            {
                "role": "agent",
                "actor": "agent-rotate",
                "token_file": rotate_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            },
            {
                "role": "agent",
                "actor": "agent-added",
                "token_file": added_file.to_str().unwrap(),
                "host_class": "codex",
                "ingress": "mcp_bridge"
            },
            {
                "role": "host",
                "actor": "claude-code-host",
                "token_file": host_file.to_str().unwrap(),
                "host_class": "claude-code"
            }
        ]
    })
    .to_string();
    write_mode_file(&id_file, doc_v2.as_bytes(), 0o600);

    let log2 = scratch.0.join("serve2.stderr");
    let out2 = scratch.0.join("serve2.stdout");
    let mut cmd2 = base_rsia_command(&scratch.0);
    cmd2.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        "mt12-ns",
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
    .env("RSIA_ADMIN_TOKEN_SHA256", hash(tok_admin_new.as_bytes()))
    .env("RSIA_EVALUATOR_TOKEN", tok_eval)
    .stdout(File::create(&out2).unwrap())
    .stderr(File::create(&log2).unwrap());
    let mut serve2 = ServerChild(cmd2.spawn().unwrap());
    let base2 = wait_for_listening_addr(&mut serve2, &log2, &all_secrets).await;

    // MT-08: live process cmdline contains zero token bytes.
    let cmdline2 = read_process_cmdline(serve2.0.id());
    assert_no_secrets(&cmdline2, &all_secrets, "serve2 cmdline");

    // 1. Deleted and replaced old tokens all return 401 invalid_bearer_token.
    for old_tok in [tok_remove, tok_rotate_old, tok_obs, tok_admin_old] {
        let resp = client
            .get(format!("{base2}/v2/health"))
            .bearer_auth(old_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        let bytes = resp.bytes().await.unwrap();
        assert_no_secrets(&bytes, &all_secrets, "401 response");
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed, json!({"error": {"code": "invalid_bearer_token"}}));
    }

    // 2. Replaced & newly added tokens work.
    for (new_tok, expected_actor) in [
        (tok_rotate_new, "agent-rotate"),
        (tok_added_new, "agent-added"),
        (tok_admin_new, "service-admin"),
    ] {
        let resp = client
            .get(format!("{base2}/v2/health"))
            .bearer_auth(new_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["caller"]["actor"], expected_actor);
    }

    // 3. Pre-restart Queued management job runs to terminal state (Succeeded) with owner_actor unchanged.
    let mut terminal_job = None;
    let mut last_body = Value::Null;
    for _ in 0..300 {
        let resp = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_admin_new)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.unwrap();
        if body["state"] == "succeeded" {
            terminal_job = Some(body);
            break;
        }
        last_body = body;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let terminal_job = terminal_job.unwrap_or_else(|| {
        let stderr2 = fs::read_to_string(&log2).unwrap_or_default();
        panic!("queued job must reach succeeded after restart; last={last_body}; stderr2={stderr2}")
    });
    assert_eq!(terminal_job["id"], job_id);

    // Stop serve #2 before opening the DB directly to assert persisted actor ownership.
    let _ = serve2.0.kill();
    let _ = serve2.0.wait();
    drop(serve2);

    {
        let store = Store::open(&db_path).await.unwrap();
        let mut session = store.session().await.unwrap();
        let stored_job: ManagementJobV2 = session.need(&admin_ctx, "job", &job_id).await.unwrap();
        assert_eq!(stored_job.state, ManagementJobState::Succeeded);
        assert_eq!(stored_job.owner_actor, "service-admin");

        let stored_run: Value = session
            .need(&admin_ctx, "artifact", &removed_run_id)
            .await
            .unwrap();
        assert_eq!(stored_run["owner"], "agent-remove");
        session.commit().await.unwrap();
        store.close().await;
    }

    // MT-08: zero token bytes in server logs, stdout, or data directory files.
    for path in [&log1, &out1, &log2, &out2] {
        assert_no_secrets(
            &fs::read(path).unwrap(),
            &all_secrets,
            &path.display().to_string(),
        );
    }
    check_tree_no_secrets(&data_dir, &all_secrets);
}

#[test]
fn mt08_cli_help_exposes_zero_token_value_flags() {
    let scratch = Scratch::new("mt08-help");
    for args in [
        vec!["--help"],
        vec!["serve", "--help"],
        vec!["mcp", "--help"],
        vec!["manage", "--help"],
        vec!["review", "--help"],
    ] {
        let out = base_rsia_command(&scratch.0)
            .args(&args)
            .output()
            .expect("run --help");
        assert!(out.status.success(), "{args:?} failed");
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        for token_word in text.split_whitespace().filter(|w| w.starts_with("--")) {
            let flag = token_word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if flag.contains("token") || flag.contains("secret") || flag.contains("password") {
                assert!(
                    flag.ends_with("-token-file"),
                    "forbidden token-value flag `{flag}` in `rsia {}`",
                    args.join(" ")
                );
            }
        }
    }
}
