use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::{Context, Role, hash};
use evo_engine::data_directory_lock::DataDirectoryLock;
use evo_engine::dispatch::{CommandConfig, InstanceKind};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::startup_gate::GateDecision;
#[cfg(test)]
use evo_engine::startup_gate::{DATA_LOCK_FILE, data_directory};
use evo_http::{AuthIdentity, AuthRegistry, DEFAULT_BIND, HttpState};
use evo_storage::Store;
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

mod findings_cli;
mod manage_cli;
mod mcp_config_cli;

const GATEWAY_HOST_ACTOR: &str = "reference-host-gateway";
const DEFAULT_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MIN_SHUTDOWN_TIMEOUT_MS: u64 = 100;
const MAX_SHUTDOWN_TIMEOUT_MS: u64 = 300_000;
const STORE_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const FORCED_STORE_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const EXIT_CODE_SHUTDOWN_TIMEOUT: i32 = 124;
const EXIT_CODE_SECOND_SIGINT: i32 = 130;
const EXIT_CODE_SECOND_SIGTERM: i32 = 143;
#[derive(Debug, Clone, Copy)]
enum StructuralProtocol {
    Mcp,
    Http,
}
impl StructuralProtocol {
    fn host_id(self) -> &'static str {
        match self {
            Self::Mcp => "rsia-mcp-structural-gateway",
            Self::Http => "rsia-http-structural-gateway",
        }
    }
    fn surface_id(self) -> &'static str {
        match self {
            Self::Mcp => "rsia-mcp-structural-surface-v3",
            Self::Http => "rsia-http-structural-surface-v3",
        }
    }
}
fn http_prepare_config(config: &HostPrepareConfig) -> evo_core::Result<CompleteHostPrepareConfig> {
    CompleteHostPrepareConfig::from_producer(config, evo_http::typed_route_tool_source()?)
}

async fn review_client(
    kind: ReviewKindArgument,
    id: String,
    detail: ReviewDetailArgument,
    url: String,
    auth_token: String,
) -> Result<()> {
    let mut base =
        reqwest::Url::parse(&url).map_err(|_| anyhow::anyhow!("invalid review service URL"))?;
    let host = base.host_str().unwrap_or("").trim_matches(['[', ']']);
    let local = host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.segments()[0] & 0xfe00 == 0xfc00
                    || ip.segments()[0] & 0xffc0 == 0xfe80
            }
        });
    if !local
        || !matches!(base.scheme(), "http" | "https")
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
        || !matches!(base.path(), "" | "/")
    {
        bail!("review service URL must identify an authorized local or private HTTP service");
    }
    if auth_token.len() < 16 || auth_token.len() > 4096 || auth_token.chars().any(char::is_control)
    {
        bail!("invalid review authentication");
    }
    let request = evo_engine::review::ReviewRequest {
        kind: match kind {
            ReviewKindArgument::TypedCandidate => evo_engine::review::ReviewKind::TypedCandidate,
            ReviewKindArgument::StageFact => evo_engine::review::ReviewKind::StageFact,
            ReviewKindArgument::FormalReport => evo_engine::review::ReviewKind::FormalReport,
        },
        id,
        detail: match detail {
            ReviewDetailArgument::Metadata => evo_engine::review::ReviewDetail::Metadata,
            ReviewDetailArgument::Exact => evo_engine::review::ReviewDetail::Exact,
        },
    };
    // The canonical dispatch-plane route of the registered review action,
    // concat-derived from the single registry name (plan §6.1.2 L734).
    base.set_path(evo_core::management_registry::REVIEW_ROUTE);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|_| anyhow::anyhow!("review HTTP client unavailable"))?;
    let response = client
        .post(base)
        .bearer_auth(&auth_token)
        .json(&request)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("review HTTP request failed"))?;
    let status = response.status();
    let payload: serde_json::Value = response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("invalid review HTTP response"))?;
    println!("{}", serde_json::to_string_pretty(&payload)?);
    if !status.is_success() {
        bail!("review HTTP request was not successful");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum InstanceKindArgument {
    PersistentDev,
    EphemeralEval,
}

impl From<InstanceKindArgument> for InstanceKind {
    fn from(kind: InstanceKindArgument) -> Self {
        match kind {
            InstanceKindArgument::PersistentDev => Self::PersistentDev,
            InstanceKindArgument::EphemeralEval => Self::EphemeralEval,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum ReviewKindArgument {
    TypedCandidate,
    StageFact,
    FormalReport,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum ReviewDetailArgument {
    Metadata,
    Exact,
}

#[derive(Debug, Parser)]
#[command(name = "rsia", version, about = "Bounded RSIA host service")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Review stored material through the authenticated HTTP service.
    Review {
        #[arg(long, value_enum)]
        kind: ReviewKindArgument,
        #[arg(long)]
        id: String,
        #[arg(long, value_enum, default_value = "metadata")]
        detail: ReviewDetailArgument,
        #[arg(long, default_value = "http://127.0.0.1:7788")]
        url: String,
    },
    /// Serve the authenticated HTTP API. No token means every sensitive route returns 503.
    Serve {
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: SocketAddr,
        #[arg(long, default_value = "rsia.sqlite3")]
        data: PathBuf,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "http-agent")]
        actor: String,
        #[arg(long, default_value = "evaluator")]
        evaluator_actor: String,
        /// Current control-plane database that vouches for a restored data directory.
        /// Accepted only for a restored directory that has not been admitted yet.
        #[arg(long)]
        trusted_revocations_db: Option<PathBuf>,
        /// Fixed when the data directory is first created (plan2:D-36).
        #[arg(long, value_enum, default_value = "persistent_dev")]
        instance_kind: InstanceKindArgument,
    },
    /// Run the four MCP tools over stdio with a startup-fixed Agent identity.
    Mcp {
        #[arg(long, default_value = "rsia.sqlite3")]
        data: PathBuf,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "stdio-agent")]
        actor: String,
        /// Current control-plane database that vouches for a restored data directory.
        /// Accepted only for a restored directory that has not been admitted yet.
        #[arg(long)]
        trusted_revocations_db: Option<PathBuf>,
    },
    /// Bridge MCP stdio to a running `rsia serve` over loopback HTTP (plan2:MT-05, plan2:MT-06).
    McpBridge {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        bank_id: Option<String>,
        #[arg(long = "scope")]
        scopes: Vec<String>,
    },
    /// Submit or inspect authenticated management jobs through the HTTP service.
    Manage {
        operation: String,
        #[arg(long, default_value = "http://127.0.0.1:7788")]
        url: String,
        #[arg(long)]
        request_file: Option<PathBuf>,
        #[arg(long)]
        expect_digest: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long)]
        job_id: Option<String>,
    },
    /// Poll out-of-session findings over loopback HTTP without opening a data directory.
    Findings(findings_cli::FindingsArgs),
    /// Render host MCP or hook configuration snippets to stdout without opening a data directory.
    McpConfig(mcp_config_cli::McpConfigArgs),
    /// Offline pre-upgrade scanner, level-0 watermark backfill, and non-WAL snapshot creator.
    ///
    /// With `--check`, opens the database strictly read-only: when an uncheckpointed `-wal` is
    /// present, the main database file and `-wal` remain unchanged, while SQLite may create or
    /// update `-shm`.
    #[command(name = "upgrade-snapshot")]
    UpgradeSnapshot {
        #[arg(long = "data-dir")]
        data_dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        check: bool,
        #[arg(long = "accept-listed")]
        accept_listed: Option<String>,
    },
    /// Offline physical scrub of revoked memory and derived postings/projections on a restored data directory.
    RestoreScrub {
        #[arg(long)]
        data_dir: PathBuf,
        /// Current control-plane database that vouches for a restored data directory.
        #[arg(long)]
        trusted_revocations_db: Option<PathBuf>,
    },
}

// These names are fixed by the trusted entry point, never selected by argv.
// Do not attach them to clap: a field without `long` becomes positional.
fn environment_token(name: &str) -> Result<Option<String>> {
    let token = match std::env::var(name) {
        Ok(token) => token,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("invalid authentication environment: {name}")
        }
    };
    if token.len() < 16 || token.len() > 4096 || token.chars().any(char::is_control) {
        bail!("invalid authentication environment: {name}");
    }
    Ok(Some(token))
}

fn required_management_token() -> Result<String> {
    environment_token("RSIA_MANAGEMENT_TOKEN")?.context("RSIA_MANAGEMENT_TOKEN is required")
}

fn main() -> Result<()> {
    evo_storage::initialize_private_process_umask()?;
    // Dispatch `rsia recall` and `rsia capture` BEFORE `Cli::try_parse()` so
    // invalid arguments exit with code 1 and NEVER exit with code 2
    // (plan2:AM-24, plan2:D-106, plan2:D-121, plan2:RV-88).
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("recall") {
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(evo_bridge::recall::run_recall_cli(&raw_args[2..]));
        std::process::exit(code);
    }
    if raw_args.get(1).map(String::as_str) == Some("capture") {
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(evo_bridge::capture::run_capture_cli(&raw_args[2..]));
        std::process::exit(code);
    }
    // Parse diagnostics can contain arbitrary argv values, including a rejected
    // credential. Help/version contain only the fixed argument model.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) if error.exit_code() == 0 => error.exit(),
        Err(_) => {
            eprintln!("error: unexpected argument or invalid command line; use --help for usage");
            std::process::exit(2);
        }
    };
    match cli.command {
        Command::Findings(args) => {
            let code = findings_cli::run(args);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::McpConfig(args) => {
            let code = mcp_config_cli::run(args);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        command => async_main(command),
    }
}

#[tokio::main]
async fn async_main(command: Command) -> Result<()> {
    match command {
        Command::Findings(_) | Command::McpConfig(_) => {
            unreachable!("pure client subcommands are handled before entering the async runtime")
        }
        Command::Review {
            kind,
            id,
            detail,
            url,
        } => {
            let auth_token = required_management_token()?;
            review_client(kind, id, detail, url, auth_token).await?;
        }
        Command::Serve {
            bind,
            data,
            namespace,
            actor,
            evaluator_actor,
            trusted_revocations_db,
            instance_kind,
        } => {
            let drain_timeout = shutdown_timeout()?;
            let auth_env = evo_http::ServeAuthEnv::from_process_env();
            let preloaded_auth = if auth_env.uses_phase2_auth() {
                match evo_http::load_serve_auth_registry(
                    &auth_env,
                    &namespace,
                    &actor,
                    &evaluator_actor,
                ) {
                    Ok(registry) => Some(registry),
                    Err(error) => {
                        eprintln!("{error}");
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };
            if !evo_storage::PLAN2_MIGRATIONS_FROZEN {
                eprintln!(r#"{{"warning":"draft_migrations_not_frozen"}}"#);
            }
            let (auth_token, host_token, admin_token, evaluator_token) = if preloaded_auth.is_some()
            {
                (None, None, None, None)
            } else {
                (
                    environment_token("RSIA_HTTP_TOKEN")?,
                    environment_token("RSIA_HOST_TOKEN")?,
                    environment_token("RSIA_ADMIN_TOKEN")?,
                    environment_token("RSIA_EVALUATOR_TOKEN")?,
                )
            };
            let (_data_lock, gate) = mount_gate(&data, trusted_revocations_db.as_deref()).await?;
            let (service, prepare_config) = bootstrap(
                &data,
                &namespace,
                StructuralProtocol::Http,
                gate.posture() == evo_engine::startup_gate::RecoveryPosture::RestoredVerified,
                instance_kind.into(),
            )
            .await
            .map_err(refused_instance_kind)?;
            let mounted_store = service.store().clone();
            let mut signals: Option<ShutdownSignals> = None;
            let serving: Result<ServeExit> = async {
                gate.admit()?;
                // Reopen cleanup jobs whose applied cleanup rules version lags
                // behind this build before backfilling projections or binding
                // the serving port (`plan2:D-124`, `plan2:AM-58`, `plan2:LC-07`).
                reopen_outdated_cleanup_jobs_on_startup(service.store()).await?;
                // Backfill projection tables before recovering or binding the HTTP port
                // (`plan2:A1-16`, `plan2:D-82`, `plan2:D-104`, `plan2:D-114`).
                let backfill_started = std::time::Instant::now();
                eprintln!(r#"{{"event":"projection_backfill_start"}}"#);
                let backfill =
                    match evo_storage::projection::backfill_projections(service.store()).await {
                        Ok(report) => report,
                        Err(error) => {
                            let elapsed_ms = u64::try_from(backfill_started.elapsed().as_millis())
                                .unwrap_or(u64::MAX);
                            eprintln!(
                                "{}",
                                serde_json::json!({
                                    "event": "projection_backfill_finish",
                                    "status": "error",
                                    "elapsed_ms": elapsed_ms,
                                })
                            );
                            return Err(anyhow::anyhow!(error.to_string()));
                        }
                    };
                let backfill_elapsed_ms =
                    u64::try_from(backfill_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                for line in backfill
                    .log_lines()
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
                {
                    eprintln!("{line}");
                }
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "event": "projection_backfill_finish",
                        "status": "ok",
                        "scanned_object_rows": backfill.scanned_object_rows,
                        "scanned_audit_rows": backfill.scanned_audit_rows,
                        "candidates_source": backfill.candidates.source,
                        "candidates_projected": backfill.candidates.projected,
                        "reports_source": backfill.reports.source,
                        "reports_projected": backfill.reports.projected,
                        "elapsed_ms": backfill_elapsed_ms,
                    })
                );
                // The lock proves the previous process and its executions ended; only
                // here, before anything dispatches, may its calls be closed as such.
                // Formal task executions run in the Host process, so those still
                // inside their lease are left alone.
                let interrupted = service
                    .store()
                    .recover_interrupted_dispatches(evo_core::now()?)
                    .await?;
                eprintln!(
                    "rsia startup interrupted dispatch recovery: recovered={}",
                    interrupted.len()
                );
                let prepare_config = http_prepare_config(&prepare_config)?;
                let auth = if let Some(auth) = preloaded_auth {
                    auth
                } else {
                    let mut entries = Vec::new();
                    if let Some(token) = auth_token {
                        entries.push((token, AuthIdentity::new(&namespace, &actor, Role::Agent)?));
                    }
                    if let Some(token) = host_token {
                        entries.push((
                            token,
                            AuthIdentity::new(&namespace, GATEWAY_HOST_ACTOR, Role::Host)?,
                        ));
                    }
                    if let Some(token) = admin_token {
                        entries.push((
                            token,
                            AuthIdentity::new(&namespace, "service-admin", Role::Admin)?,
                        ));
                    }
                    if let Some(token) = evaluator_token {
                        entries.push((
                            token,
                            AuthIdentity::new(&namespace, &evaluator_actor, Role::Evaluator)?,
                        ));
                    }
                    AuthRegistry::from_plaintext(entries)?
                };
                let (reachability, selfcheck_stderr_line) =
                    manage_cli::load_serve_reachability_with_startup_selfcheck(
                        &manage_cli::OsKeychainBackend::new_for_startup_selfcheck(),
                        &namespace,
                        auth.is_admin_digest_only(),
                    );
                eprintln!("{selfcheck_stderr_line}");
                let approval_reachability = reachability.clone();
                let approval_host_classes = auth.identity_host_classes();
                // Assemble routed optimization per claimed job from the bound
                // routing policy, control record, and built-in serve actors
                // (plan2:D-97, plan2:H2-09). Without a binding or matching
                // built-in evaluator, steps remain blocked with zero dispatch.
                let management =
                    evo_engine::dispatch::ManagementDispatcher::with_serve_optimization_runtime(
                        service.store().clone(),
                        auth.management_contexts()?,
                        false,
                    )?
                    .with_command_config(CommandConfig {
                        instance_kind: instance_kind.into(),
                        ..CommandConfig::default()
                    })
                    .with_approval_presence_provider(move || {
                        approval_reachability.evaluate_approval_presence(&approval_host_classes)
                    });
                if !auth.is_configured() {
                    eprintln!("authentication is not configured; sensitive routes will return 503");
                }
                let admin = Context::new(&namespace, "service-admin", Role::Admin)?;
                let prepare_configs = if auth.is_multi_identity() {
                    register_structural_gateway_surface(
                        &admin,
                        service.store(),
                        StructuralProtocol::Mcp,
                    )
                    .await?;
                    let pairs = auth.agent_host_ingress_pairs();
                    Some(
                        evo_http::PrepareConfigTable::build_from_store(
                            &admin,
                            service.store(),
                            &prepare_config.profile_id,
                            &pairs,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let delivery_configs: Vec<CompleteHostPrepareConfig> = match &prepare_configs {
                    Some(table) => table.entries_snapshot().into_values().collect(),
                    None => vec![prepare_config.clone()],
                };
                let delivery_sync =
                    evo_engine::delivery_surface::sync_delivery_surfaces_for_configs(
                        &admin,
                        service.store(),
                        &delivery_configs,
                    )
                    .await?;
                management.set_live_delivery_digests(delivery_sync.current_digests.clone());
                let delivery_mismatches =
                    evo_engine::delivery_surface::compute_delivery_mismatches(
                        &admin,
                        service.store(),
                        &delivery_sync.current_digests,
                    )
                    .await?;
                let health = evo_http::HealthControl::with_reachability_and_delivery_mismatches(
                    reachability,
                    delivery_mismatches,
                );
                let recovery_management = management.clone();
                let recovery_store = service.store().clone();
                // Wire router hooks (including post-commit host_surface.register
                // refresh) before recovering pending workers so no recovered job
                // can observe uninitialized digests or callbacks (plan2:MT-10).
                let router = evo_http::router_with_health_and_prepare_configs(
                    HttpState {
                        service,
                        prepare_config,
                        auth,
                        management,
                    },
                    health.clone(),
                    prepare_configs,
                );
                recovery_management.recover_pending().await?;
                // Settled model calls whose execution close a crash lost and that carry
                // their persisted response; those without one were closed above, through
                // the lock's evidence, so none is left open here.
                let budget = recovery_store
                    .recover_settled_open_executions(&admin, evo_core::now()?)
                    .await?;
                eprintln!(
                    "rsia startup budget recovery: closed={} open_without_artifact={}",
                    budget.closed.len(),
                    budget.open_without_artifact.len()
                );
                let (registered_signals, listener) = register_signals_then_bind(|| async {
                    tokio::net::TcpListener::bind(bind)
                        .await
                        .with_context(|| format!("failed to bind {bind}"))
                })
                .await?;
                let signals_ref = signals.insert(registered_signals);
                eprintln!("rsia http listening on {}", listener.local_addr()?);
                serve_with_graceful_shutdown(listener, router, health, signals_ref, drain_timeout)
                    .await
            }
            .await;
            let exit_code = finalize_serve_shutdown(
                serving,
                mounted_store.close(),
                async {
                    match signals.as_mut() {
                        Some(sigs) => sigs.recv().await,
                        None => std::future::pending().await,
                    }
                },
                STORE_CLOSE_TIMEOUT,
                FORCED_STORE_CLOSE_TIMEOUT,
            )
            .await?;
            if let Some(code) = exit_code {
                drop(_data_lock);
                std::process::exit(code);
            }
        }
        Command::Mcp {
            data,
            namespace,
            actor,
            trusted_revocations_db,
        } => {
            let (_data_lock, gate) = mount_gate(&data, trusted_revocations_db.as_deref()).await?;
            let (service, prepare_config) = bootstrap(
                &data,
                &namespace,
                StructuralProtocol::Mcp,
                gate.posture() == evo_engine::startup_gate::RecoveryPosture::RestoredVerified,
                InstanceKind::PersistentDev,
            )
            .await
            .map_err(refused_instance_kind)?;
            let mounted_store = service.store().clone();
            let serving: Result<()> = async {
                gate.admit()?;
                // Reopen cleanup jobs whose applied cleanup rules version lags
                // behind this build before serving stdio (`plan2:D-124`,
                // `plan2:AM-58`, `plan2:LC-07`).
                reopen_outdated_cleanup_jobs_on_startup(service.store()).await?;
                let caller = Context::new(&namespace, &actor, Role::Agent)?;
                let server = evo_mcp::McpHost::new(service, caller, prepare_config)?;
                evo_mcp::serve_stdio(server)
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                Ok(())
            }
            .await;
            mounted_store.close().await;
            serving?;
        }
        Command::McpBridge {
            tool,
            endpoint,
            token_file,
            bank_id,
            scopes,
        } => {
            let expected_http = evo_http::expected_health_identity();
            let expected = evo_bridge::bridge::ExpectedHealthIdentity {
                version: expected_http.version,
                git_sha: expected_http.git_sha,
                schema_digests: expected_http.schema_digests,
            };
            let config = evo_bridge::bridge::BridgeConfig {
                tool: Some(tool),
                endpoint,
                token_file,
                bank_id,
                scopes,
            };
            if let Err(error) = evo_bridge::bridge::run_bridge_stdio(&config, &expected).await {
                eprintln!("{}", error.diagnostic());
                std::process::exit(error.exit_code());
            }
        }
        Command::Manage {
            operation,
            url,
            request_file,
            expect_digest,
            namespace,
            job_id,
        } => {
            let code = manage_cli::run_manage(manage_cli::ManageArgs {
                operation,
                url,
                request_file,
                expect_digest,
                namespace,
                job_id,
            })
            .await;
            if code != manage_cli::EXIT_OK {
                std::process::exit(code);
            }
        }
        Command::UpgradeSnapshot {
            data_dir,
            name,
            check,
            accept_listed,
        } => {
            let code = upgrade_snapshot(data_dir, name, check, accept_listed).await;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::RestoreScrub {
            data_dir,
            trusted_revocations_db,
        } => {
            let report = restore_scrub(&data_dir, trusted_revocations_db.as_deref()).await?;
            println!("{}", serde_json::to_string(&report)?);
        }
    }
    Ok(())
}

const MAX_LOGGED_REOPENED_CLEANUP_JOB_IDS: usize = 20;

async fn reopen_outdated_cleanup_jobs_on_startup(
    store: &Store,
) -> Result<evo_storage::lifecycle::CleanupReopenReport> {
    let report = evo_storage::lifecycle::LifecycleStore::reopen_outdated_cleanup_jobs(
        store,
        evo_core::now()?,
    )
    .await
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if !report.reopened.is_empty() {
        let reopened_job_ids: Vec<&str> = report
            .reopened
            .iter()
            .take(MAX_LOGGED_REOPENED_CLEANUP_JOB_IDS)
            .map(|job| job.job_id.as_str())
            .collect();
        // stderr only: stdout is the MCP JSON-RPC channel.
        eprintln!(
            "{}",
            serde_json::json!({
                "event": "cleanup_rules_reopen",
                "current_rules_version": report.current_rules_version,
                "jobs_scanned": report.jobs_scanned,
                "reopened_count": report.reopened.len(),
                "reopened_job_ids": reopened_job_ids,
                "reopened_job_ids_truncated": report.reopened.len() > MAX_LOGGED_REOPENED_CLEANUP_JOB_IDS,
            })
        );
    }
    Ok(report)
}

/// Offline physical scrub of a restored data directory under the shared mount
/// gate and lock (`plan2:A1-03`, `plan2:AM-47`, `plan2:D-77`, `plan2:LC-05`).
async fn restore_scrub(
    data_dir: &Path,
    trusted_revocations_db: Option<&Path>,
) -> Result<evo_storage::memory::scrub::ScrubReport> {
    let data = data_dir.join("rsia.sqlite3");
    evo_storage::check_local_permissions(evo_storage::LocalPermissionTarget::Database(&data))
        .map_err(|error| anyhow::anyhow!("startup_rejected: {error}"))?;
    let meta = std::fs::symlink_metadata(&data)
        .with_context(|| format!("restored database is missing: {}", data.display()))?;
    if !meta.is_file() {
        bail!(
            "restored database is not a regular file: {}",
            data.display()
        );
    }
    // Preflight the compiled migration set read-only before taking the OS lock
    // so a mismatched database fails with zero writes.
    evo_storage::lifecycle::read_control_plane_facts(&data)
        .await
        .map_err(|error| anyhow::anyhow!("restore_scrub_rejected: {error}"))?;
    let (_data_lock, gate) = mount_gate_for_restore_scrub(&data, trusted_revocations_db).await?;
    // Recheck the compiled migration set under the exclusive lock before opening.
    evo_storage::lifecycle::read_control_plane_facts(&data)
        .await
        .map_err(|error| anyhow::anyhow!("restore_scrub_rejected: {error}"))?;
    // Clear any prior scrub receipt before mutating the store so an interrupted
    // re-run always leaves the directory in the pending-scrub state.
    if gate.posture() == evo_engine::startup_gate::RecoveryPosture::RestoredVerified {
        evo_engine::startup_gate::clear_restore_scrub_receipt(&data)?;
    }
    let store = Store::open_for_restore_scrub(&data).await?;
    let result = evo_storage::memory::scrub::restore_scrub(&store)
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()));
    store.close().await;
    let report = result?;
    if gate.posture() == evo_engine::startup_gate::RecoveryPosture::RestoredVerified {
        evo_engine::startup_gate::write_restore_scrub_receipt(&data)?;
        // Post-scrub full StartupGate verification enforces strict equality on
        // the backfilled 0009 projection immutable columns as well as routing
        // tables, watermarks, tombstones, and scrub invariants.
        if let Err(error) =
            evo_engine::startup_gate::StartupGate::new(&data, trusted_revocations_db)
                .evaluate()
                .await
        {
            let _ = evo_engine::startup_gate::clear_restore_scrub_receipt(&data);
            return Err(anyhow::anyhow!("{error}"));
        }
    }
    Ok(report)
}

fn collect_upgrade_tool_sources_with<FHttp, FMcp>(
    load_http: FHttp,
    load_mcp: FMcp,
) -> evo_core::Result<Vec<evo_core::contract::ToolSourceV1>>
where
    FHttp: FnOnce() -> evo_core::Result<evo_core::contract::ToolSourceV1>,
    FMcp: FnOnce() -> evo_core::Result<evo_core::contract::ToolSourceV1>,
{
    let http_source = load_http().map_err(|error| {
        evo_core::Error::Conflict(format!(
            "cannot load current HTTP route tool definitions: {error}"
        ))
    })?;
    let mcp_source = load_mcp().map_err(|error| {
        evo_core::Error::Conflict(format!("cannot load current MCP tool definitions: {error}"))
    })?;
    Ok(vec![
        http_source,
        mcp_source,
        evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
    ])
}

async fn upgrade_snapshot(
    data_dir: PathBuf,
    name: String,
    check: bool,
    accept_listed: Option<String>,
) -> i32 {
    if let Err(error) = evo_storage::upgrade_snapshot::validate_snapshot_name(&name) {
        eprintln!("error: {error}");
        return 2;
    }
    if let Some(accepted) = accept_listed.as_deref()
        && let Err(error) = evo_storage::upgrade_snapshot::validate_accept_listed(accepted)
    {
        eprintln!("error: {error}");
        return 2;
    }

    let emit_refusal = |detail: &str| {
        eprintln!("error: {detail}");
        if let Ok(line) = serde_json::to_string(&serde_json::json!({
            "status": "refused",
            "exit_code": 1,
            "check_only": check,
            "error": detail,
        })) {
            println!("{line}");
        }
    };

    let db_path = data_dir.join("rsia.sqlite3");
    match std::fs::symlink_metadata(&data_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        _ => {
            emit_refusal("data directory does not exist or is not a regular directory");
            return 1;
        }
    }
    match std::fs::symlink_metadata(&db_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        _ => {
            emit_refusal("database file does not exist or is not a regular file");
            return 1;
        }
    }

    let (_data_lock, _gate) =
        match evo_engine::data_directory_lock::mount_gate(&db_path, None).await {
            Ok(mounted) => mounted,
            Err(error) => {
                let detail = evo_storage::upgrade_snapshot::enrich_mount_gate_error(
                    &data_dir,
                    &error.to_string(),
                );
                emit_refusal(&detail);
                return 1;
            }
        };

    let current_tool_sources = match collect_upgrade_tool_sources_with(
        evo_http::typed_route_tool_source,
        evo_mcp::current_tool_source,
    ) {
        Ok(sources) => sources,
        Err(error) => {
            emit_refusal(&error.to_string());
            return 1;
        }
    };

    let mut handle = match evo_storage::upgrade_snapshot::open_upgrade_database(&db_path).await {
        Ok(handle) => handle,
        Err(error) => {
            emit_refusal(&error.to_string());
            return 1;
        }
    };
    let request = evo_storage::upgrade_snapshot::UpgradeSnapshotRequest {
        name,
        check_only: check,
        accept_listed,
        scan_options: evo_storage::upgrade_scan::UpgradeScanOptions {
            now_ms: None,
            current_tool_sources,
        },
    };
    let result = evo_storage::upgrade_snapshot::run_upgrade_snapshot(&mut handle, &request).await;
    let close_result = handle.close().await;
    match (result, close_result) {
        (Ok(outcome), Ok(())) => {
            if outcome.exit_code == 1
                && let Some(msg) = outcome.error.as_deref()
            {
                eprintln!("error: {msg}");
            }
            match serde_json::to_string(&outcome) {
                Ok(line) => println!("{line}"),
                Err(error) => {
                    emit_refusal(&format!(
                        "cannot serialize upgrade-snapshot output: {error}"
                    ));
                    return 1;
                }
            }
            outcome.exit_code
        }
        (Err(error), _) => {
            emit_refusal(&error.to_string());
            1
        }
        (Ok(_), Err(error)) => {
            emit_refusal(&format!(
                "failed to close upgrade database cleanly: {error}"
            ));
            1
        }
    }
}

fn shutdown_timeout() -> Result<std::time::Duration> {
    let raw = match std::env::var("RSIA_SHUTDOWN_TIMEOUT_MS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("invalid RSIA_SHUTDOWN_TIMEOUT_MS: not valid UTF-8")
        }
    };
    parse_shutdown_timeout_ms(raw.as_deref())
}

fn parse_shutdown_timeout_ms(raw: Option<&str>) -> Result<std::time::Duration> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_SHUTDOWN_TIMEOUT);
    };
    let ms: u64 = raw.trim().parse().map_err(|_| {
        anyhow::anyhow!(
            "invalid RSIA_SHUTDOWN_TIMEOUT_MS: expected integer in {MIN_SHUTDOWN_TIMEOUT_MS}..={MAX_SHUTDOWN_TIMEOUT_MS}"
        )
    })?;
    if !(MIN_SHUTDOWN_TIMEOUT_MS..=MAX_SHUTDOWN_TIMEOUT_MS).contains(&ms) {
        bail!(
            "invalid RSIA_SHUTDOWN_TIMEOUT_MS: expected integer in {MIN_SHUTDOWN_TIMEOUT_MS}..={MAX_SHUTDOWN_TIMEOUT_MS}"
        );
    }
    Ok(std::time::Duration::from_millis(ms))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownTrigger {
    Interrupt,
    Terminate,
}

impl ShutdownTrigger {
    fn label(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }

    fn force_exit_code(self) -> i32 {
        match self {
            Self::Interrupt => EXIT_CODE_SECOND_SIGINT,
            Self::Terminate => EXIT_CODE_SECOND_SIGTERM,
        }
    }
}

struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn register() -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                interrupt:
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                        .context("failed to install SIGINT handler")?,
                terminate:
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .context("failed to install SIGTERM handler")?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    async fn recv(&mut self) -> ShutdownTrigger {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => ShutdownTrigger::Interrupt,
                _ = self.terminate.recv() => ShutdownTrigger::Terminate,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            ShutdownTrigger::Interrupt
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServeExit {
    NaturalEnd,
    DrainedAfterSignal,
    DrainTimedOut,
    SecondSignal(i32),
}

async fn register_signals_then_bind<B, Fut>(
    bind_fn: B,
) -> Result<(ShutdownSignals, tokio::net::TcpListener)>
where
    B: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<tokio::net::TcpListener>>,
{
    let signals = ShutdownSignals::register()?;
    eprintln!("rsia shutdown signals registered");
    let listener = bind_fn().await?;
    Ok((signals, listener))
}

async fn close_store_bounded<C, S>(
    close_fut: C,
    recv_second_signal: S,
    close_timeout: std::time::Duration,
) -> Option<i32>
where
    C: std::future::Future<Output = ()>,
    S: std::future::Future<Output = ShutdownTrigger>,
{
    let deadline = tokio::time::sleep(close_timeout);
    tokio::pin!(close_fut);
    tokio::pin!(recv_second_signal);
    tokio::pin!(deadline);
    tokio::select! {
        biased;
        () = &mut close_fut => None,
        second = &mut recv_second_signal => {
            let code = second.force_exit_code();
            eprintln!(
                "rsia http received second shutdown signal ({}) during store close; forcing immediate exit (code {code})",
                second.label()
            );
            Some(code)
        }
        () = &mut deadline => {
            eprintln!(
                "rsia http store close timed out after {}ms; forcing exit (code {EXIT_CODE_SHUTDOWN_TIMEOUT})",
                close_timeout.as_millis()
            );
            Some(EXIT_CODE_SHUTDOWN_TIMEOUT)
        }
    }
}

async fn finalize_serve_shutdown<C, S>(
    serving: Result<ServeExit>,
    close_store: C,
    recv_second_signal: S,
    close_timeout: std::time::Duration,
    forced_close_timeout: std::time::Duration,
) -> Result<Option<i32>>
where
    C: std::future::Future<Output = ()>,
    S: std::future::Future<Output = ShutdownTrigger>,
{
    match serving {
        Ok(ServeExit::NaturalEnd) => {
            if tokio::time::timeout(close_timeout, close_store)
                .await
                .is_err()
            {
                eprintln!(
                    "rsia http store close timed out after {}ms; forcing exit (code {EXIT_CODE_SHUTDOWN_TIMEOUT})",
                    close_timeout.as_millis()
                );
                return Ok(Some(EXIT_CODE_SHUTDOWN_TIMEOUT));
            }
            Ok(None)
        }
        Ok(ServeExit::DrainedAfterSignal) => {
            Ok(close_store_bounded(close_store, recv_second_signal, close_timeout).await)
        }
        Ok(ServeExit::DrainTimedOut) => {
            let code = close_store_bounded(close_store, recv_second_signal, forced_close_timeout)
                .await
                .unwrap_or(EXIT_CODE_SHUTDOWN_TIMEOUT);
            Ok(Some(code))
        }
        Ok(ServeExit::SecondSignal(code)) => {
            if tokio::time::timeout(forced_close_timeout, close_store)
                .await
                .is_err()
            {
                eprintln!(
                    "rsia http forced shutdown: store close timed out after {}ms; WAL checkpoint may be incomplete",
                    forced_close_timeout.as_millis()
                );
            }
            Ok(Some(code))
        }
        Err(error) => {
            let _ = tokio::time::timeout(close_timeout, close_store).await;
            Err(error)
        }
    }
}

/// Maintenance-window bounded graceful shutdown (`plan2:RV-39`, `plan2:A0A-08`):
/// - 1st signal: `/healthz` flips to 503 `shutting_down`, listener stops accepting
///   new connections, in-flight requests drain up to `timeout` (default 30s).
/// - Clean drain within `timeout`: returns `Ok(ServeExit::DrainedAfterSignal)` (caller
///   closes the store with a 5s bound while still honoring a 2nd signal, exiting 0 on
///   clean close).
/// - Timeout elapsed: returns `Ok(ServeExit::DrainTimedOut)` (code 124).
/// - 2nd signal during drain: returns `Ok(ServeExit::SecondSignal(130 | 143))`.
async fn serve_with_graceful_shutdown(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    health: evo_http::HealthControl,
    signals: &mut ShutdownSignals,
    timeout: std::time::Duration,
) -> Result<ServeExit> {
    let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel::<()>();
    let server = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = graceful_rx.await;
        }),
    );
    tokio::pin!(server);

    let first_signal = tokio::select! {
        result = &mut server => {
            result?;
            return Ok(ServeExit::NaturalEnd);
        }
        signal = signals.recv() => signal,
    };

    health.start_shutdown();
    eprintln!(
        "rsia http shutdown requested ({}); draining in-flight requests for up to {}ms",
        first_signal.label(),
        timeout.as_millis()
    );
    let _ = graceful_tx.send(());

    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    tokio::select! {
        biased;
        result = &mut server => {
            result?;
            Ok(ServeExit::DrainedAfterSignal)
        }
        second = signals.recv() => {
            let code = second.force_exit_code();
            eprintln!(
                "rsia http received second shutdown signal ({}); forcing immediate exit (code {code})",
                second.label()
            );
            Ok(ServeExit::SecondSignal(code))
        }
        _ = &mut deadline => {
            eprintln!(
                "rsia http shutdown timed out after {}ms; forcing exit (code {EXIT_CODE_SHUTDOWN_TIMEOUT})",
                timeout.as_millis()
            );
            Ok(ServeExit::DrainTimedOut)
        }
    }
}

/// E16.5 startup recovery gate, then the data-directory lock.
///
/// The gate runs twice on purpose. The first evaluation happens before the lock
/// exists so that a refusal writes nothing at all (taking the lock creates
/// `.rsia.lock`); the second runs under the lock so the decision that is acted on
/// cannot be raced by another RSIA process. Only a restored directory that is
/// being verified for the first time pays for the second, database-reading pass.
/// The caller admits a verified directory with `GateDecision::admit` after the
/// store is bootstrapped and before anything recovers or serves.
async fn mount_gate(
    data: &Path,
    trusted_revocations_db: Option<&Path>,
) -> Result<(DataDirectoryLock, GateDecision)> {
    let mounted = evo_engine::data_directory_lock::mount_gate(data, trusted_revocations_db).await?;
    // stderr only: stdout is the MCP JSON-RPC channel.
    eprintln!("{}", mounted.1.startup_line());
    Ok(mounted)
}

async fn mount_gate_for_restore_scrub(
    data: &Path,
    trusted_revocations_db: Option<&Path>,
) -> Result<(DataDirectoryLock, GateDecision)> {
    let mounted =
        evo_engine::data_directory_lock::mount_gate_for_restore_scrub(data, trusted_revocations_db)
            .await?;
    // stderr only: stdout is the MCP JSON-RPC channel.
    eprintln!("{}", mounted.1.startup_line());
    Ok(mounted)
}

/// The directory the data-directory lock is taken in, before it is created and
/// canonicalized. It is the startup gate's own definition of the data directory,
/// not a second computation of it: a bare file name (the `--data` default) is the
/// current directory, where the gate also looks for the restore receipt. An empty
/// parent must never reach `canonicalize`, which rejects it.
#[cfg(test)]
fn lock_directory(data: &Path) -> PathBuf {
    data_directory(data)
}

async fn register_structural_gateway_surface(
    admin: &Context,
    store: &Store,
    protocol: StructuralProtocol,
) -> Result<()> {
    let original = serde_json::json!({"schema_version":"rsia.host_reviewed_declarations.v1","host":protocol.host_id(),"host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"value","value":"disabled"}}]});
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original)?,
    };
    let raw_source = serde_json::to_string(&source)?;
    evo_engine::hosts::register_reviewed_host_surface_json(
        admin,
        store,
        protocol.surface_id(),
        &raw_source,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "Structural ToolOnly gateway supplies protocol materials; model execution remains runtime-owned".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        },
        None,
    )
    .await?;
    Ok(())
}

/// An instance kind refusal exits with code 2; other errors pass through.
fn refused_instance_kind(error: anyhow::Error) -> anyhow::Error {
    use evo_engine::instance_kind::InstanceKindError;
    if let Some(refusal @ (InstanceKindError::Mismatch | InstanceKindError::DataUseMismatch)) =
        error.downcast_ref::<InstanceKindError>()
    {
        eprintln!("{refusal}");
        std::process::exit(2);
    }
    error
}

async fn bootstrap(
    data: &Path,
    namespace: &str,
    protocol: StructuralProtocol,
    verify_scrubbed: bool,
    instance_kind: InstanceKind,
) -> Result<(HostService, HostPrepareConfig)> {
    // Asked under the data-directory lock and before the open creates the file.
    let database_existed = data.try_exists()?;
    let store = Store::open(data).await?;
    let initialized: Result<(HostService, HostPrepareConfig)> = async {
        if verify_scrubbed {
            evo_engine::startup_gate::require_restore_scrub_receipt(data)?;
            evo_storage::memory::scrub::verify_restored_scrubbed(&store)
                .await
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        }
        evo_engine::instance_kind::establish_instance_kind(
            &store,
            namespace,
            instance_kind,
            database_existed,
        )
        .await?;
        let host = Context::new(namespace, GATEWAY_HOST_ACTOR, Role::Host)?;
        let admin = Context::new(namespace, "service-admin", Role::Admin)?;
        register_structural_gateway_surface(&admin, &store, protocol).await?;
        let prepare_config = HostPrepareConfig {
            profile_id: "default".into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "default".into(),
                host_id: protocol.host_id().into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                // The actual protocol constructor supplies the complete definitions.
                tools: vec![],
                mandatory_context_digest: hash(b"reference-host-mandatory-context-v1"),
            },
            host_surface_id: protocol.surface_id().into(),
            host_capabilities: HostCapabilities {
                available: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
                granted: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
            },
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        };
        let service = HostService::new(store.clone(), host)?;
        // Walk each active profile pointer's formal registration version chain
        // once during shared startup bootstrap (used by both `rsia serve` before
        // binding/serving and `rsia mcp` before serving stdio) with zero writes;
        // failing pointers log one stderr line and stay undeliverable until
        // repaired and restarted without refusing startup (plan2:RV-180,
        // plan2:UV-38).
        let (service, pointer_chain_report) = service
            .validate_startup_pointer_registration_chains(&admin)
            .await?;
        for failure in &pointer_chain_report.failures {
            eprintln!("{}", failure.stderr_line());
        }
        Ok((service, prepare_config))
    }
    .await;
    if initialized.is_err() {
        store.close().await;
    }
    initialized
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use evo_engine::startup_gate::{
        RESTORE_ADMISSION_FILE, RESTORE_RECEIPT_FILE, RecoveryPosture, StartupGateError,
        deployment_config,
    };

    const FORBIDDEN_SWITCHES: [&str; 5] = [
        "--allow-code-execution",
        "--sandbox",
        "--code-execution",
        "--enable-code-execution",
        "--allow-external-network",
    ];

    /// A unique scratch directory (this binary crate has no tempfile dev-dependency).
    pub(super) struct Scratch(pub(super) PathBuf);

    impl Scratch {
        pub(super) fn new(label: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "rsia-main-test-{label}-{}-{unique}",
                std::process::id()
            ));
            let mut directory = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                directory.mode(0o700);
            }
            directory.create(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
        fn listing(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn serve_and_mcp_accept_no_code_execution_sandbox_or_network_switch() {
        for command in ["serve", "mcp"] {
            assert!(Cli::try_parse_from(["rsia", command]).is_ok(), "{command}");
            for switch in FORBIDDEN_SWITCHES {
                assert!(
                    Cli::try_parse_from(["rsia", command, switch]).is_err(),
                    "{command} {switch}"
                );
                assert!(
                    Cli::try_parse_from(["rsia", command, switch, "true"]).is_err(),
                    "{command} {switch} true"
                );
                assert!(
                    Cli::try_parse_from(["rsia", command, &format!("{switch}=true")]).is_err(),
                    "{command} {switch}=true"
                );
            }
        }
    }

    #[test]
    fn no_serve_or_mcp_argument_or_environment_variable_can_name_code_execution() {
        let command = Cli::command();
        let mut inspected = 0;
        for subcommand in command
            .get_subcommands()
            .filter(|subcommand| matches!(subcommand.get_name(), "serve" | "mcp"))
        {
            for argument in subcommand.get_arguments() {
                inspected += 1;
                let names = [
                    argument.get_id().as_str().to_ascii_lowercase(),
                    argument.get_long().unwrap_or_default().to_ascii_lowercase(),
                    argument
                        .get_env()
                        .map(|name| name.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default(),
                ];
                for name in names {
                    for word in ["code", "exec", "sandbox", "network"] {
                        assert!(
                            !name.contains(word),
                            "{} exposes {name:?}",
                            subcommand.get_name()
                        );
                    }
                }
            }
        }
        assert!(inspected > 8, "the serve and mcp arguments were inspected");
    }

    #[test]
    fn no_cli_argument_accepts_a_token_value() {
        fn check_command(cmd: &clap::Command, checked: &mut usize) {
            for argument in cmd.get_arguments() {
                *checked += 1;
                let id = argument.get_id().as_str().to_ascii_lowercase();
                let long = argument.get_long().unwrap_or_default().to_ascii_lowercase();
                for name in [id, long] {
                    if name.contains("token")
                        || name.contains("secret")
                        || name.contains("password")
                    {
                        assert!(
                            name.ends_with("token-file") || name.ends_with("token_file"),
                            "command `{}` exposes forbidden token-value argument `{name}`",
                            cmd.get_name()
                        );
                    }
                }
            }
            for sub in cmd.get_subcommands() {
                check_command(sub, checked);
            }
        }
        let command = Cli::command();
        let mut checked = 0;
        check_command(&command, &mut checked);
        assert!(checked > 10, "CLI arguments were inspected");
    }

    #[test]
    fn trusted_revocations_db_is_a_serve_and_mcp_option_only() {
        for command in ["serve", "mcp"] {
            let parsed = Cli::try_parse_from([
                "rsia",
                command,
                "--trusted-revocations-db",
                "/anchor/rsia.sqlite3",
            ])
            .unwrap_or_else(|error| panic!("{command}: {error}"));
            let anchor = match parsed.command {
                Command::Serve {
                    trusted_revocations_db,
                    ..
                }
                | Command::Mcp {
                    trusted_revocations_db,
                    ..
                } => trusted_revocations_db,
                Command::Manage { .. }
                | Command::Review { .. }
                | Command::Findings(_)
                | Command::McpConfig(_)
                | Command::McpBridge { .. }
                | Command::UpgradeSnapshot { .. }
                | Command::RestoreScrub { .. } => panic!("unexpected subcommand"),
            };
            assert_eq!(anchor, Some(PathBuf::from("/anchor/rsia.sqlite3")));
            // absent by default
            match Cli::try_parse_from(["rsia", command]).unwrap().command {
                Command::Serve {
                    trusted_revocations_db,
                    ..
                }
                | Command::Mcp {
                    trusted_revocations_db,
                    ..
                } => assert_eq!(trusted_revocations_db, None),
                Command::Manage { .. }
                | Command::Review { .. }
                | Command::Findings(_)
                | Command::McpConfig(_)
                | Command::McpBridge { .. }
                | Command::UpgradeSnapshot { .. }
                | Command::RestoreScrub { .. } => panic!("unexpected subcommand"),
            }
        }
        let manage = ["rsia", "manage", "job.status"];
        assert!(Cli::try_parse_from(manage).is_ok());
        assert!(
            Cli::try_parse_from(
                manage
                    .into_iter()
                    .chain(["--trusted-revocations-db", "/anchor/rsia.sqlite3"])
            )
            .is_err(),
            "manage is a pure HTTP client and takes no anchor"
        );
    }

    #[test]
    fn the_startup_deployment_config_never_allows_code_execution() {
        for anchor in [None, Some(Path::new("/anchor/rsia.sqlite3"))] {
            let config = deployment_config(anchor);
            assert!(!config.allow_code_execution);
            assert!(!config.sandbox_enabled);
            assert!(!config.allow_external_network);
        }
    }

    #[test]
    fn the_lock_directory_is_the_startup_gate_data_directory() {
        // (`--data` path, its data directory): a bare file name is the current directory
        for (data, directory) in [
            ("rsia.sqlite3", "."),
            ("./rsia.sqlite3", "."),
            ("dir/x.sqlite3", "dir"),
            ("a/b/x.sqlite3", "a/b"),
            ("/var/lib/rsia/rsia.sqlite3", "/var/lib/rsia"),
            ("/rsia.sqlite3", "/"),
        ] {
            let data = Path::new(data);
            assert_eq!(lock_directory(data), Path::new(directory), "{data:?}");
            // one definition: the lock cannot drift from what the startup gate reads
            assert_eq!(lock_directory(data), data_directory(data), "{data:?}");
        }
    }

    #[test]
    fn a_bare_file_name_locks_the_current_directory() {
        // `Path::parent` of a bare file name is empty and `canonicalize` rejects an
        // empty path, so the lock directory must be the resolvable current directory.
        let directory = lock_directory(Path::new("rsia.sqlite3"));
        assert_eq!(
            directory.canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn the_default_data_path_of_serve_and_mcp_locks_the_current_directory() {
        for command in ["serve", "mcp"] {
            let data = match Cli::try_parse_from(["rsia", command]).unwrap().command {
                Command::Serve { data, .. } | Command::Mcp { data, .. } => data,
                Command::Manage { .. }
                | Command::Review { .. }
                | Command::Findings(_)
                | Command::McpConfig(_)
                | Command::McpBridge { .. }
                | Command::UpgradeSnapshot { .. }
                | Command::RestoreScrub { .. } => panic!("unexpected subcommand"),
            };
            assert_eq!(data, Path::new("rsia.sqlite3"), "{command}");
            assert_eq!(lock_directory(&data), Path::new("."), "{command}");
        }
    }

    #[test]
    fn the_lock_is_taken_in_the_directory_the_startup_gate_reads() {
        let scratch = Scratch::new("lock-directory");
        // the data directory does not exist yet
        let data = scratch.0.join("nested").join("x.sqlite3");
        let lock = DataDirectoryLock::acquire(&data).unwrap();
        let directory = data_directory(&data);
        assert_eq!(directory, scratch.0.join("nested"));
        assert!(directory.join(DATA_LOCK_FILE).is_file());

        // the lock guards the directory, not one database name or one spelling of its path
        let other = directory.join(".").join("y.sqlite3");
        let error = DataDirectoryLock::acquire(&other).err().unwrap();
        assert!(
            error
                .to_string()
                .starts_with("data directory is already locked by another RSIA process: "),
            "{error}"
        );
        drop(lock);
        assert!(DataDirectoryLock::acquire(&other).is_ok());
    }

    #[tokio::test]
    async fn a_refused_instance_kind_registers_nothing() {
        let scratch = Scratch::new("instance-kind");
        let data = scratch.0.join("rsia.sqlite3");
        Store::open(&data).await.unwrap().close().await;
        let refusal = bootstrap(
            &data,
            "default",
            StructuralProtocol::Http,
            false,
            InstanceKind::EphemeralEval,
        )
        .await
        .err()
        .expect("an existing database cannot become an evaluation instance");
        assert_eq!(refusal.to_string(), "instance_kind_mismatch");
        let store = Store::open(&data).await.unwrap();
        let admin = Context::new("default", "service-admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let written: Vec<serde_json::Value> = session.list(&admin, "artifact").await.unwrap();
        assert!(written.is_empty(), "{written:?}");
        drop(session);
        store.close().await;
    }

    #[tokio::test]
    async fn an_ordinary_directory_mounts_under_the_lock_and_reports_its_posture() {
        let scratch = Scratch::new("normal");
        let data = scratch.0.join("rsia.sqlite3");
        let (lock, gate) = mount_gate(&data, None).await.unwrap();
        assert_eq!(gate.posture(), RecoveryPosture::Normal);
        assert_eq!(
            gate.startup_line(),
            "rsia startup: code_execution=disabled sandbox=unavailable recovery=normal"
        );
        gate.admit().unwrap();
        assert_eq!(scratch.listing(), [DATA_LOCK_FILE]);
        assert!(
            DataDirectoryLock::acquire(&data).is_err(),
            "the mounted directory stays locked"
        );
        drop(lock);
        assert!(DataDirectoryLock::acquire(&data).is_ok());
    }

    #[tokio::test]
    async fn a_refused_startup_writes_nothing_not_even_the_lock_file() {
        // an anchor for a directory that was never restored (and does not exist)
        let scratch = Scratch::new("refused");
        let missing = scratch.0.join("never-created");
        let error = mount_gate(
            &missing.join("rsia.sqlite3"),
            Some(Path::new("/anchor/rsia.sqlite3")),
        )
        .await
        .err()
        .unwrap();
        assert!(
            matches!(
                error.downcast_ref::<StartupGateError>(),
                Some(StartupGateError::Rejected(_))
            ),
            "{error}"
        );
        assert!(error.to_string().starts_with("startup_rejected: "));
        assert!(!missing.exists());

        // a restored directory without an anchor is quarantined before any lock exists
        let restored = scratch.0.join("restored");
        let mut directory = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            directory.mode(0o700);
        }
        directory.create(&restored).unwrap();
        for (name, bytes) in [
            (RESTORE_RECEIPT_FILE, &b"{}"[..]),
            ("rsia.sqlite3", &b"not opened"[..]),
        ] {
            use std::io::Write as _;
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options
                .open(restored.join(name))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
        let before = std::fs::read_dir(&restored).unwrap().count();
        let error = mount_gate(&restored.join("rsia.sqlite3"), None)
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().starts_with("recovery_quarantine: ")
                && error.to_string().ends_with("; not mounting"),
            "{error}"
        );
        assert_eq!(std::fs::read_dir(&restored).unwrap().count(), before);
        assert!(!restored.join(DATA_LOCK_FILE).exists());
        assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());
    }

    #[tokio::test]
    async fn store_close_after_drain_times_out_to_124_when_pool_connection_held() {
        assert_eq!(STORE_CLOSE_TIMEOUT, std::time::Duration::from_secs(5));
        let scratch = Scratch::new("store-close-timeout");
        let data = scratch.0.join("rsia.sqlite3");
        let store = Store::open(&data).await.unwrap();
        // Hold the sole SQLite pool connection so `store.close()` genuinely blocks.
        let held = store.session().await.unwrap();

        let started = std::time::Instant::now();
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            finalize_serve_shutdown(
                Ok(ServeExit::DrainedAfterSignal),
                store.close(),
                std::future::pending(),
                std::time::Duration::from_millis(120),
                FORCED_STORE_CLOSE_TIMEOUT,
            ),
        )
        .await
        .expect("bounded store close must not hang past timeout")
        .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(
            code,
            Some(EXIT_CODE_SHUTDOWN_TIMEOUT),
            "stalled store close after drain must time out with exit code 124"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(90)
                && elapsed < std::time::Duration::from_secs(2),
            "unexpected store close timeout duration: {elapsed:?}"
        );

        drop(held);
        store.close().await;
    }

    #[tokio::test]
    async fn store_close_after_drain_honors_second_signal_immediately() {
        for (trigger, expected_code) in [
            (ShutdownTrigger::Terminate, EXIT_CODE_SECOND_SIGTERM),
            (ShutdownTrigger::Interrupt, EXIT_CODE_SECOND_SIGINT),
        ] {
            let scratch = Scratch::new(&format!("store-close-sig-{}", trigger.label()));
            let data = scratch.0.join("rsia.sqlite3");
            let store = Store::open(&data).await.unwrap();
            let held = store.session().await.unwrap();

            let (tx, rx) = tokio::sync::oneshot::channel::<ShutdownTrigger>();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                let _ = tx.send(trigger);
            });

            let started = std::time::Instant::now();
            let code = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                finalize_serve_shutdown(
                    Ok(ServeExit::DrainedAfterSignal),
                    store.close(),
                    async move { rx.await.expect("second signal sent") },
                    STORE_CLOSE_TIMEOUT,
                    FORCED_STORE_CLOSE_TIMEOUT,
                ),
            )
            .await
            .expect("second signal during store close must not hang")
            .unwrap();
            let elapsed = started.elapsed();

            assert_eq!(
                code,
                Some(expected_code),
                "second {} during store close must exit immediately with {}",
                trigger.label(),
                expected_code
            );
            assert!(
                elapsed < std::time::Duration::from_secs(1),
                "second {} during store close was delayed ({elapsed:?})",
                trigger.label()
            );

            drop(held);
            store.close().await;
        }

        // Fast unblocked close after normal drain returns None (clean exit 0).
        let scratch = Scratch::new("store-close-fast");
        let data = scratch.0.join("rsia.sqlite3");
        let store = Store::open(&data).await.unwrap();
        let code = finalize_serve_shutdown(
            Ok(ServeExit::DrainedAfterSignal),
            store.close(),
            std::future::pending(),
            STORE_CLOSE_TIMEOUT,
            FORCED_STORE_CLOSE_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(code, None);
    }

    #[cfg(unix)]
    #[test]
    fn signal_delivered_during_bind_is_captured_because_signals_register_before_bind() {
        const CHILD_ENV: &str = "RSIA_TEST_SIGNAL_DURING_BIND_CHILD";
        if std::env::var(CHILD_ENV).as_deref() == Ok("1") {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (mut signals, listener) = register_signals_then_bind(|| async {
                    let status = std::process::Command::new("kill")
                        .args(["-TERM", &std::process::id().to_string()])
                        .status()
                        .expect("send SIGTERM to self during bind");
                    assert!(status.success(), "kill -TERM self failed");
                    // Yield briefly so the kernel delivers SIGTERM before bind returns.
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .map_err(anyhow::Error::from)
                })
                .await
                .expect("register_signals_then_bind");

                let health = evo_http::HealthControl::new();
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    serve_with_graceful_shutdown(
                        listener,
                        axum::Router::new(),
                        health,
                        &mut signals,
                        std::time::Duration::from_secs(2),
                    ),
                )
                .await
                .expect("SIGTERM delivered during bind must trigger graceful shutdown immediately")
                .expect("graceful shutdown result");
                assert_eq!(outcome, ServeExit::DrainedAfterSignal);
            });
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::signal_delivered_during_bind_is_captured_because_signals_register_before_bind",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn isolated child test process");
        assert!(
            output.status.success(),
            "SIGTERM during bind killed child instead of being captured by pre-registered handler: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(test)]
mod ag168_complete_binding_tests {
    use super::*;
    use evo_engine::release_store::HostSurfaceRecordV2;

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "rsia-ag168-bootstrap-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn bootstrap_mcp_and_http_keep_distinct_structural_source_domains() {
        let directory = Directory::new();
        let data = directory.0.join("bootstrap.sqlite3");
        let admin = Context::new("bootstrap-fixture", "service-admin", Role::Admin).unwrap();
        let (http_service, http_startup) = bootstrap(
            &data,
            "bootstrap-fixture",
            StructuralProtocol::Http,
            false,
            InstanceKind::PersistentDev,
        )
        .await
        .unwrap();
        let http = http_prepare_config(&http_startup).unwrap();
        assert_eq!(http.system_snapshot.host_id, "rsia-http-structural-gateway");
        assert_eq!(http.host_surface_id, "rsia-http-structural-surface-v3");
        assert_eq!(
            http.system_snapshot.tool_source,
            evo_http::typed_route_tool_source().unwrap()
        );
        assert_eq!(http.system_snapshot.tool_source.domain, "http_protocol");
        let mut session = http_service.store().session().await.unwrap();
        let before: HostSurfaceRecordV2 = session
            .need(&admin, "artifact", &http.host_surface_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
        let original_http_surface = evo_core::fingerprint(&before).unwrap();
        http_service.store().close().await;

        let (mcp_service, mcp_startup) = bootstrap(
            &data,
            "bootstrap-fixture",
            StructuralProtocol::Mcp,
            false,
            InstanceKind::PersistentDev,
        )
        .await
        .unwrap();
        let caller = Context::new("bootstrap-fixture", "stdio-agent", Role::Agent).unwrap();
        let actual_mcp =
            evo_mcp::McpHost::new(mcp_service.clone(), caller, mcp_startup.clone()).unwrap();
        let mcp = CompleteHostPrepareConfig::from_producer(
            &mcp_startup,
            actual_mcp.tool_source().clone(),
        )
        .unwrap();
        assert_eq!(mcp.system_snapshot.host_id, "rsia-mcp-structural-gateway");
        assert_eq!(mcp.host_surface_id, "rsia-mcp-structural-surface-v3");
        assert_eq!(mcp.system_snapshot.tool_source.domain, "mcp_protocol");
        assert_eq!(
            mcp.system_snapshot.tool_source.producer_id,
            "rmcp.ToolRouter.list_all"
        );
        assert_ne!(
            http.system_snapshot.tool_source,
            mcp.system_snapshot.tool_source
        );
        assert_ne!(
            http.system_snapshot
                .environment_digest(&http.host_capabilities)
                .unwrap(),
            mcp.system_snapshot
                .environment_digest(&mcp.host_capabilities)
                .unwrap()
        );
        let mut session = mcp_service.store().session().await.unwrap();
        for config in [&http, &mcp] {
            config.validate().unwrap();
            assert_eq!(config.system_snapshot.host_version, "1.0.0");
            assert_eq!(config.system_snapshot.model_id, "disabled");
            assert_eq!(
                config.system_snapshot.tools,
                config.system_snapshot.tool_source.names().unwrap()
            );
            assert_eq!(
                config.system_snapshot.mandatory_context_digest,
                hash(b"reference-host-mandatory-context-v1")
            );
            assert_eq!(
                config.host_capabilities.available,
                ["fs_read".into()].into_iter().collect::<BTreeSet<_>>()
            );
            assert_eq!(
                config.host_capabilities.granted,
                config.host_capabilities.available
            );
            assert_eq!(config.capability_level, CapabilityLevel::ToolOnly);
            let surface: HostSurfaceRecordV2 = session
                .need(&admin, "artifact", &config.host_surface_id)
                .await
                .unwrap();
            let original: serde_json::Value =
                serde_json::from_str(&surface.source.original_utf8).unwrap();
            assert_eq!(original["host"], config.system_snapshot.host_id);
            assert_eq!(
                original["host_version"],
                config.system_snapshot.host_version
            );
            assert_eq!(surface.manifest.host, config.system_snapshot.host_id);
            assert_eq!(
                surface.manifest.host_version,
                config.system_snapshot.host_version
            );
            assert_eq!(surface.manifest.items.len(), 1);
            let model = &surface.manifest.items[0];
            assert_eq!(model.name, "model");
            assert_eq!(model.coverage, SurfaceCoverage::RuntimeOwned);
            assert!(model.mapped_field.is_none() && model.consumer.is_none());
            assert!(model.capability.is_none() && model.test_ref.is_none());
            assert!(!model.reason.is_empty());
            assert!(!evo_core::contract::MODEL_TOOLS.contains(&model.name.as_str()));
        }
        let after: HostSurfaceRecordV2 = session
            .need(&admin, "artifact", &http.host_surface_id)
            .await
            .unwrap();
        assert_eq!(
            evo_core::fingerprint(&after).unwrap(),
            original_http_surface
        );
        session.commit().await.unwrap();
        assert_eq!(GATEWAY_HOST_ACTOR, "reference-host-gateway");
        drop(actual_mcp);
        mcp_service.store().close().await;
    }

    #[test]
    fn cli_defines_zero_token_value_arguments() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let mut stack = vec![cmd];
        while let Some(current) = stack.pop() {
            for arg in current.get_arguments() {
                let id = arg.get_id().as_str();
                if id.contains("token") {
                    assert!(
                        id.ends_with("token_file"),
                        "subcommand `{}` arg `{id}` must accept only a token file path (plan2:MT-08)",
                        current.get_name()
                    );
                }
                if let Some(long) = arg.get_long()
                    && long.contains("token")
                {
                    assert!(
                        long.ends_with("token-file"),
                        "subcommand `{}` flag `--{long}` must accept only a token file path (plan2:MT-08)",
                        current.get_name()
                    );
                }
            }
            for sub in current.get_subcommands() {
                stack.push(sub.clone());
            }
        }
    }

    #[test]
    fn upgrade_snapshot_tool_source_loader_refuses_missing_http_or_mcp_definitions() {
        let ok = collect_upgrade_tool_sources_with(
            evo_http::typed_route_tool_source,
            evo_mcp::current_tool_source,
        )
        .expect("all current tool sources");
        let domains: std::collections::BTreeSet<&str> =
            ok.iter().map(|s| s.domain.as_str()).collect();
        assert_eq!(
            domains,
            std::collections::BTreeSet::from([
                "http_protocol",
                "mcp_protocol",
                "registered_chat_wire_v1_adapter",
            ])
        );

        let err_http = collect_upgrade_tool_sources_with(
            || Err(evo_core::Error::Conflict("http source broken".into())),
            evo_mcp::current_tool_source,
        );
        assert!(err_http.is_err(), "HTTP tool source failure must refuse");

        let err_mcp = collect_upgrade_tool_sources_with(evo_http::typed_route_tool_source, || {
            Err(evo_core::Error::Conflict("mcp source broken".into()))
        });
        assert!(err_mcp.is_err(), "MCP tool source failure must refuse");
    }

    #[test]
    fn default_shutdown_timeout_is_30_seconds_and_bounds_are_enforced() {
        assert_eq!(
            parse_shutdown_timeout_ms(None).unwrap(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            parse_shutdown_timeout_ms(Some("100")).unwrap(),
            std::time::Duration::from_millis(100)
        );
        assert_eq!(
            parse_shutdown_timeout_ms(Some("300000")).unwrap(),
            std::time::Duration::from_secs(300)
        );
        for bad in ["", "0", "99", "300001", "-1", "abc"] {
            assert!(
                parse_shutdown_timeout_ms(Some(bad)).is_err(),
                "expected invalid timeout {bad:?} to fail"
            );
        }
    }

    #[tokio::test]
    async fn bootstrap_reverify_scrubbed_rejects_tampered_db_before_registering_surface() {
        let scratch = super::tests::Scratch::new("bootstrap-reverify");
        let data = scratch.0.join("rsia.sqlite3");
        let store = Store::open(&data).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let created = session
            .create_memory_bank(
                &admin,
                evo_storage::memory::banks::InstanceKind::PersistentDev,
                &evo_storage::memory::banks::CreateBankRequest {
                    request_key: "create-b".into(),
                    repo_id: "repo".into(),
                    bank_label: "main".into(),
                    data_use: evo_storage::memory::banks::DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;

        // Write a valid restore.json + restore.scrub.json pair and leave a revoked
        // record with non-NULL text while PRAGMA user_version = 0, so only the
        // defense-in-depth `verify_restored_scrubbed(&store)` inside `bootstrap`
        // catches the post-mount tampering.
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(
                    scratch
                        .0
                        .join(evo_engine::startup_gate::RESTORE_RECEIPT_FILE),
                )
                .unwrap();
            f.write_all(b"{\"schema_version\":\"rsia.restore_receipt.v3\"}\n")
                .unwrap();
        }
        evo_engine::startup_gate::write_restore_scrub_receipt(&data).unwrap();

        use evo_storage::sqlx::Connection as _;
        let mut conn = evo_storage::sqlx::SqliteConnection::connect_with(
            &evo_storage::sqlx::sqlite::SqliteConnectOptions::new().filename(&data),
        )
        .await
        .unwrap();
        let sig = hash(b"sig-bootstrap");
        let content = hash(b"leaked text");
        evo_storage::sqlx::query(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,run_id,ingest_id,commit_seq,ended_seq,created_at_ms) \
             VALUES('rec-bad',?,'lin-bad',?,'project','working_fact','extracted','revoked','leaked text',?,'run-1','ing-1',1,2,1000)"
        )
        .bind(&created.bank_id)
        .bind(&sig)
        .bind(&content)
        .execute(&mut conn)
        .await
        .unwrap();
        let objects_before: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM objects")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        evo_storage::sqlx::Connection::close(conn).await.unwrap();

        let err = match bootstrap(
            &data,
            "default",
            StructuralProtocol::Http,
            true,
            InstanceKind::PersistentDev,
        )
        .await
        {
            Ok(_) => panic!("bootstrap(verify_scrubbed=true) must reject tampered revoked text"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("revoked record with text"),
            "unexpected bootstrap error: {err}"
        );
        let mut check = evo_storage::sqlx::SqliteConnection::connect_with(
            &evo_storage::sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&data)
                .read_only(true),
        )
        .await
        .unwrap();
        let objects_after: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM objects")
            .fetch_one(&mut check)
            .await
            .unwrap();
        evo_storage::sqlx::Connection::close(check).await.unwrap();
        assert_eq!(
            objects_after, objects_before,
            "refused bootstrap re-verification must not write any structural surface rows"
        );
    }

    #[tokio::test]
    async fn bootstrap_mcp_runs_startup_pointer_chain_check_and_blocks_broken_pointer() {
        let directory = Directory::new();
        let data = directory.0.join("bootstrap-mcp-chain.sqlite3");
        let ns = "bootstrap-mcp-chain-ns";
        let admin = Context::new(ns, "service-admin", Role::Admin).unwrap();
        {
            let store = Store::open(&data).await.unwrap();
            let pointer = evo_engine::release_store::PersistentProfilePointer {
                id: "profile-pointer-default".into(),
                schema_version: evo_engine::release_store::PROFILE_POINTER_SCHEMA.into(),
                profile_id: "default".into(),
                active_release_id: Some("rel-missing-for-mcp-startup".into()),
                active_bundle_digest: Some(hash(b"missing-bundle")),
                epoch: 1,
            };
            let mut session = store.session().await.unwrap();
            session
                .put(&admin, "pointer", &pointer.id, admin.actor(), &pointer)
                .await
                .unwrap();
            session.commit().await.unwrap();
            store.close().await;
        }
        // `bootstrap(..., StructuralProtocol::Mcp, false)` must NOT refuse
        // startup and must record the failing active pointer on the
        // process-local Store so `rsia mcp` refuses delivery of `default`
        // until repaired and restarted.
        let (mcp_service, mcp_cfg) = bootstrap(
            &data,
            ns,
            StructuralProtocol::Mcp,
            false,
            InstanceKind::PersistentDev,
        )
        .await
        .expect("mcp bootstrap must not fail startup on broken active pointer chain");
        assert!(
            mcp_service.is_release_profile_blocked("default"),
            "mcp bootstrap must block failing active pointer `default` on Store"
        );
        assert!(
            mcp_service
                .store()
                .is_release_profile_blocked(ns, "default")
                .unwrap(),
            "blocked profile must be recorded on Store for ReleaseStore gates"
        );
        assert!(
            !mcp_service.is_release_profile_blocked("other-profile"),
            "unrelated profile_id must remain unblocked"
        );
        let agent = Context::new(ns, "stdio-agent", Role::Agent).unwrap();
        let err = mcp_service
            .prepare(
                &agent,
                evo_core::Prepare {
                    request_key: "mcp-blocked-default".into(),
                    goal: "must be refused by ReleaseStore".into(),
                    capabilities: vec![],
                },
                &mcp_cfg,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                evo_core::Error::Conflict(ref msg)
                    if msg == "active release registration chain failed startup validation"
            ),
            "mcp prepare on blocked default must fail with startup conflict, got {err:?}"
        );
        mcp_service.store().close().await;
    }
}
