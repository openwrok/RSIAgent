//! Authenticated HTTP adapter for the shared `HostService`.
//!
//! Tokens are hashed at trusted startup and map to an immutable Context.
//! Request headers and bodies cannot select namespace, actor or role.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, FromRef, Path, Request, State},
    http::{Extensions, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use evo_core::{
    Context, Error, Feedback, Inspect, Prepare, Proposal, Role, Validate, hash, identifier,
};
use evo_engine::dispatch::{
    CommandError, CommandRefusal, ManagementOutcome, VIEW_REQUEST_MAX_BYTES, ViewContext,
    command_refusal, is_view_wired,
};
use evo_engine::evidence::StoredTraceAuthority;
use evo_engine::release_store::{AppliedRequestMaterial, TrustedHostExecutionEvidence};
use evo_engine::review::{ReviewRequest, ReviewResponse};
use evo_engine::service::{CompleteHostPrepareConfig, HostService};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tower_http::limit::RequestBodyLimitLayer;

mod identities;
mod memory_ingest;
mod reachability;
pub use identities::{
    AuthCredential, AuthRole, GATEWAY_HOST_ACTOR, IDENTITIES_SCHEMA_V1, IdentitiesDocument,
    IdentityEntryRole, IdentityEntrySpec, IdentityError, IdentityErrorClass, IdentityIngress,
    MAX_AGENTS, MAX_HOSTS, MAX_IDENTITIES_FILE_BYTES, MAX_OBSERVERS, MAX_TOKEN_BYTES,
    MAX_TOKEN_FILE_BYTES, MIN_TOKEN_BYTES, RESERVED_ACTORS, SERVICE_ADMIN_ACTOR, ServeAuthEnv,
    current_effective_uid, is_valid_host_class, load_serve_auth_registry,
    load_serve_auth_registry_with_euid, parse_identities_document, parse_token_file_bytes,
    validate_admin_token_sha256, validate_token_str,
};
pub use reachability::{
    CREDENTIAL_REACHABILITY_ENV, CREDENTIAL_REACHABILITY_SCHEMA_V1, CredentialReachability,
    CredentialReachabilityDocument, LoadedReachability, MAX_REACHABILITY_FILE_BYTES,
    MAX_REACHABILITY_RESULTS, PRESENCE_VERIFIED_PLATFORMS, REACHABILITY_MAX_AGE_SECONDS,
    REACHABILITY_MAX_FUTURE_SECONDS, ReachabilityChannel, ReachabilityCredential,
    ReachabilityPlatform, ReachabilityReasonClass, ReachabilityResultItem, ReachabilityState,
    current_supported_platform, evaluate_freshness, evaluate_self_approval_prevented,
    evaluate_self_approval_prevented_with_verified_platforms, load_reachability_file_with_hooks,
    parse_reachability_bytes, parse_rfc3339_utc_seconds, presence_item2_satisfied,
};

pub const DEFAULT_BIND: &str = "127.0.0.1:7788";
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
pub const MAX_INGEST_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const GUARANTEE_TIER: &str = "default_local_single_tenant";
pub const HOST_CLAIMS: &str = "none (reference_host_structural_only)";
const IDENTITY_HEADERS: [&str; 3] = ["x-role", "x-namespace", "x-actor"];
/// The routes and their complete source use these same production paths.
pub const TOOL_ROUTE_PATHS: [&str; 4] = [
    "/v1/tools/prepare",
    "/v1/tools/feedback",
    "/v1/tools/propose",
    "/v1/tools/inspect",
];

pub fn typed_route_tool_source() -> evo_core::Result<evo_core::contract::ToolSourceV1> {
    let schemas = [
        serde_json::to_value(rmcp::schemars::schema_for!(Prepare)),
        serde_json::to_value(rmcp::schemars::schema_for!(Feedback)),
        serde_json::to_value(rmcp::schemars::schema_for!(Proposal)),
        serde_json::to_value(rmcp::schemars::schema_for!(Inspect)),
    ];
    let definitions = evo_core::contract::MODEL_TOOLS
        .into_iter()
        .zip(TOOL_ROUTE_PATHS)
        .zip(schemas)
        .map(|((name, path), schema)| {
            let input_schema = schema.map_err(|_| Error::Internal)?;
            Ok(json!({"name":name,"path":path,"method":"POST","input_schema":input_schema}))
        })
        .collect::<evo_core::Result<Vec<_>>>()?;
    let source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "http_protocol".into(),
        producer_id: "evo-http.typed_routes".into(),
        producer_version: "rsia.http_typed_routes.v1".into(),
        definitions,
    };
    source.validate()?;
    Ok(source)
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    namespace: String,
    actor: String,
    kernel_actor: String,
    role: AuthRole,
    host_class: Option<String>,
    ingress: Option<String>,
}

impl AuthIdentity {
    pub fn new(namespace: &str, actor: &str, role: Role) -> evo_core::Result<Self> {
        let context = Context::new(namespace, actor, role)?;
        Ok(Self {
            namespace: context.namespace().into(),
            actor: context.actor().into(),
            kernel_actor: context.actor().into(),
            role: AuthRole::Core(context.role()),
            host_class: None,
            ingress: None,
        })
    }

    /// Creates an HTTP-layer Observer identity that never maps to an `evo_core::Role`.
    pub fn observer(namespace: &str, actor: &str) -> evo_core::Result<Self> {
        identifier(namespace)?;
        identifier(actor)?;
        Ok(Self {
            namespace: namespace.into(),
            actor: actor.into(),
            kernel_actor: actor.into(),
            role: AuthRole::Observer,
            host_class: None,
            ingress: None,
        })
    }

    pub(crate) fn from_agent_entry(
        namespace: &str,
        actor: &str,
        host_class: String,
        ingress: String,
    ) -> evo_core::Result<Self> {
        let context = Context::new(namespace, actor, Role::Agent)?;
        Ok(Self {
            namespace: context.namespace().into(),
            actor: context.actor().into(),
            kernel_actor: context.actor().into(),
            role: AuthRole::Core(Role::Agent),
            host_class: Some(host_class),
            ingress: Some(ingress),
        })
    }

    /// Creates a Host identity from `rsia.identities.v1` whose kernel `Context`
    /// always maps to `reference-host-gateway` (plan2:AM-42).
    pub(crate) fn from_host_entry(
        namespace: &str,
        actor: &str,
        host_class: String,
    ) -> evo_core::Result<Self> {
        identifier(namespace)?;
        identifier(actor)?;
        let context = Context::new(namespace, GATEWAY_HOST_ACTOR, Role::Host)?;
        Ok(Self {
            namespace: context.namespace().into(),
            actor: actor.into(),
            kernel_actor: context.actor().into(),
            role: AuthRole::Core(Role::Host),
            host_class: Some(host_class),
            ingress: None,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    pub fn kernel_actor(&self) -> &str {
        &self.kernel_actor
    }

    pub fn role(&self) -> AuthRole {
        self.role
    }

    pub fn host_class(&self) -> Option<&str> {
        self.host_class.as_deref()
    }

    pub fn ingress(&self) -> Option<&str> {
        self.ingress.as_deref()
    }

    fn context(&self) -> evo_core::Result<Context> {
        let role = self.role.core_role().ok_or(Error::Forbidden)?;
        Context::new(&self.namespace, &self.kernel_actor, role)
    }
}

#[derive(Clone, Default)]
pub struct AuthRegistry {
    identities: Arc<BTreeMap<String, AuthIdentity>>,
    admin_digest_only: bool,
}

impl std::fmt::Debug for AuthRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRegistry")
            .field("identities_count", &self.identities.len())
            .field("admin_digest_only", &self.admin_digest_only)
            .finish()
    }
}

impl AuthRegistry {
    pub fn from_plaintext(entries: Vec<(String, AuthIdentity)>) -> evo_core::Result<Self> {
        let credentials = entries
            .into_iter()
            .map(|(token, identity)| (AuthCredential::Plaintext(token), identity))
            .collect();
        Self::from_credentials(credentials)
    }

    /// Builds a registry accepting both plaintext tokens and pre-hashed SHA-256
    /// hex digests with the same deduplication and conflict rules (plan2:AM-22).
    pub fn from_credentials(
        entries: Vec<(AuthCredential, AuthIdentity)>,
    ) -> evo_core::Result<Self> {
        let mut identities = BTreeMap::new();
        let mut has_admin = false;
        let mut has_plaintext_admin = false;
        for (credential, identity) in entries {
            if identity.role == AuthRole::Core(Role::Admin) {
                has_admin = true;
                if matches!(credential, AuthCredential::Plaintext(_)) {
                    has_plaintext_admin = true;
                }
            }
            let digest = credential.into_digest()?;
            if identities.insert(digest, identity).is_some() {
                return Err(Error::Conflict("duplicate auth token".into()));
            }
        }
        Ok(Self {
            identities: Arc::new(identities),
            admin_digest_only: has_admin && !has_plaintext_admin,
        })
    }

    pub fn is_configured(&self) -> bool {
        !self.identities.is_empty()
    }

    /// Returns `true` when at least one `Role::Admin` identity is configured
    /// and every `Role::Admin` credential was loaded exclusively as a SHA-256
    /// digest (`RSIA_ADMIN_TOKEN_SHA256`, plan2:D-49, plan2:MT-13).
    #[must_use]
    pub const fn is_admin_digest_only(&self) -> bool {
        self.admin_digest_only
    }

    pub fn management_contexts(&self) -> evo_core::Result<Vec<Context>> {
        let mut contexts = Vec::new();
        let mut management_namespaces = BTreeSet::new();
        let mut configured_namespaces = BTreeSet::new();
        for identity in self.identities.values() {
            configured_namespaces.insert(identity.namespace.as_str());
            if identity.role.is_management() {
                management_namespaces.insert(identity.namespace.as_str());
                contexts.push(identity.context()?);
            }
        }
        // Keep namespace recovery coverage when all management tokens in a
        // configured namespace were removed before restart without adding any
        // submittable identity (plan2:AM-22, plan2:MT-12).
        for namespace in configured_namespaces {
            if !management_namespaces.contains(namespace) {
                contexts.push(Context::new(
                    namespace,
                    "management-recovery-scope",
                    Role::Worker,
                )?);
            }
        }
        Ok(contexts)
    }

    /// Returns `true` when loaded from a multi-identity `rsia.identities.v1`
    /// file (at least one entry carries a `host_class`, plan2:D-59).
    #[must_use]
    pub fn is_multi_identity(&self) -> bool {
        self.identities
            .values()
            .any(|identity| identity.host_class.is_some())
    }

    /// Distinct `(host_class, ingress)` pairs declared on Agent identities
    /// (plan2:D-59, plan2:MT-20).
    #[must_use]
    pub fn agent_host_ingress_pairs(&self) -> BTreeSet<(String, String)> {
        self.identities
            .values()
            .filter(|identity| identity.role == AuthRole::Core(Role::Agent))
            .filter_map(|identity| {
                Some((
                    identity.host_class.as_ref()?.clone(),
                    identity.ingress.as_ref()?.clone(),
                ))
            })
            .collect()
    }

    /// Distinct `host_class` labels declared across all identities in this
    /// registry (plan2:AM-34, plan2:D-51).
    #[must_use]
    pub fn identity_host_classes(&self) -> BTreeSet<String> {
        self.identities
            .values()
            .filter_map(|identity| identity.host_class.clone())
            .collect()
    }

    fn authenticate_identity(
        &self,
        headers: &HeaderMap,
    ) -> std::result::Result<&AuthIdentity, HttpError> {
        if !self.is_configured() {
            return Err(HttpError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_not_configured",
            ));
        }
        reject_identity_headers(headers)?;
        let raw = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| HttpError::new(StatusCode::UNAUTHORIZED, "bearer_token_required"))?;
        let token = raw
            .strip_prefix("Bearer ")
            .filter(|token| !token.is_empty())
            .ok_or_else(|| HttpError::new(StatusCode::UNAUTHORIZED, "bearer_token_required"))?;
        self.identities
            .get(&hash(token.as_bytes()))
            .ok_or_else(|| HttpError::new(StatusCode::UNAUTHORIZED, "invalid_bearer_token"))
    }

    fn authenticate(&self, headers: &HeaderMap) -> std::result::Result<Context, HttpError> {
        let identity = self.authenticate_identity(headers)?;
        identity.context().map_err(HttpError::from)
    }
}

#[derive(Clone)]
pub struct HttpState {
    pub service: HostService,
    pub prepare_config: CompleteHostPrepareConfig,
    pub auth: AuthRegistry,
    pub management: evo_engine::dispatch::ManagementDispatcher,
}

#[derive(Clone)]
struct CachedPrepareEntry {
    active_config: CompleteHostPrepareConfig,
    active_registration: evo_core::HostRegistration,
    certified_expires_at_unix: Option<i64>,
    expired_fallback_config: CompleteHostPrepareConfig,
    expired_fallback_registration: evo_core::HostRegistration,
}

type PrepareConfigMap = BTreeMap<(String, String), CachedPrepareEntry>;

/// Cached per-`(host_class, ingress)` prepare configurations computed once at
/// startup and refreshed only when a new host surface is registered, so the
/// `prepare` hot path never scans the `audit` table (plan2:D-59, plan2:MT-20,
/// plan2:MT-21).
#[derive(Clone, Default)]
pub struct PrepareConfigTable {
    entries: Arc<std::sync::RwLock<PrepareConfigMap>>,
    clock: evo_core::clock::Clock,
}

impl PrepareConfigTable {
    fn infer_registration(config: &CompleteHostPrepareConfig) -> evo_core::HostRegistration {
        if config.host_surface_id == evo_engine::hosts::HTTP_GATEWAY_SURFACE_ID
            || config.host_surface_id == evo_engine::hosts::MCP_GATEWAY_SURFACE_ID
        {
            evo_core::HostRegistration::Unregistered
        } else {
            evo_core::HostRegistration::Registered
        }
    }

    fn registration_for_selected(
        selected: &evo_engine::hosts::SelectedHostSurface,
    ) -> evo_core::HostRegistration {
        match selected {
            evo_engine::hosts::SelectedHostSurface::Registered(_) => {
                evo_core::HostRegistration::Registered
            }
            evo_engine::hosts::SelectedHostSurface::UnregisteredGateway => {
                evo_core::HostRegistration::Unregistered
            }
        }
    }

    /// Builds a validated table from pre-constructed `(host_class, ingress)`
    /// prepare configurations. Every entry must satisfy plan2:D-59/MT-20 invariants
    /// (`ToolOnly`, `{fs_read}`, `model_id = "disabled"`, no `uncertified-` prefix).
    pub fn from_map(
        entries: BTreeMap<(String, String), CompleteHostPrepareConfig>,
    ) -> evo_core::Result<Self> {
        let mut with_reg = BTreeMap::new();
        for ((host_class, ingress), config) in entries {
            if !is_valid_host_class(&host_class)
                || !matches!(ingress.as_str(), "http" | "mcp_bridge")
            {
                return Err(Error::Invalid(
                    "invalid (host_class, ingress) key in prepare config table".into(),
                ));
            }
            evo_engine::hosts::validate_v2_prepare_config(&config)?;
            let reg = Self::infer_registration(&config);
            with_reg.insert(
                (host_class, ingress),
                CachedPrepareEntry {
                    active_config: config.clone(),
                    active_registration: reg,
                    certified_expires_at_unix: None,
                    expired_fallback_config: config,
                    expired_fallback_registration: reg,
                },
            );
        }
        Ok(Self {
            entries: Arc::new(std::sync::RwLock::new(with_reg)),
            clock: evo_core::clock::Clock::process(),
        })
    }

    /// Resolves and caches a [`CompleteHostPrepareConfig`] for every
    /// `(host_class, ingress)` pair from live storage in a single pass
    /// (plan2:D-59, plan2:MT-20, plan2:MT-21).
    pub async fn build_from_store(
        admin: &Context,
        store: &evo_storage::Store,
        base_profile_id: &str,
        pairs: &BTreeSet<(String, String)>,
    ) -> evo_core::Result<Self> {
        let map = Self::compute_entries(admin, store, base_profile_id, pairs).await?;
        for ((host_class, ingress), entry) in &map {
            if !is_valid_host_class(host_class)
                || !matches!(ingress.as_str(), "http" | "mcp_bridge")
            {
                return Err(Error::Invalid(
                    "invalid (host_class, ingress) key in prepare config table".into(),
                ));
            }
            evo_engine::hosts::validate_v2_prepare_config(&entry.active_config)?;
            evo_engine::hosts::validate_v2_prepare_config(&entry.expired_fallback_config)?;
        }
        Ok(Self {
            entries: Arc::new(std::sync::RwLock::new(map)),
            clock: store.clock(),
        })
    }

    /// Recomputes and atomically swaps the cached table after a
    /// `host_surface.register` event (plan2:D-59).
    pub async fn refresh_from_store(
        &self,
        admin: &Context,
        store: &evo_storage::Store,
        base_profile_id: &str,
        pairs: &BTreeSet<(String, String)>,
    ) -> evo_core::Result<()> {
        let map = Self::compute_entries(admin, store, base_profile_id, pairs).await?;
        for entry in map.values() {
            evo_engine::hosts::validate_v2_prepare_config(&entry.active_config)?;
            evo_engine::hosts::validate_v2_prepare_config(&entry.expired_fallback_config)?;
        }
        let mut guard = self.entries.write().expect("prepare config lock poisoned");
        *guard = map;
        Ok(())
    }

    /// Recomputes the cached table, synchronizes delivery surface records, and
    /// updates `/v2/health`'s `delivery_mismatch` cache after a
    /// `host_surface.register` event (plan2:D-59, plan2:MT-10).
    pub async fn refresh_and_sync_delivery_surfaces(
        &self,
        admin: &Context,
        store: &evo_storage::Store,
        base_profile_id: &str,
        pairs: &BTreeSet<(String, String)>,
        health: &HealthControl,
    ) -> evo_core::Result<evo_engine::delivery_surface::DeliverySurfaceSyncOutcome> {
        self.refresh_from_store(admin, store, base_profile_id, pairs)
            .await?;
        let configs: Vec<CompleteHostPrepareConfig> =
            self.entries_snapshot().into_values().collect();
        let sync = evo_engine::delivery_surface::sync_delivery_surfaces_for_configs(
            admin, store, &configs,
        )
        .await?;
        let mismatches = evo_engine::delivery_surface::compute_delivery_mismatches(
            admin,
            store,
            &sync.current_digests,
        )
        .await?;
        health.set_delivery_mismatches(mismatches);
        Ok(sync)
    }

    async fn compute_entries(
        admin: &Context,
        store: &evo_storage::Store,
        base_profile_id: &str,
        pairs: &BTreeSet<(String, String)>,
    ) -> evo_core::Result<PrepareConfigMap> {
        let host_classes: BTreeSet<String> = pairs.iter().map(|(hc, _)| hc.clone()).collect();
        let now = store.now()?;
        let certifications_by_class =
            evo_engine::hosts::collect_certified_surface_ranks_for_classes(
                admin,
                store,
                &host_classes,
                now,
            )
            .await?;
        let resolved = evo_engine::hosts::resolve_host_surfaces_with_expiry_for_classes(
            admin,
            store,
            &host_classes,
            &certifications_by_class,
            now,
        )
        .await?;
        let http_source = typed_route_tool_source()?;
        let mcp_source = evo_mcp::mcp_tool_source()?;
        let mut map = BTreeMap::new();
        for (host_class, ingress) in pairs {
            let resolved_class = resolved
                .get(host_class)
                .ok_or_else(|| Error::Conflict("unresolved host class surface".into()))?;
            let tool_source = match ingress.as_str() {
                "http" => http_source.clone(),
                "mcp_bridge" => mcp_source.clone(),
                _ => {
                    return Err(Error::Invalid(
                        "unsupported ingress for prepare config".into(),
                    ));
                }
            };
            let active_config = evo_engine::hosts::build_host_prepare_config_for_ingress(
                base_profile_id,
                host_class,
                ingress,
                &resolved_class.active,
                tool_source.clone(),
            )?;
            let active_registration = Self::registration_for_selected(&resolved_class.active);
            let expired_fallback_config = evo_engine::hosts::build_host_prepare_config_for_ingress(
                base_profile_id,
                host_class,
                ingress,
                &resolved_class.expired_fallback,
                tool_source,
            )?;
            let expired_fallback_registration =
                Self::registration_for_selected(&resolved_class.expired_fallback);
            map.insert(
                (host_class.clone(), ingress.clone()),
                CachedPrepareEntry {
                    active_config,
                    active_registration,
                    certified_expires_at_unix: resolved_class.certified_expires_at_unix,
                    expired_fallback_config,
                    expired_fallback_registration,
                },
            );
        }
        Ok(map)
    }

    /// Pure in-memory lookup used on the `prepare` hot path (zero DB/audit I/O).
    #[must_use]
    pub fn get(&self, host_class: &str, ingress: &str) -> Option<CompleteHostPrepareConfig> {
        self.get_entry(host_class, ingress).map(|(cfg, _)| cfg)
    }

    /// Pure in-memory lookup returning both the cached config and whether the
    /// selected surface is registered or an unregistered gateway, evaluated
    /// against the table's clock so short-TTL certifications expire in-process
    /// consistently with `prepare` (plan2:ER-12, plan2:D-59, plan2:MT-07).
    #[must_use]
    pub fn get_entry(
        &self,
        host_class: &str,
        ingress: &str,
    ) -> Option<(CompleteHostPrepareConfig, evo_core::HostRegistration)> {
        let now_unix = self.clock.seconds().unwrap_or(i64::MAX);
        self.get_entry_at_unix(host_class, ingress, now_unix)
            .map(|(cfg, reg, _)| (cfg, reg))
    }

    /// Pure in-memory lookup evaluated against `now_unix` so short-TTL host
    /// certifications expire in-process without DB or audit scans on the
    /// `prepare` hot path (plan2:D-59, plan2:MT-07).
    #[must_use]
    pub fn get_entry_at_unix(
        &self,
        host_class: &str,
        ingress: &str,
        now_unix: i64,
    ) -> Option<(
        CompleteHostPrepareConfig,
        evo_core::HostRegistration,
        evo_engine::hosts::HostCertificationStatus,
    )> {
        let guard = self.entries.read().expect("prepare config lock poisoned");
        let entry = guard.get(&(host_class.to_string(), ingress.to_string()))?;
        match entry.certified_expires_at_unix {
            Some(expires_at_unix) if now_unix < expires_at_unix => Some((
                entry.active_config.clone(),
                entry.active_registration,
                evo_engine::hosts::HostCertificationStatus::Certified,
            )),
            Some(_) => Some((
                entry.expired_fallback_config.clone(),
                entry.expired_fallback_registration,
                evo_engine::hosts::HostCertificationStatus::Uncertified,
            )),
            None => Some((
                entry.active_config.clone(),
                entry.active_registration,
                evo_engine::hosts::HostCertificationStatus::Uncertified,
            )),
        }
    }

    /// Number of cached `(host_class, ingress)` configurations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .read()
            .expect("prepare config lock poisoned")
            .len()
    }

    /// Whether the cached table contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a cloned snapshot of all cached configurations evaluated at
    /// `now_unix`, falling back to `expired_fallback_config` once a short-TTL
    /// certification reaches `certified_expires_at_unix` (plan2:D-59,
    /// plan2:MT-07).
    #[must_use]
    pub fn entries_snapshot_at_unix(
        &self,
        now_unix: i64,
    ) -> BTreeMap<(String, String), CompleteHostPrepareConfig> {
        self.entries
            .read()
            .expect("prepare config lock poisoned")
            .iter()
            .map(|(k, entry)| {
                let cfg = match entry.certified_expires_at_unix {
                    Some(expires_at_unix) if now_unix >= expires_at_unix => {
                        &entry.expired_fallback_config
                    }
                    _ => &entry.active_config,
                };
                (k.clone(), cfg.clone())
            })
            .collect()
    }

    /// Returns a cloned snapshot of all cached configurations evaluated against
    /// the table's clock so in-process certification expiry matches `prepare`
    /// (plan2:D-59, plan2:MT-07).
    #[must_use]
    pub fn entries_snapshot(&self) -> BTreeMap<(String, String), CompleteHostPrepareConfig> {
        let now_unix = self.clock.seconds().unwrap_or(i64::MAX);
        self.entries_snapshot_at_unix(now_unix)
    }
}

/// Process-lifetime shutdown signal exposed to `GET /healthz` so loopback
/// probes observe `503 {"error":{"code":"shutting_down"}}` during graceful
/// drain without changing `HttpState`'s public fields (plan2:A0A-08).
#[derive(Debug, Clone, Default)]
pub struct HealthControl {
    shutting_down: Arc<AtomicBool>,
    reachability: Option<ReachabilityState>,
    delivery_mismatches:
        Arc<std::sync::RwLock<Option<Vec<evo_engine::delivery_surface::DeliveryMismatchEntry>>>>,
}

impl HealthControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`HealthControl`] carrying startup-loaded credential
    /// reachability state evaluated live on each `/v2/health` request
    /// (plan2:AM-34, plan2:MT-11, plan2:RV-118).
    #[must_use]
    pub fn with_reachability(reachability: ReachabilityState) -> Self {
        Self {
            shutting_down: Arc::new(AtomicBool::new(false)),
            reachability: Some(reachability),
            delivery_mismatches: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    /// Creates a [`HealthControl`] carrying both startup reachability state and
    /// cached delivery mismatch entries reported to Admin, Evaluator, and
    /// Observer callers on `/v2/health` (plan2:AM-34, plan2:MT-10).
    #[must_use]
    pub fn with_reachability_and_delivery_mismatches(
        reachability: ReachabilityState,
        mismatches: Vec<evo_engine::delivery_surface::DeliveryMismatchEntry>,
    ) -> Self {
        Self {
            shutting_down: Arc::new(AtomicBool::new(false)),
            reachability: Some(reachability),
            delivery_mismatches: Arc::new(std::sync::RwLock::new(Some(mismatches))),
        }
    }

    /// Atomically updates the cached delivery mismatch list served on
    /// `GET /v2/health` (plan2:MT-10).
    pub fn set_delivery_mismatches(
        &self,
        mismatches: Vec<evo_engine::delivery_surface::DeliveryMismatchEntry>,
    ) {
        let mut guard = self
            .delivery_mismatches
            .write()
            .expect("delivery mismatch lock poisoned");
        *guard = Some(mismatches);
    }

    pub(crate) fn delivery_mismatches_for_role(
        &self,
        role: AuthRole,
    ) -> Option<Vec<evo_engine::delivery_surface::DeliveryMismatchEntry>> {
        match role {
            AuthRole::Core(Role::Admin | Role::Evaluator) | AuthRole::Observer => self
                .delivery_mismatches
                .read()
                .expect("delivery mismatch lock poisoned")
                .clone(),
            AuthRole::Core(Role::Agent | Role::Host | Role::Worker) => None,
        }
    }

    pub fn start_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub(crate) fn evaluate_reachability(
        &self,
        identity_host_classes: &BTreeSet<String>,
    ) -> (CredentialReachability, bool) {
        match &self.reachability {
            Some(state) => state.evaluate(identity_host_classes),
            None => (CredentialReachability::Unmeasured, false),
        }
    }
}

/// Expected build and migration identity reported by `GET /v1/health` and
/// `GET /v2/health`, exported so `apps/rsia` can pass it into `evo-bridge`
/// without `evo-bridge` depending on `evo-storage` (plan2:RV-88, plan2:MT-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedHealthIdentity {
    pub version: String,
    pub git_sha: String,
    pub schema_digests: BTreeMap<String, String>,
}

/// Returns the build version, Git SHA, and migration schema digests used by
/// `GET /v1/health` and `GET /v2/health` (plan2:RV-88).
#[must_use]
pub fn expected_health_identity() -> ExpectedHealthIdentity {
    ExpectedHealthIdentity {
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_sha: env!("RSIA_BUILD_GIT_SHA").to_string(),
        schema_digests: evo_storage::schema_digests(),
    }
}

/// Authenticated `GET /v1/health` response payload (plan2:D-78).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HealthResponseV1 {
    pub version: String,
    pub git_sha: String,
    pub schema_digests: BTreeMap<String, String>,
    pub guarantee_tier: String,
    pub capability_level: evo_core::contract::CapabilityLevel,
    pub host_claims: String,
    pub bank_epoch_id: Option<String>,
    pub enabled_capabilities: Vec<String>,
}

/// `GET /v2/health` response payload (plan2:A0A-08, plan2:AM-34, plan2:MT-11):
/// the eight keys of [`HealthResponseV1`] and seven more, every one explicitly
/// serialized (never using `skip_serializing_if`) and strictly deserialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResponseV2 {
    pub version: String,
    pub git_sha: String,
    pub schema_digests: BTreeMap<String, String>,
    pub guarantee_tier: String,
    pub capability_level: evo_core::contract::CapabilityLevel,
    pub host_claims: String,
    pub bank_epoch_id: Option<String>,
    pub enabled_capabilities: Vec<String>,
    pub caller: Option<HealthCaller>,
    pub credential_isolation: String,
    pub self_approval_prevented: bool,
    pub credential_reachability: CredentialReachability,
    pub eval_arm_sha256: Option<String>,
    pub memory_banks: Option<Vec<Value>>,
    pub delivery_mismatch: Option<Vec<evo_engine::delivery_surface::DeliveryMismatchEntry>>,
}

/// The authenticated caller as `GET /v2/health` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCaller {
    pub actor: String,
    pub role: AuthRole,
    pub host_class: Option<String>,
    pub ingress: Option<String>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshDbWriteFault {
    ErrorBefore,
    ErrorAfter,
    PanicBefore,
    PanicAfter,
}

#[cfg(test)]
type RefreshStepHook = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

#[derive(Clone)]
struct HostSurfaceDeliverySync {
    http: HttpState,
    health: HealthControl,
    prepare_configs: Option<PrepareConfigTable>,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    inject_fault: Arc<std::sync::Mutex<Option<RefreshDbWriteFault>>>,
    #[cfg(test)]
    before_lock_hook: Arc<std::sync::Mutex<Option<RefreshStepHook>>>,
    #[cfg(test)]
    after_read_config_hook: Arc<std::sync::Mutex<Option<RefreshStepHook>>>,
}

impl HostSurfaceDeliverySync {
    fn new(
        http: HttpState,
        health: HealthControl,
        prepare_configs: Option<PrepareConfigTable>,
    ) -> Self {
        Self {
            http,
            health,
            prepare_configs,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            inject_fault: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            before_lock_hook: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            after_read_config_hook: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(test)]
    fn with_failure_hook(
        http: HttpState,
        health: HealthControl,
        prepare_configs: Option<PrepareConfigTable>,
        inject_fault: Arc<std::sync::Mutex<Option<RefreshDbWriteFault>>>,
    ) -> Self {
        Self {
            http,
            health,
            prepare_configs,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            inject_fault,
            before_lock_hook: Arc::new(std::sync::Mutex::new(None)),
            after_read_config_hook: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(test)]
    fn set_before_lock_hook<F, Fut>(&self, hook: F)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let wrapped: RefreshStepHook = Arc::new(move |job_id| Box::pin(hook(job_id)));
        *self
            .before_lock_hook
            .lock()
            .expect("before lock refresh hook lock poisoned") = Some(wrapped);
    }

    #[cfg(test)]
    fn set_after_read_config_hook<F, Fut>(&self, hook: F)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let wrapped: RefreshStepHook = Arc::new(move |job_id| Box::pin(hook(job_id)));
        *self
            .after_read_config_hook
            .lock()
            .expect("after read config refresh hook lock poisoned") = Some(wrapped);
    }

    #[cfg(test)]
    async fn run_test_hook(slot: &Arc<std::sync::Mutex<Option<RefreshStepHook>>>, job_id: &str) {
        let hook = slot
            .lock()
            .expect("refresh test hook lock poisoned")
            .clone();
        if let Some(hook) = hook {
            hook(job_id.to_owned()).await;
        }
    }

    #[cfg(test)]
    fn maybe_inject_fault_before_db_write(&self) -> evo_core::Result<()> {
        let fault = {
            let mut guard = self
                .inject_fault
                .lock()
                .expect("refresh fault hook lock poisoned");
            match *guard {
                Some(f @ (RefreshDbWriteFault::ErrorBefore | RefreshDbWriteFault::PanicBefore)) => {
                    *guard = None;
                    Some(f)
                }
                _ => None,
            }
        };
        match fault {
            Some(RefreshDbWriteFault::ErrorBefore) => Err(Error::Conflict(
                "injected refresh failure BeforeDbWrite".into(),
            )),
            Some(RefreshDbWriteFault::PanicBefore) => {
                panic!("injected refresh panic BeforeDbWrite")
            }
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    fn maybe_inject_fault_after_db_write(&self) -> evo_core::Result<()> {
        let fault = {
            let mut guard = self
                .inject_fault
                .lock()
                .expect("refresh fault hook lock poisoned");
            match *guard {
                Some(f @ (RefreshDbWriteFault::ErrorAfter | RefreshDbWriteFault::PanicAfter)) => {
                    *guard = None;
                    Some(f)
                }
                _ => None,
            }
        };
        match fault {
            Some(RefreshDbWriteFault::ErrorAfter) => Err(Error::Conflict(
                "injected refresh failure AfterDbWrite".into(),
            )),
            Some(RefreshDbWriteFault::PanicAfter) => {
                panic!("injected refresh panic AfterDbWrite")
            }
            _ => Ok(()),
        }
    }

    /// Serializes prepare-table refresh, delivery-surface persistence,
    /// `/v2/health` mismatch computation, live-digest gate update, and health
    /// state update under a single `tokio::sync::Mutex` when an in-process
    /// `host_surface.register` job commits in `Succeeded` state (plan2:D-59,
    /// plan2:MT-10). Marks the live gate unavailable immediately upon entering
    /// the mutex and re-opens it only after the entire refresh succeeds, so any
    /// mid-refresh error or panic leaves ticket issuance closed.
    async fn refresh_after_register(&self, caller: &Context, job_id: &str) {
        if caller.role() != Role::Admin {
            return;
        }
        #[cfg(test)]
        Self::run_test_hook(&self.before_lock_hook, job_id).await;

        let _refresh_guard = self.refresh_lock.lock().await;
        self.http
            .management
            .mark_live_delivery_digests_unavailable();

        let result: evo_core::Result<()> = async {
            let configs = if let Some(table) = &self.prepare_configs {
                let pairs = self.http.auth.agent_host_ingress_pairs();
                table
                    .refresh_from_store(
                        caller,
                        self.http.service.store(),
                        &self.http.prepare_config.profile_id,
                        &pairs,
                    )
                    .await?;
                table
                    .entries_snapshot()
                    .into_values()
                    .collect::<Vec<CompleteHostPrepareConfig>>()
            } else {
                vec![self.http.prepare_config.clone()]
            };
            #[cfg(test)]
            Self::run_test_hook(&self.after_read_config_hook, job_id).await;
            #[cfg(test)]
            self.maybe_inject_fault_before_db_write()?;
            let sync = evo_engine::delivery_surface::sync_delivery_surfaces_for_configs(
                caller,
                self.http.service.store(),
                &configs,
            )
            .await?;
            #[cfg(test)]
            self.maybe_inject_fault_after_db_write()?;
            let mismatches = evo_engine::delivery_surface::compute_delivery_mismatches(
                caller,
                self.http.service.store(),
                &sync.current_digests,
            )
            .await?;
            self.http
                .management
                .set_live_delivery_digests(sync.current_digests);
            self.health.set_delivery_mismatches(mismatches);
            Ok(())
        }
        .await;
        if let Err(error) = result {
            self.http
                .management
                .mark_live_delivery_digests_unavailable();
            eprintln!("delivery_surface_sync_error job_id={job_id} error={error}");
        }
    }
}

#[derive(Clone)]
struct AppState {
    http: HttpState,
    health: HealthControl,
}

#[derive(Clone)]
struct ToolRouteContext {
    typed_routes_match: bool,
    http_tool_source: Option<evo_core::contract::ToolSourceV1>,
    mcp_tool_source: Option<evo_core::contract::ToolSourceV1>,
    prepare_configs: Option<PrepareConfigTable>,
}

impl FromRef<AppState> for HttpState {
    fn from_ref(state: &AppState) -> Self {
        state.http.clone()
    }
}

impl FromRef<AppState> for HealthControl {
    fn from_ref(state: &AppState) -> Self {
        state.health.clone()
    }
}

pub fn router(state: HttpState) -> Router {
    router_with_health(state, HealthControl::default())
}

pub fn router_with_health(state: HttpState, health: HealthControl) -> Router {
    router_with_health_and_prepare_configs(state, health, None)
}

/// Builds the HTTP router with optional multi-identity cached per-`(host_class,
/// ingress)` prepare configurations (plan2:D-59, plan2:MT-20, plan2:MT-21).
pub fn router_with_health_and_prepare_configs(
    state: HttpState,
    health: HealthControl,
    prepare_configs: Option<PrepareConfigTable>,
) -> Router {
    let host_surface_sync =
        HostSurfaceDeliverySync::new(state.clone(), health.clone(), prepare_configs.clone());
    build_router_with_sync(state, health, prepare_configs, host_surface_sync)
}

fn build_router_with_sync(
    state: HttpState,
    health: HealthControl,
    prepare_configs: Option<PrepareConfigTable>,
    host_surface_sync: HostSurfaceDeliverySync,
) -> Router {
    // The typed routes and this state's configuration are fixed once the
    // server is built, so their complete sources are compared once here.
    let http_tool_source = typed_route_tool_source().ok();
    let mcp_tool_source = evo_mcp::mcp_tool_source().ok();
    let typed_routes_match = http_tool_source
        .as_ref()
        .is_some_and(|source| *source == state.prepare_config.system_snapshot.tool_source);
    let tool_ctx = Arc::new(ToolRouteContext {
        typed_routes_match,
        http_tool_source,
        mcp_tool_source,
        prepare_configs,
    });
    let router = Router::new();
    let router = register_health_routes(router);
    let router = register_health_v2_routes(router);
    let router = register_tool_routes(router, tool_ctx);
    let router = register_host_routes(router);
    let router = register_host_memory_routes(router);
    let router = register_management_routes(router);
    // Apply the 64 KiB body cap only to matched routes so unknown paths still
    // answer 404 before body limits; register the 2 MiB memory ingest route
    // after the shared limit and normalize every 413 to normative JSON
    // `{"error":{"code":"payload_too_large"}}` (`plan2:A0A-08`, `plan2:A1-15`).
    let router = router.route_layer(RequestBodyLimitLayer::new(MAX_HTTP_BODY_BYTES));
    let router = register_memory_ingest_routes(router);
    let router = router.layer(middleware::from_fn(normalize_payload_too_large));
    state
        .management
        .set_on_host_surface_registered(move |ctx, job_id| {
            let sync = host_surface_sync.clone();
            async move {
                sync.refresh_after_register(&ctx, &job_id).await;
            }
        });
    router.with_state(AppState {
        http: state,
        health,
    })
}

fn register_health_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/healthz", get(healthz))
        .route("/v1/health", get(v1_health))
}

fn register_health_v2_routes(router: Router<AppState>) -> Router<AppState> {
    router.route("/v2/health", get(v2_health))
}

fn register_tool_routes(
    router: Router<AppState>,
    tool_ctx: Arc<ToolRouteContext>,
) -> Router<AppState> {
    router
        .route(
            TOOL_ROUTE_PATHS[0],
            post(
                move |state: State<HttpState>, headers: HeaderMap, body: Bytes| {
                    let tool_ctx = Arc::clone(&tool_ctx);
                    prepare(state, headers, body, tool_ctx)
                },
            ),
        )
        .route(TOOL_ROUTE_PATHS[1], post(feedback))
        .route(TOOL_ROUTE_PATHS[2], post(propose))
        .route(TOOL_ROUTE_PATHS[3], post(inspect))
}

fn register_host_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/v1/host/trace", post(record_trace))
        .route("/v1/host/snapshot", post(read_snapshot))
        .route("/v1/host/application", post(record_application))
}

/// Host memory route group; no route yet.
fn register_host_memory_routes(router: Router<AppState>) -> Router<AppState> {
    router
}

fn register_management_routes(router: Router<AppState>) -> Router<AppState> {
    router
        // The registered synchronous read-only review view lives on the
        // dispatch plane at its concat-derived route (plan §6.1.2 L734,
        // §6.5 L863). This explicit static segment takes precedence over the
        // `/v1/manage/{operation}` wildcard below (axum/matchit static-over-
        // param priority), so control.review never reaches the async job
        // dispatcher and never creates a job, private input, audit or call.
        .route(evo_core::management_registry::REVIEW_ROUTE, post(review))
        .route("/v1/manage/{operation}", post(management))
        .route("/v1/manage/jobs/{job_id}", get(management_status))
        .route("/v1/manage/jobs/{job_id}/cancel", post(management_cancel))
}

/// Trace ingest route group, outside the shared 64 KiB route-level body limit (plan2:A1-15).
fn register_memory_ingest_routes(router: Router<AppState>) -> Router<AppState> {
    router.route(
        "/v1/host/memory/ingest_trace",
        post(memory_ingest::ingest_trace).layer(DefaultBodyLimit::max(MAX_INGEST_BODY_BYTES)),
    )
}

async fn normalize_payload_too_large(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return HttpError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large").into_response();
    }
    response
}

fn reject_identity_headers(headers: &HeaderMap) -> std::result::Result<(), HttpError> {
    for forbidden in IDENTITY_HEADERS {
        if headers.contains_key(forbidden) {
            return Err(HttpError::new(
                StatusCode::FORBIDDEN,
                "identity_headers_forbidden",
            ));
        }
    }
    Ok(())
}

fn is_loopback_peer(peer: Option<ConnectInfo<SocketAddr>>) -> bool {
    let Some(ConnectInfo(addr)) = peer else {
        return false;
    };
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn require_empty_body(headers: &HeaderMap, body: &Bytes) -> std::result::Result<(), HttpError> {
    if !body.is_empty() {
        return Err(HttpError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ));
    }
    if let Some(raw_len) = headers.get("content-length") {
        let parsed = raw_len
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if parsed != Some(0) {
            return Err(HttpError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
            ));
        }
    }
    Ok(())
}

/// Unauthenticated loopback-only zero-side-effect health probe (plan2:A0A-08).
/// Fails closed with `403 forbidden` whenever `ConnectInfo<SocketAddr>` is
/// missing or non-loopback; never trusts proxy forwarding or `Host` headers.
async fn healthz(
    State(health): State<HealthControl>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().copied();
    if !is_loopback_peer(peer) {
        return Err(HttpError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    reject_identity_headers(&headers)?;
    require_empty_body(&headers, &body)?;
    if health.is_shutting_down() {
        return Err(HttpError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "shutting_down",
        ));
    }
    Ok(Json(json!({"status": "ok"})))
}

/// Authenticated zero-side-effect metadata health endpoint (plan2:A0A-08).
async fn v1_health(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<HealthResponseV1>, HttpError> {
    let caller = health_caller(&state, &headers, &body)?;
    Ok(Json(health_v1(&state, caller.namespace()).await?))
}

async fn v2_health(
    State(state): State<HttpState>,
    State(health): State<HealthControl>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<HealthResponseV2>, HttpError> {
    let caller = health_caller(&state, &headers, &body)?;
    let v1 = health_v1(&state, caller.namespace()).await?;
    let identity_host_classes = state.auth.identity_host_classes();
    let (credential_reachability, _item2_ok) = health.evaluate_reachability(&identity_host_classes);
    let self_approval_prevented = state.management.current_approval_presence()
        == evo_engine::host_certification::ApprovalPresence::Enforced;
    Ok(Json(HealthResponseV2 {
        version: v1.version,
        git_sha: v1.git_sha,
        schema_digests: v1.schema_digests,
        guarantee_tier: v1.guarantee_tier,
        capability_level: v1.capability_level,
        host_claims: v1.host_claims,
        bank_epoch_id: v1.bank_epoch_id,
        enabled_capabilities: v1.enabled_capabilities,
        caller: Some(HealthCaller {
            actor: caller.actor().to_string(),
            role: caller.role(),
            host_class: caller.host_class().map(str::to_owned),
            ingress: caller.ingress().map(str::to_owned),
        }),
        credential_isolation: "attribution_only".to_string(),
        self_approval_prevented,
        credential_reachability,
        eval_arm_sha256: None,
        memory_banks: None,
        delivery_mismatch: health.delivery_mismatches_for_role(caller.role()),
    }))
}

/// The `health.read` gate shared by both health routes (plan2:A0A-08).
fn health_caller<'a>(
    state: &'a HttpState,
    headers: &HeaderMap,
    body: &Bytes,
) -> std::result::Result<&'a AuthIdentity, HttpError> {
    let caller = state.auth.authenticate_identity(headers)?;
    if !caller.role().can_read_health() {
        return Err(HttpError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    require_empty_body(headers, body)?;
    Ok(caller)
}

async fn health_v1(
    state: &HttpState,
    namespace: &str,
) -> std::result::Result<HealthResponseV1, HttpError> {
    let mut capabilities = BTreeSet::from([
        "host_surface_v3".to_string(),
        "management_dispatch".to_string(),
        "v1_tools".to_string(),
    ]);
    if state.prepare_config.evolution_enabled {
        capabilities.insert("evolution".to_string());
    }
    if state
        .service
        .store()
        .probe_compose_enabled_readonly(namespace)
        .await?
    {
        capabilities.insert("probe_compose".to_string());
    }

    let identity = expected_health_identity();
    Ok(HealthResponseV1 {
        version: identity.version,
        git_sha: identity.git_sha,
        schema_digests: identity.schema_digests,
        guarantee_tier: GUARANTEE_TIER.to_string(),
        capability_level: state.prepare_config.capability_level,
        host_claims: HOST_CLAIMS.to_string(),
        bank_epoch_id: None,
        enabled_capabilities: capabilities.into_iter().collect(),
    })
}

async fn prepare(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
    tool_ctx: Arc<ToolRouteContext>,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller_identity = state.auth.authenticate_identity(&headers)?;
    let caller = caller_identity.context()?;
    let request: Prepare = strict_typed(&body, "invalid_prepare_payload")?;

    if let Some(table) = &tool_ctx.prepare_configs {
        caller.require(&[Role::Agent])?;
        if caller.namespace() != state.service.trusted_namespace() {
            return Err(Error::Forbidden.into());
        }
        request.validate()?;
        let (Some(host_class), Some(ingress)) =
            (caller_identity.host_class(), caller_identity.ingress())
        else {
            return Err(Error::Conflict(
                "missing host_class or ingress on multi-identity caller".into(),
            )
            .into());
        };
        let now_unix = state.service.store().now()?;
        let (config, host_registration, host_certification) = table
            .get_entry_at_unix(host_class, ingress, now_unix)
            .ok_or_else(|| {
                Error::Conflict("missing prepare config for caller host_class and ingress".into())
            })?;
        evo_engine::hosts::validate_v2_prepare_config(&config)?;
        let (expected_source, run_ingress) = match ingress {
            "http" => (
                tool_ctx.http_tool_source.as_ref(),
                evo_core::ServiceRunIngress::Http,
            ),
            "mcp_bridge" => (
                tool_ctx.mcp_tool_source.as_ref(),
                evo_core::ServiceRunIngress::McpBridge,
            ),
            _ => {
                return Err(Error::Conflict(
                    "complete source differs from actual ingress routes".into(),
                )
                .into());
            }
        };
        if expected_source != Some(&config.system_snapshot.tool_source) {
            return Err(Error::Conflict(
                "complete source differs from actual ingress routes".into(),
            )
            .into());
        }
        let result = state
            .service
            .prepare_complete_with_meta_and_certification(
                &caller,
                request,
                &config,
                evo_engine::service::ServiceRunMeta {
                    host_class: Some(host_class.to_string()),
                    ingress: Some(run_ingress),
                    host_registration: Some(host_registration),
                    session_id: None,
                    host_model: None,
                    eval_arm_sha256: None,
                },
                host_certification,
            )
            .await
            .map_err(|error| prepare_error_to_http(error, PrepareProtocolVersion::V1))?;
        return to_json(result);
    }

    if !tool_ctx.typed_routes_match {
        // The service is never reached; refuse with its caller/request/config
        // priority before reporting the differing actual route source.
        caller.require(&[Role::Agent])?;
        if caller.namespace() != state.service.trusted_namespace() {
            return Err(Error::Forbidden.into());
        }
        request.validate()?;
        state.prepare_config.validate()?;
        return Err(Error::Conflict(
            "HTTP complete source differs from actual typed routes".into(),
        )
        .into());
    }
    let result = if let Some(host_class) = caller_identity.host_class() {
        let run_ingress = match caller_identity.ingress() {
            Some("http") => Some(evo_core::ServiceRunIngress::Http),
            Some("mcp_bridge") => Some(evo_core::ServiceRunIngress::McpBridge),
            _ => None,
        };
        state
            .service
            .prepare_complete_with_meta(
                &caller,
                request,
                &state.prepare_config,
                evo_engine::service::ServiceRunMeta {
                    host_class: Some(host_class.to_string()),
                    ingress: run_ingress,
                    host_registration: Some(PrepareConfigTable::infer_registration(
                        &state.prepare_config,
                    )),
                    session_id: None,
                    host_model: None,
                    eval_arm_sha256: None,
                },
            )
            .await
            .map_err(|error| prepare_error_to_http(error, PrepareProtocolVersion::V1))?
    } else {
        state
            .service
            .prepare_complete(&caller, request, &state.prepare_config)
            .await
            .map_err(|error| prepare_error_to_http(error, PrepareProtocolVersion::V1))?
    };
    to_json(result)
}

async fn feedback(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller = state.auth.authenticate(&headers)?;
    let request: Feedback = strict_typed(&body, "invalid_feedback_payload")?;
    to_json(state.service.feedback(&caller, request).await?)
}

async fn propose(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller = state.auth.authenticate(&headers)?;
    let request: Proposal = strict_typed(&body, "invalid_proposal_payload")?;
    to_json(state.service.propose(&caller, request).await?)
}

async fn inspect(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller_identity = state.auth.authenticate_identity(&headers)?;
    let caller = caller_identity.context()?;
    let request: Inspect = strict_typed(&body, "invalid_inspect_payload")?;
    let host_class = (caller.role() == Role::Host)
        .then(|| caller_identity.host_class())
        .flatten();
    Ok(Json(
        state
            .service
            .inspect_with_host_class(&caller, request, host_class)
            .await?,
    ))
}

async fn review(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<ReviewResponse>, HttpError> {
    let caller = state.auth.authenticate(&headers)?;
    state
        .service
        .authorize_review(&caller)
        .map_err(|_| HttpError::new(StatusCode::NOT_FOUND, "review_unavailable"))?;
    let value = parse_unique_value(&body, "invalid_review_payload")?;
    reject_body_identity(&value)?;
    let request: ReviewRequest = serde_json::from_value(value)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid_review_payload"))?;
    let response = state
        .service
        .review(&caller, request)
        .await
        .map_err(|error| match error {
            Error::Forbidden | Error::NotFound => {
                HttpError::new(StatusCode::NOT_FOUND, "review_unavailable")
            }
            Error::Invalid(_) => HttpError::new(StatusCode::BAD_REQUEST, "invalid_review_payload"),
            _ => HttpError::new(StatusCode::INTERNAL_SERVER_ERROR, "review_internal_error"),
        })?;
    Ok(Json(response))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostApplicationInput {
    pub run_id: String,
    pub actual_request_material: AppliedRequestMaterial,
    pub environment_digest: String,
    pub host_surface_digest: String,
    pub host_capabilities_digest: String,
    #[serde(default)]
    pub offered: Vec<String>,
    #[serde(default)]
    pub attached: Vec<String>,
    #[serde(default)]
    pub used: Vec<String>,
    pub execution_receipt_id: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSnapshotInput {
    run_id: String,
}

async fn read_snapshot(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller_identity = state.auth.authenticate_identity(&headers)?;
    let caller = caller_identity.context()?;
    let input: HostSnapshotInput = strict_typed(&body, "invalid_snapshot_payload")?;
    caller.require(&[Role::Host])?;
    identifier(&input.run_id)?;
    if let Some(host_class) = caller_identity.host_class() {
        let scope = state.service.run_host_scope(&caller, &input.run_id).await?;
        if scope.host_class.as_deref() != Some(host_class) {
            return Err(Error::NotFound.into());
        }
    }
    to_json(
        state
            .service
            .read_run_snapshot(&caller, &input.run_id)
            .await?,
    )
}

async fn record_trace(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller_identity = state.auth.authenticate_identity(&headers)?;
    let caller = caller_identity.context()?;
    let authority: StoredTraceAuthority = strict_typed(&body, "invalid_trace_payload")?;
    let attribution = caller_identity
        .host_class()
        .map(|host_class| evo_core::HostAttribution {
            actor_host: caller_identity.actor().to_string(),
            actor_host_class: host_class.to_string(),
            source_ingress: Some(evo_core::ServiceRunIngress::Http),
        });
    state
        .service
        .record_trace_with_attribution(&caller, &authority, attribution.as_ref())
        .await
        .map_err(|error| match error {
            Error::Invalid(ref msg) if msg.starts_with("record.body:") => HttpError {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_input",
                details: Some(json!({"field": "record.body"})),
            },
            other => HttpError::from(other),
        })?;
    Ok(Json(json!({"id":authority.record.id,"stored":true})))
}

async fn record_application(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller_identity = state.auth.authenticate_identity(&headers)?;
    let caller = caller_identity.context()?;
    let input: HostApplicationInput = strict_typed(&body, "invalid_application_payload")?;
    caller.require(&[Role::Host])?;
    identifier(&input.run_id)?;
    let attribution = if let Some(host_class) = caller_identity.host_class() {
        let scope = state.service.run_host_scope(&caller, &input.run_id).await?;
        if scope.host_class.as_deref() != Some(host_class) {
            return Err(Error::NotFound.into());
        }
        Some(evo_core::HostAttribution {
            actor_host: caller_identity.actor().to_string(),
            actor_host_class: host_class.to_string(),
            source_ingress: scope.ingress,
        })
    } else {
        None
    };
    let result = state
        .service
        .record_application_with_attribution(
            &caller,
            &input.run_id,
            TrustedHostExecutionEvidence {
                actual_request_material: input.actual_request_material,
                environment_digest: input.environment_digest,
                host_surface_digest: input.host_surface_digest,
                host_capabilities_digest: input.host_capabilities_digest,
                offered: input.offered,
                attached: input.attached,
                used: input.used,
                execution_receipt_id: input.execution_receipt_id,
                truncated: input.truncated,
            },
            attribution.as_ref(),
        )
        .await?;
    to_json(result)
}

async fn management(
    State(state): State<HttpState>,
    Path(operation): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let identity = state.auth.authenticate_identity(&headers)?;
    if let Some(entry) = evo_core::management_registry::lookup(&operation)
        && entry.plane == evo_core::management_registry::Plane::Dispatch
        && entry.execution == evo_core::management_registry::ExecutionKind::SyncReadonlyView
        && entry.role == evo_core::management_registry::RoleRequirement::ViewReader
    {
        return management_view(&state, identity, entry.name, body).await;
    }
    let caller = identity.context()?;
    authorize_management_operation(&caller, &operation)?;
    let body = parse_unique_value(&body, "invalid_management_payload")?;
    reject_body_identity(&body)?;
    let outcome = state.management.execute(&caller, &operation, body).await;
    management_response(&operation, outcome)
}

/// Enforces the catalog-declared role for every Dispatch-plane management
/// operation before JSON body parsing or wiring lookup (`plan2:AM-27`,
/// `plan2:H1-02`). Non-Dispatch planes and unknown names fall through so their
/// existing `management_operation_plane_mismatch` /
/// `unknown_management_operation` order is preserved.
fn authorize_management_operation(
    caller: &Context,
    operation: &str,
) -> std::result::Result<(), HttpError> {
    let Some(entry) = evo_core::management_registry::lookup(operation) else {
        return Ok(());
    };
    if entry.plane != evo_core::management_registry::Plane::Dispatch {
        return Ok(());
    }
    use evo_core::management_registry::RoleRequirement;
    match entry.role {
        RoleRequirement::Admin
        | RoleRequirement::AdminNotExecutorOrGrader
        | RoleRequirement::AdminWithApprovalSubjectSeparation
        | RoleRequirement::TrustedGatewayAdmin => caller.require(&[Role::Admin])?,
        RoleRequirement::Evaluator => caller.require(&[Role::Evaluator])?,
        RoleRequirement::HostOrAdmin => caller.require(&[Role::Host, Role::Admin])?,
        RoleRequirement::ViewReader => caller.require(&[Role::Admin, Role::Evaluator])?,
        RoleRequirement::JobOwner => {}
        RoleRequirement::FixedFormalHost
        | RoleRequirement::FixedFormalEvaluator
        | RoleRequirement::OperatingSystemOperator
        | RoleRequirement::HealthReader
        | RoleRequirement::FormalPeer => return Err(Error::Forbidden.into()),
    }
    Ok(())
}

async fn management_view(
    state: &HttpState,
    identity: &AuthIdentity,
    operation: &str,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    // Role check runs before wiring lookup, the 16 KiB view body-size limit,
    // and JSON parsing so Agent, Host, and Worker receive 403 forbidden on
    // payloads within the outer 64 KiB HTTP limit (plan2:AM-27, plan2:H1-02).
    // The outer 64 KiB RequestBodyLimitLayer and body read run before role
    // checking, matching every other route on this server.
    if !identity.role().can_read_views() {
        return Err(HttpError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !is_view_wired(operation) {
        return Err(HttpError::new(
            StatusCode::BAD_REQUEST,
            "management_operation_not_wired",
        ));
    }
    if body.len() > VIEW_REQUEST_MAX_BYTES {
        return Err(HttpError::new(
            StatusCode::BAD_REQUEST,
            "view_bound_exceeded",
        ));
    }
    let value = parse_unique_value(&body, "invalid_input")?;
    reject_body_identity(&value)?;
    let view_ctx = ViewContext::new(identity.namespace())?;
    let response = state
        .management
        .execute_view(&view_ctx, operation, &value, body.len())
        .await
        .map_err(view_error)?;
    Ok(Json(response))
}

fn view_error(error: Error) -> HttpError {
    match error {
        Error::Invalid(message) if message == "view_bound_exceeded" => {
            HttpError::new(StatusCode::BAD_REQUEST, "view_bound_exceeded")
        }
        Error::Invalid(message) if message == "invalid_cursor" => {
            HttpError::new(StatusCode::BAD_REQUEST, "invalid_cursor")
        }
        Error::Invalid(message) if message == "management_operation_not_wired" => {
            HttpError::new(StatusCode::BAD_REQUEST, "management_operation_not_wired")
        }
        Error::Invalid(_) => HttpError::new(StatusCode::BAD_REQUEST, "invalid_input"),
        other => other.into(),
    }
}

/// The answer to what `execute` returned for `operation`.
fn management_response(
    operation: &str,
    outcome: std::result::Result<ManagementOutcome, CommandError>,
) -> std::result::Result<Json<Value>, HttpError> {
    let outcome = outcome.map_err(|error| match command_refusal(operation, error) {
        Ok(refusal) => refusal.into(),
        Err(Error::Invalid(message)) if message == "unknown_management_operation" => {
            HttpError::new(StatusCode::BAD_REQUEST, "unknown_management_operation")
        }
        Err(Error::Invalid(message)) if message == "management_operation_plane_mismatch" => {
            HttpError::new(
                StatusCode::BAD_REQUEST,
                "management_operation_plane_mismatch",
            )
        }
        Err(Error::Invalid(message)) if message == "management_operation_not_wired" => {
            HttpError::new(StatusCode::BAD_REQUEST, "management_operation_not_wired")
        }
        Err(Error::Conflict(code))
            if operation == "memory.records.archive" && code == "bank_archived" =>
        {
            HttpError::new(StatusCode::CONFLICT, "bank_archived")
        }
        Err(Error::Invalid(message))
            if operation == "service.register" && message == "credential_kind_forbidden" =>
        {
            HttpError::new(StatusCode::BAD_REQUEST, "credential_kind_forbidden")
        }
        Err(Error::Conflict(message))
            if operation == "host_surface.register"
                && matches!(
                    message.as_str(),
                    evo_engine::host_certification::HOST_SURFACE_REJECTED
                        | evo_engine::host_certification::HOST_CERTIFICATION_INVALID
                ) =>
        {
            let code = if message == evo_engine::host_certification::HOST_SURFACE_REJECTED {
                evo_engine::host_certification::HOST_SURFACE_REJECTED
            } else {
                evo_engine::host_certification::HOST_CERTIFICATION_INVALID
            };
            HttpError::new(StatusCode::CONFLICT, code)
        }
        Err(error) => error.into(),
    })?;
    match outcome {
        ManagementOutcome::Job(view) => to_json(view),
        ManagementOutcome::Command(result) => Ok(Json(result)),
    }
}

async fn management_status(
    State(state): State<HttpState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    _body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller = state.auth.authenticate(&headers)?;
    let view = state.management.status_view(&caller, &job_id).await?;
    if view.operation == "host_surface.register"
        && view.state == evo_engine::dispatch::ManagementJobState::Succeeded
    {
        state.management.wait_for_host_surface_sync(&view.id).await;
    }
    to_json(view)
}

async fn management_cancel(
    State(state): State<HttpState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, HttpError> {
    let caller = state.auth.authenticate(&headers)?;
    let value = parse_unique_value(&body, "invalid_management_cancel_payload")?;
    reject_body_identity(&value)?;
    if value != json!({}) {
        return Err(HttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_management_cancel_payload",
        ));
    }
    state.management.cancel(&caller, &job_id).await?;
    to_json(state.management.status_view(&caller, &job_id).await?)
}

fn reject_body_identity(body: &Value) -> std::result::Result<(), HttpError> {
    for key in ["actor", "role", "namespace"] {
        if body.get(key).is_some() {
            return Err(HttpError::new(
                StatusCode::FORBIDDEN,
                "body_identity_forbidden",
            ));
        }
    }
    Ok(())
}

fn strict_typed<T>(body: &[u8], code: &'static str) -> std::result::Result<T, HttpError>
where
    T: DeserializeOwned,
{
    let value = parse_unique_value(body, code)?;
    reject_body_identity(&value)?;
    serde_json::from_slice(body).map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, code))
}

pub(crate) fn parse_unique_value(
    body: &[u8],
    code: &'static str,
) -> std::result::Result<Value, HttpError> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = UniqueValue::deserialize(&mut deserializer)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, code))?;
    deserializer
        .end()
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, code))?;
    Ok(value.0)
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

struct UniqueValueVisitor;

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueValue)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.into())))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = BTreeSet::new();
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key: {key}"
                )));
            }
            let value = object.next_value::<UniqueValue>()?;
            values.insert(key, value.0);
        }
        Ok(UniqueValue(Value::Object(values)))
    }
}

fn to_json<T: Serialize>(value: T) -> std::result::Result<Json<Value>, HttpError> {
    serde_json::to_value(value)
        .map(Json)
        .map_err(|_| HttpError::from(Error::Internal))
}

/// Prepare request protocol version used to keep v1 `409 conflict` frozen
/// while exposing `409 delivery_environment_mismatch` for v2 prepare
/// (plan2:MT-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareProtocolVersion {
    V1,
    V2,
}

/// Returns `(status, error_code)` for a prepare error under `version`
/// (plan2:MT-10).
#[must_use]
pub fn prepare_error_status_and_code(
    error: Error,
    version: PrepareProtocolVersion,
) -> (StatusCode, &'static str) {
    let mapped = prepare_error_to_http(error, version);
    (mapped.status, mapped.code)
}

pub(crate) fn prepare_error_to_http(error: Error, version: PrepareProtocolVersion) -> HttpError {
    match (version, &error) {
        (PrepareProtocolVersion::V1, Error::Conflict(message))
            if message == evo_engine::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE =>
        {
            HttpError::new(StatusCode::CONFLICT, "conflict")
        }
        (PrepareProtocolVersion::V2, Error::Conflict(message))
            if message == evo_engine::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE =>
        {
            HttpError::new(
                StatusCode::CONFLICT,
                evo_engine::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE,
            )
        }
        _ => HttpError::from(error),
    }
}

#[derive(Debug)]
pub(crate) struct HttpError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) details: Option<Value>,
}

impl HttpError {
    pub(crate) fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            details: None,
        }
    }
}

impl From<Error> for HttpError {
    fn from(error: Error) -> Self {
        match error {
            Error::Invalid(_) => Self::new(StatusCode::BAD_REQUEST, "invalid_input"),
            Error::Forbidden => Self::new(StatusCode::FORBIDDEN, "forbidden"),
            Error::NotFound => Self::new(StatusCode::NOT_FOUND, "not_found"),
            Error::Conflict(message) => {
                match evo_core::error_codes::classify_conflict_message(&message) {
                    evo_core::error_codes::ConflictClassification::Conflict(code) => {
                        Self::new(StatusCode::CONFLICT, code)
                    }
                    evo_core::error_codes::ConflictClassification::Gone(code) => {
                        Self::new(StatusCode::GONE, code)
                    }
                }
            }
            Error::Capacity(details) => Self {
                status: StatusCode::CONFLICT,
                code: "conflict",
                details: Some(json!(details)),
            },
            Error::Budget => Self::new(StatusCode::TOO_MANY_REQUESTS, "budget_unavailable"),
            Error::Cancelled => Self::new(StatusCode::CONFLICT, "cancelled"),
            Error::ClockRegressed => Self::new(StatusCode::CONFLICT, "clock_regressed"),
            Error::OccurrenceTimeColumnInvalid => {
                Self::new(StatusCode::CONFLICT, "occurrence_time_column_invalid")
            }
            Error::Internal => Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }
}

impl From<CommandRefusal> for HttpError {
    fn from(refusal: CommandRefusal) -> Self {
        Self {
            status: StatusCode::from_u16(refusal.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code: refusal.code,
            details: refusal.details.map(Value::Object),
        }
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut body = json!({"error":{"code":self.code}});
        if let Some(details) = self.details {
            body["error"]["details"] = details;
        }
        (self.status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod delivery_refresh_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_hashes_tokens_and_rejects_short_secrets() {
        let identity = AuthIdentity::new("n", "a", Role::Agent).unwrap();
        assert!(AuthRegistry::from_plaintext(vec![("short".into(), identity.clone())]).is_err());
        let token = "0123456789abcdef";
        let digest = hash(token.as_bytes());
        let registry = AuthRegistry::from_plaintext(vec![(token.into(), identity)]).unwrap();
        assert!(registry.is_configured());
        assert!(!registry.identities.contains_key(token));
        let rendered = format!("{registry:?}");
        assert!(!rendered.contains(token));
        assert!(!rendered.contains(&digest));
        assert!(rendered.contains("identities_count: 1"));
    }

    #[test]
    fn body_cannot_mint_admin() {
        assert!(reject_body_identity(&json!({"actor":"root","role":"admin"})).is_err());
        assert!(reject_body_identity(&json!({"goal":"x"})).is_ok());
    }
    #[tokio::test]
    async fn clock_regression_is_a_409_with_only_its_public_code() {
        let response = HttpError::from(Error::ClockRegressed).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            json!({"error":{"code":"clock_regressed"}})
        );
    }
    #[tokio::test]
    async fn capacity_conflict_keeps_http_409_and_typed_details() {
        let detail = evo_core::capacity::CapacityConflict {
            item: evo_core::capacity::CapacityItem::Skill,
            used: 1000,
            limit: 1000,
            delta: 1,
        };
        let response = HttpError::from(Error::Capacity(detail.clone())).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error":{"code":"conflict","details":detail}})
        );
        let old = HttpError::from(Error::Conflict("private conflict".into())).into_response();
        assert_eq!(old.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(old.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error":{"code":"conflict"}})
        );
    }

    async fn answered(response: impl IntoResponse) -> (u16, Value) {
        let response = response.into_response();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn command(
        outcome: std::result::Result<ManagementOutcome, CommandError>,
    ) -> (u16, Value) {
        match management_response("budget.root.amend", outcome) {
            Ok(body) => answered(body).await,
            Err(error) => answered(error).await,
        }
    }

    #[tokio::test]
    async fn a_command_answers_with_its_result_or_its_code() {
        let result = json!({"replayed": false, "stopped": true});
        assert_eq!(
            command(Ok(ManagementOutcome::Command(result.clone()))).await,
            (200, result)
        );
        for (error, status, code) in [
            (
                CommandError::refusal("invalid_budget_amend_payload"),
                400,
                "invalid_budget_amend_payload",
            ),
            (
                CommandError::refusal("root_budget_stopped"),
                409,
                "root_budget_stopped",
            ),
            (
                Error::Conflict("request_key_payload_mismatch".into()).into(),
                409,
                "request_key_payload_mismatch",
            ),
            (
                Error::Conflict("private text".into()).into(),
                409,
                "conflict",
            ),
            (
                Error::Invalid("private text".into()).into(),
                400,
                "invalid_input",
            ),
            (Error::NotFound.into(), 404, "not_found"),
            (Error::Forbidden.into(), 403, "forbidden"),
            (CommandError::refusal("private_text"), 500, "internal_error"),
        ] {
            assert_eq!(
                command(Err(error)).await,
                (status, json!({"error": {"code": code}}))
            );
        }
        let detailed = CommandError::detailed("invalid_input", [("field", json!("reason"))]);
        assert_eq!(
            command(Err(detailed)).await,
            (
                400,
                json!({"error": {"code": "invalid_input", "details": {"field": "reason"}}})
            )
        );
    }

    /// The statuses no command in the table has yet.
    #[tokio::test]
    async fn a_refusal_keeps_its_status() {
        for (status, code) in [(404, "not_found"), (503, "write_deadline_exceeded")] {
            let refusal = CommandRefusal {
                status,
                code,
                details: None,
            };
            assert_eq!(
                answered(HttpError::from(refusal)).await,
                (status, json!({"error": {"code": code}}))
            );
        }
    }

    #[tokio::test]
    async fn http_error_preserves_registered_409_and_410_domain_codes() {
        for (code, expected_status) in [
            ("epoch_mismatch", 409u16),
            ("memory_lineage_conflict", 409),
            ("bank_archived", 409),
            ("ingest_payload_mismatch", 409),
            ("extraction_disabled", 409),
            ("session_scope_unavailable", 409),
            ("run_archived", 410),
            ("recall_receipt_expired", 410),
        ] {
            assert_eq!(
                answered(HttpError::from(Error::Conflict(code.into()))).await,
                (expected_status, json!({"error": {"code": code}}))
            );
        }
        assert_eq!(
            answered(memory_ingest::ingest_error_to_http(
                evo_engine::memory_ingest::IngestError::BudgetExceeded
            ))
            .await,
            (
                503,
                json!({"error": {"code": "extraction_budget_exceeded"}})
            )
        );
        assert_eq!(
            answered(memory_ingest::ingest_error_to_http(
                evo_engine::memory_ingest::IngestError::Refused(
                    evo_storage::memory::error::MemoryRefusal {
                        code: "run_archived",
                        details: None,
                    }
                )
            ))
            .await,
            (410, json!({"error": {"code": "run_archived"}}))
        );
    }
}
