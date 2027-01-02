//! In-process HTTP mock server conforming to the checked-in HTTP route schemas
//! and error-code registry (plan2:D-64, plan2:D-78, plan2:D-107, plan2:AM-34).
//!
//! Lives strictly under `tests/` so it is never linked into production binaries.

use crate::support::schema_check::{
    ErrorCodeRegistry, SchemaStore, jcs_canonical, migration_schema_digests, repo_root, sha256_hex,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use evo_core::capacity::{CapacityConflict, CapacityItem};
use evo_core::contract::CapabilityLevel;
use evo_core::evidence::{
    EvidenceMember, ExecutionAttestation, Purpose, TaskOrigin, verify_evidence_member_content_v3,
};
use evo_core::optimization::OptimizationTrace;
use evo_core::{
    ArtifactKind, Candidate, CandidateState, Feedback, FeedbackRecord, Inspect, Prepare, Prepared,
    Proposal, Run, Validate, fingerprint, hash, identifier, now, text,
};
use serde::de::{DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_INGEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const IDENTITY_HEADERS: [&str; 3] = ["x-role", "x-namespace", "x-actor"];
const GUARANTEE_TIER: &str = "default_local_single_tenant";
const HOST_CLAIMS: &str = "none (reference_host_structural_only)";
const IMPROVER_VERSION: &str = "unavailable";
const BASELINE_SOURCE: &str = "trusted_host_snapshot";
const MOCK_GIT_SHA: &str = "0000000000000000000000000000000000000000";

#[derive(Debug, Clone)]
pub struct MockIdentity {
    pub token: String,
    pub namespace: String,
    pub actor: String,
    pub role: String,
    pub host_class: Option<String>,
    pub ingress: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MockBank {
    pub bank_id: String,
    pub repo_id: String,
    pub bank_label: String,
    pub bank_epoch_id: String,
    pub state: String,
    pub allow_host_scope_promotion: bool,
}

/// Synchronization latch allowing tests to hold admitted `prepare` requests
/// in flight so `CapacityItem::InflightPrepare` saturation is deterministic.
#[derive(Debug)]
pub struct PrepareHold {
    entered: AtomicUsize,
    target: usize,
    all_entered: Notify,
    release: Notify,
    released: AtomicBool,
}

impl PrepareHold {
    pub fn new(target: usize) -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicUsize::new(0),
            target,
            all_entered: Notify::new(),
            release: Notify::new(),
            released: AtomicBool::new(false),
        })
    }

    pub fn new_disarmed(target: usize) -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicUsize::new(0),
            target,
            all_entered: Notify::new(),
            release: Notify::new(),
            released: AtomicBool::new(true),
        })
    }

    pub fn arm(&self) {
        self.entered.store(0, Ordering::SeqCst);
        self.released.store(false, Ordering::SeqCst);
    }

    pub async fn wait_all_entered(&self) {
        loop {
            let notified = self.all_entered.notified();
            if self.entered.load(Ordering::SeqCst) >= self.target {
                return;
            }
            notified.await;
        }
    }

    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    async fn wait_release(&self) {
        if self.released.load(Ordering::SeqCst) {
            return;
        }
        let prev = self.entered.fetch_add(1, Ordering::SeqCst);
        if prev + 1 >= self.target {
            self.all_entered.notify_waiters();
        }
        loop {
            let notified = self.release.notified();
            if self.released.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MockFaults {
    pub delivery_mismatch_v2: bool,
    pub promotion_disabled: bool,
    pub shutting_down: bool,
    /// Optional latch that holds admitted `prepare` handlers in flight until
    /// released, used to test `CapacityItem::InflightPrepare` deterministically.
    pub prepare_hold: Option<Arc<PrepareHold>>,
    /// Deliberately emits an invalid schema-backed 200 body on `GET /v1/health`
    /// to verify the mock server's pre-emit schema guard intercepts it.
    pub emit_invalid_ok_response: bool,
    /// Deliberately emits an unregistered error code on `GET /healthz` to
    /// verify the mock server's pre-emit error-registry guard intercepts it.
    pub emit_invalid_error_response: bool,
}

#[derive(Debug, Clone)]
pub struct MockConfig {
    pub namespace: String,
    pub identities: Vec<MockIdentity>,
    pub version: String,
    pub git_sha: String,
    pub schema_digests: BTreeMap<String, String>,
    pub allowed_capabilities: BTreeSet<String>,
    pub banks: Option<Vec<MockBank>>,
    pub faults: MockFaults,
}

fn default_allowed_capabilities() -> BTreeSet<String> {
    ["fs_read".to_string()].into_iter().collect()
}

impl MockConfig {
    /// Matches single-identity `rsia serve` startup behavior for dual-run parity.
    pub fn single_identity_parity(
        namespace: &str,
        agent_actor: &str,
        agent_token: &str,
        host_token: &str,
        admin_token: &str,
        evaluator_actor: &str,
        evaluator_token: &str,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            identities: vec![
                MockIdentity {
                    token: agent_token.into(),
                    namespace: namespace.into(),
                    actor: agent_actor.into(),
                    role: "agent".into(),
                    host_class: None,
                    ingress: None,
                },
                MockIdentity {
                    token: host_token.into(),
                    namespace: namespace.into(),
                    actor: "reference-host-gateway".into(),
                    role: "host".into(),
                    host_class: None,
                    ingress: None,
                },
                MockIdentity {
                    token: admin_token.into(),
                    namespace: namespace.into(),
                    actor: "service-admin".into(),
                    role: "admin".into(),
                    host_class: None,
                    ingress: None,
                },
                MockIdentity {
                    token: evaluator_token.into(),
                    namespace: namespace.into(),
                    actor: evaluator_actor.into(),
                    role: "evaluator".into(),
                    host_class: None,
                    ingress: None,
                },
            ],
            version: env!("CARGO_PKG_VERSION").into(),
            git_sha: MOCK_GIT_SHA.into(),
            schema_digests: migration_schema_digests(),
            allowed_capabilities: default_allowed_capabilities(),
            banks: None,
            faults: MockFaults::default(),
        }
    }

    pub fn unconfigured() -> Self {
        Self {
            namespace: "default".into(),
            identities: Vec::new(),
            version: env!("CARGO_PKG_VERSION").into(),
            git_sha: MOCK_GIT_SHA.into(),
            schema_digests: migration_schema_digests(),
            allowed_capabilities: default_allowed_capabilities(),
            banks: None,
            faults: MockFaults::default(),
        }
    }

    /// Multi-identity configuration exposing `caller.ingress = "mcp_bridge"` and an active bank.
    pub fn multi_identity_bridge(
        namespace: &str,
        agent_token: &str,
        host_token: &str,
        admin_token: &str,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            identities: vec![
                MockIdentity {
                    token: agent_token.into(),
                    namespace: namespace.into(),
                    actor: "claude-code-agent".into(),
                    role: "agent".into(),
                    host_class: Some("claude-code".into()),
                    ingress: Some("mcp_bridge".into()),
                },
                MockIdentity {
                    token: host_token.into(),
                    namespace: namespace.into(),
                    actor: "claude-code-host".into(),
                    role: "host".into(),
                    host_class: Some("claude-code".into()),
                    ingress: Some("http".into()),
                },
                MockIdentity {
                    token: admin_token.into(),
                    namespace: namespace.into(),
                    actor: "service-admin".into(),
                    role: "admin".into(),
                    host_class: None,
                    ingress: None,
                },
            ],
            version: env!("CARGO_PKG_VERSION").into(),
            git_sha: MOCK_GIT_SHA.into(),
            schema_digests: migration_schema_digests(),
            allowed_capabilities: default_allowed_capabilities(),
            banks: Some(vec![MockBank {
                bank_id: "bank_11111111111111111111111111111111".into(),
                repo_id: "repo-demo".into(),
                bank_label: "default".into(),
                bank_epoch_id: "bep_22222222222222222222222222222222".into(),
                state: "active".into(),
                allow_host_scope_promotion: true,
            }]),
            faults: MockFaults::default(),
        }
    }
}

#[derive(Default)]
struct MockStore {
    next_seq: u64,
    prepare_v1_by_key: BTreeMap<(String, String), (String, Prepared)>,
    prepare_v2_by_key: BTreeMap<(String, String), (String, Value)>,
    feedback_by_key: BTreeMap<(String, String), (String, FeedbackRecord)>,
    proposal_by_key: BTreeMap<(String, String), (String, Candidate)>,
    runs: BTreeMap<String, (String, Value)>,
    feedbacks: BTreeMap<String, (String, FeedbackRecord)>,
    candidates: BTreeMap<String, (String, Candidate)>,
    host_traces: BTreeMap<String, (String, StoredTraceAuthorityWire)>,
    ingests: BTreeMap<(String, String, String), (String, Value)>,
    snapshots: BTreeMap<(String, String, String), (String, Value)>,
    snapshots_by_id: BTreeMap<String, (String, String, u64)>,
    promotions: BTreeMap<(String, String, String), (String, Value)>,
    records: BTreeMap<String, (String, String, String)>,
}

impl MockStore {
    fn next_id(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    fn skill_count(&self) -> u64 {
        self.candidates
            .values()
            .filter(|(_, cand)| cand.proposal.kind == ArtifactKind::Skill)
            .count() as u64
    }
}

struct InflightPrepareGuard {
    counter: Arc<AtomicU64>,
}

impl Drop for InflightPrepareGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

type MockResult<T> = Result<T, Box<Response>>;

#[derive(Clone)]
struct MockAppState {
    config: Arc<MockConfig>,
    tokens: Arc<BTreeMap<String, MockIdentity>>,
    schemas: Arc<SchemaStore>,
    errors: Arc<ErrorCodeRegistry>,
    store: Arc<Mutex<MockStore>>,
    inflight_prepare: Arc<AtomicU64>,
}

impl MockAppState {
    fn authenticate(&self, route: &str, headers: &HeaderMap) -> MockResult<MockIdentity> {
        if self.tokens.is_empty() {
            return Err(Box::new(self.err_response(
                route,
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_not_configured",
                None,
            )));
        }
        self.reject_identity_headers(route, headers)?;
        let raw = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Box::new(self.err_response(
                    route,
                    StatusCode::UNAUTHORIZED,
                    "bearer_token_required",
                    None,
                ))
            })?;
        let token = raw
            .strip_prefix("Bearer ")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Box::new(self.err_response(
                    route,
                    StatusCode::UNAUTHORIZED,
                    "bearer_token_required",
                    None,
                ))
            })?;
        let digest = hash(token.as_bytes());
        let identity = self.tokens.get(&digest).cloned().ok_or_else(|| {
            Box::new(self.err_response(
                route,
                StatusCode::UNAUTHORIZED,
                "invalid_bearer_token",
                None,
            ))
        })?;
        if identity.namespace != self.config.namespace {
            return Err(Box::new(self.err_response(
                route,
                StatusCode::FORBIDDEN,
                "forbidden",
                None,
            )));
        }
        Ok(identity)
    }

    fn reject_identity_headers(&self, route: &str, headers: &HeaderMap) -> MockResult<()> {
        for forbidden in IDENTITY_HEADERS {
            if headers.contains_key(forbidden) {
                return Err(Box::new(self.err_response(
                    route,
                    StatusCode::FORBIDDEN,
                    "identity_headers_forbidden",
                    None,
                )));
            }
        }
        Ok(())
    }

    fn require_empty_body(&self, route: &str, headers: &HeaderMap, body: &Bytes) -> MockResult<()> {
        if !body.is_empty() {
            return Err(Box::new(self.err_response(
                route,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                None,
            )));
        }
        if let Some(raw_len) = headers.get("content-length") {
            let parsed = raw_len
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            if parsed != Some(0) {
                return Err(Box::new(self.err_response(
                    route,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    None,
                )));
            }
        }
        Ok(())
    }

    fn check_body_size(&self, route: &str, body: &Bytes, max: usize) -> MockResult<()> {
        if body.len() > max {
            return Err(Box::new(self.err_response(
                route,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                None,
            )));
        }
        Ok(())
    }

    fn parse_closed_body(
        &self,
        route: &str,
        body: &[u8],
        invalid_payload_code: &'static str,
    ) -> MockResult<Value> {
        let value = parse_unique_value(body).map_err(|()| {
            Box::new(self.err_response(route, StatusCode::BAD_REQUEST, invalid_payload_code, None))
        })?;
        for key in ["actor", "role", "namespace"] {
            if value.get(key).is_some() {
                return Err(Box::new(self.err_response(
                    route,
                    StatusCode::FORBIDDEN,
                    "body_identity_forbidden",
                    None,
                )));
            }
        }
        Ok(value)
    }

    fn strict_typed<T: DeserializeOwned>(
        &self,
        route: &str,
        body: &[u8],
        invalid_payload_code: &'static str,
    ) -> MockResult<T> {
        let _ = self.parse_closed_body(route, body, invalid_payload_code)?;
        serde_json::from_slice(body).map_err(|_| {
            Box::new(self.err_response(route, StatusCode::BAD_REQUEST, invalid_payload_code, None))
        })
    }

    /// Validates every error body against `error-body.schema.json` and
    /// `governance/error-codes.toml` before emitting it on the wire.
    fn err_response(
        &self,
        route: &str,
        status: StatusCode,
        code: &str,
        details: Option<Value>,
    ) -> Response {
        let mut body = json!({"error": {"code": code}});
        if let Some(d) = details {
            body["error"]["details"] = d;
        }
        self.errors
            .validate_error(route, status.as_u16(), &body, &self.schemas)
            .unwrap_or_else(|e| {
                panic!("mock_serve contract violation emitting error on {route}: {e}; body={body}")
            });
        (status, Json(body)).into_response()
    }

    fn capacity_err_response(&self, route: &str, conflict: CapacityConflict) -> Response {
        self.err_response(
            route,
            StatusCode::CONFLICT,
            "conflict",
            Some(serde_json::to_value(&conflict).expect("serialize CapacityConflict")),
        )
    }

    fn begin_inflight_prepare(&self, route: &str) -> MockResult<InflightPrepareGuard> {
        loop {
            let current = self.inflight_prepare.load(Ordering::Acquire);
            if let Err(evo_core::Error::Capacity(conflict)) =
                CapacityItem::InflightPrepare.admit(current, 1)
            {
                return Err(Box::new(self.capacity_err_response(route, conflict)));
            }
            if self
                .inflight_prepare
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(InflightPrepareGuard {
                    counter: Arc::clone(&self.inflight_prepare),
                });
            }
        }
    }

    /// Validates every schema-backed 200 response before emitting it on the wire.
    fn ok_schema_response(&self, route: &str, schema_file: &str, body: Value) -> Response {
        self.schemas
            .validate(schema_file, &body)
            .unwrap_or_else(|e| {
                panic!(
                    "mock_serve contract violation emitting {schema_file} on {route}: {e}; body={body}"
                )
            });
        (StatusCode::OK, Json(body)).into_response()
    }
}

/// Single-source router builder that records every mounted `(METHOD, path)`
/// tuple at the exact call site where the route is added to the `Router`, so
/// `RunningMock::mounted_routes()` and the mounted handlers can never drift.
struct MockRouterBuilder {
    router: Router<MockAppState>,
    mounted: Vec<(String, String)>,
}

impl MockRouterBuilder {
    fn new() -> Self {
        Self {
            router: Router::new(),
            mounted: Vec::new(),
        }
    }

    fn get<H, T>(mut self, path: &'static str, handler: H) -> Self
    where
        H: axum::handler::Handler<T, MockAppState>,
        T: 'static,
    {
        self.mounted.push(("GET".into(), path.into()));
        self.router = self.router.route(path, get(handler));
        self
    }

    fn post<H, T>(mut self, path: &'static str, handler: H) -> Self
    where
        H: axum::handler::Handler<T, MockAppState>,
        T: 'static,
    {
        self.mounted.push(("POST".into(), path.into()));
        self.router = self.router.route(path, post(handler));
        self
    }

    fn finish(self, state: MockAppState) -> (Router, Vec<(String, String)>) {
        // Raise Axum's default 2 MiB extractor cap so the per-route
        // `check_body_size` guard enforces the normative 64 KiB and 2 MiB
        // JSON `413 payload_too_large` contracts directly.
        (
            self.router
                .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
                .with_state(state),
            self.mounted,
        )
    }
}

pub struct RunningMock {
    pub base_url: String,
    mounted: Vec<(String, String)>,
    store: Arc<Mutex<MockStore>>,
    task: JoinHandle<()>,
}

impl Drop for RunningMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningMock {
    pub fn mounted_routes(&self) -> Vec<(String, String)> {
        self.mounted.clone()
    }

    #[allow(dead_code)]
    pub fn has_ingest(&self, bank_id: &str, bank_epoch_id: &str, ingest_id: &str) -> bool {
        let store = self.store.lock().expect("mock store lock");
        store
            .ingests
            .contains_key(&(bank_id.into(), bank_epoch_id.into(), ingest_id.into()))
    }

    #[allow(dead_code)]
    pub fn has_promotion(&self, bank_id: &str, bank_epoch_id: &str, intent_id: &str) -> bool {
        let store = self.store.lock().expect("mock store lock");
        store
            .promotions
            .contains_key(&(bank_id.into(), bank_epoch_id.into(), intent_id.into()))
    }

    #[allow(dead_code)]
    pub fn get_host_trace_json(&self, record_id: &str) -> Option<Value> {
        let store = self.store.lock().expect("mock store lock");
        store
            .host_traces
            .get(record_id)
            .map(|(_, auth)| serde_json::to_value(auth).expect("serialize mock trace"))
    }

    /// Transitions a stored candidate's state for testing parent-candidate
    /// status rejections (`Rejected` / `Retired` / `Revoked`) that have no
    /// baseline HTTP state-transition route.
    pub fn set_candidate_state(&self, candidate_id: &str, new_state: CandidateState) {
        let mut store = self.store.lock().expect("mock store lock");
        let (_, cand) = store
            .candidates
            .get_mut(candidate_id)
            .unwrap_or_else(|| panic!("unknown candidate id in mock store: {candidate_id}"));
        cand.state = new_state;
    }

    /// Pre-seeds synthetic service runs in the mock store so high-bound
    /// capacity parity tests (`MAX_RUNS = 10,000`) start one below the limit
    /// instead of issuing thousands of sequential HTTP requests (plan2:A1-13).
    pub fn seed_runs(&self, actor: &str, count: usize) {
        let mut store = self.store.lock().expect("mock store lock");
        for i in 0..count {
            let run_id = format!("seed-cap-run-{i:05}");
            let run = Run {
                id: run_id.clone(),
                owner: actor.into(),
                goal: "seeded capacity run".into(),
                snapshot_id: format!("run-snapshot-v3-{run_id}"),
                improver_version: IMPROVER_VERSION.into(),
                capabilities: Vec::new(),
                status: "prepared".into(),
                source: BASELINE_SOURCE.into(),
                created_at: 1,
                host_class: None,
                ingress: None,
                host_registration: None,
                session_id: None,
                host_model: None,
                eval_arm_sha256: None,
            };
            let run_val = serde_json::to_value(&run).unwrap();
            let prev = store.runs.insert(run_id.clone(), (actor.into(), run_val));
            assert!(prev.is_none(), "duplicate seeded mock run id {run_id}");
        }
    }

    pub async fn spawn(config: MockConfig) -> Self {
        let mut tokens = BTreeMap::new();
        for id in &config.identities {
            tokens.insert(hash(id.token.as_bytes()), id.clone());
        }
        let store = Arc::new(Mutex::new(MockStore::default()));
        let state = MockAppState {
            config: Arc::new(config),
            tokens: Arc::new(tokens),
            schemas: Arc::new(SchemaStore::load_default()),
            errors: Arc::new(ErrorCodeRegistry::load_default()),
            store: Arc::clone(&store),
            inflight_prepare: Arc::new(AtomicU64::new(0)),
        };

        let (app, mounted) = MockRouterBuilder::new()
            .get("/healthz", healthz)
            .get("/v1/health", v1_health)
            .get("/v2/health", v2_health)
            .post("/v1/tools/prepare", prepare)
            .post("/v1/tools/feedback", feedback)
            .post("/v1/tools/propose", propose)
            .post("/v1/tools/inspect", inspect)
            .post("/v1/host/trace", host_trace)
            .post("/v1/host/memory/ingest_trace", memory_ingest_trace)
            .post("/v1/host/memory/snapshot", memory_snapshot)
            .post("/v1/host/memory/snapshot/renew", memory_snapshot_renew)
            .post("/v1/host/memory/promote_scope", memory_promote_scope)
            .get("/v1/host/memory/promotion", memory_promotion)
            .finish(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock_serve loopback");
        let addr = listener.local_addr().expect("mock_serve local_addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            mounted,
            store,
            task,
        }
    }
}

async fn healthz(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "GET /healthz";
    if let Err(resp) = state.reject_identity_headers(route, &headers) {
        return *resp;
    }
    if let Err(resp) = state.require_empty_body(route, &headers, &body) {
        return *resp;
    }
    if state.config.faults.emit_invalid_error_response {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "unregistered_mock_self_test_code",
            None,
        );
    }
    if state.config.faults.shutting_down {
        return state.err_response(
            route,
            StatusCode::SERVICE_UNAVAILABLE,
            "shutting_down",
            None,
        );
    }
    (StatusCode::OK, Json(json!({"status": "ok"}))).into_response()
}

fn health_v1_json(state: &MockAppState) -> Value {
    json!({
        "version": state.config.version,
        "git_sha": state.config.git_sha,
        "schema_digests": state.config.schema_digests,
        "guarantee_tier": GUARANTEE_TIER,
        "capability_level": CapabilityLevel::ToolOnly,
        "host_claims": HOST_CLAIMS,
        "bank_epoch_id": Value::Null,
        "enabled_capabilities": [
            "evolution",
            "host_surface_v3",
            "management_dispatch",
            "v1_tools"
        ]
    })
}

async fn v1_health(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "GET /v1/health";
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    if !matches!(
        caller.role.as_str(),
        "agent" | "host" | "admin" | "evaluator" | "observer"
    ) {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if let Err(resp) = state.require_empty_body(route, &headers, &body) {
        return *resp;
    }
    let body = if state.config.faults.emit_invalid_ok_response {
        json!({"bogus_unregistered_field": true})
    } else {
        health_v1_json(&state)
    };
    state.ok_schema_response(route, "v1-health.response.schema.json", body)
}

async fn v2_health(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "GET /v2/health";
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    if !matches!(
        caller.role.as_str(),
        "agent" | "host" | "admin" | "evaluator" | "observer"
    ) {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if let Err(resp) = state.require_empty_body(route, &headers, &body) {
        return *resp;
    }
    let memory_banks = match (&state.config.banks, caller.role.as_str()) {
        (Some(banks), "agent" | "host") => {
            let items: Vec<Value> = banks
                .iter()
                .map(|b| {
                    json!({
                        "bank_id": b.bank_id,
                        "repo_id": b.repo_id,
                        "bank_label": b.bank_label,
                        "bank_epoch_id": b.bank_epoch_id,
                        "state": b.state,
                    })
                })
                .collect();
            Value::Array(items)
        }
        _ => Value::Null,
    };
    let mut obj = health_v1_json(&state);
    let map = obj.as_object_mut().expect("v1 health object");
    map.insert(
        "caller".into(),
        json!({
            "actor": caller.actor,
            "role": caller.role,
            "host_class": caller.host_class,
            "ingress": caller.ingress,
        }),
    );
    map.insert("credential_isolation".into(), json!("attribution_only"));
    map.insert("self_approval_prevented".into(), json!(false));
    map.insert(
        "credential_reachability".into(),
        json!({"status": "unmeasured"}),
    );
    map.insert("eval_arm_sha256".into(), Value::Null);
    let delivery_mismatch = match caller.role.as_str() {
        "admin" | "evaluator" | "observer" => Value::Array(Vec::new()),
        _ => Value::Null,
    };
    map.insert("memory_banks".into(), memory_banks);
    map.insert("delivery_mismatch".into(), delivery_mismatch);
    state.ok_schema_response(route, "v2-health.response.schema.json", obj)
}

fn has_duplicates(values: &[String]) -> bool {
    let unique: BTreeSet<&String> = values.iter().collect();
    unique.len() != values.len()
}

fn unix_now_secs() -> i64 {
    now().expect("system clock in seconds")
}

async fn prepare(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "POST /v1/tools/prepare";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let raw_val = match state.parse_closed_body(route, &body, "invalid_prepare_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    if let Some(proto_val) = raw_val.get("protocol_version") {
        if proto_val.as_u64() == Some(2) && proto_val.is_u64() {
            return prepare_v2(&state, route, &caller, &raw_val).await;
        }
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "unsupported_protocol_version",
            None,
        );
    }

    let request: Prepare = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => {
            return state.err_response(
                route,
                StatusCode::BAD_REQUEST,
                "invalid_prepare_payload",
                None,
            );
        }
    };
    if caller.role != "agent" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if request.validate().is_err() {
        return state.err_response(route, StatusCode::BAD_REQUEST, "invalid_input", None);
    }
    if has_duplicates(&request.capabilities) {
        return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
    }
    if !request
        .capabilities
        .iter()
        .all(|cap| state.config.allowed_capabilities.contains(cap))
    {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    let _inflight = match state.begin_inflight_prepare(route) {
        Ok(guard) => guard,
        Err(resp) => return *resp,
    };
    if let Some(hold) = &state.config.faults.prepare_hold {
        hold.wait_release().await;
    }

    let payload_digest =
        sha256_hex(jcs_canonical(&serde_json::to_value(&request).unwrap()).as_bytes());
    let mut store = state.store.lock().expect("mock store lock");
    let key = (caller.actor.clone(), request.request_key.clone());
    if let Some((existing_digest, existing_prepared)) = store.prepare_v1_by_key.get(&key) {
        if existing_digest != &payload_digest {
            return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
        }
        return (
            StatusCode::OK,
            Json(serde_json::to_value(existing_prepared).unwrap()),
        )
            .into_response();
    }
    if let Err(evo_core::Error::Capacity(conflict)) =
        CapacityItem::Run.admit(store.runs.len() as u64, 1)
    {
        return state.capacity_err_response(route, conflict);
    }
    if let Err(evo_core::Error::Capacity(conflict)) =
        CapacityItem::Skill.admit(store.skill_count(), 1)
    {
        return state.capacity_err_response(route, conflict);
    }

    let seq = store.next_id();
    let run_id = format!("run-mock-{seq}");
    let snapshot_id = format!("run-snapshot-v3-{run_id}");
    let run = Run {
        id: run_id.clone(),
        owner: caller.actor.clone(),
        goal: request.goal,
        snapshot_id,
        improver_version: IMPROVER_VERSION.into(),
        capabilities: request.capabilities,
        status: "prepared".into(),
        source: BASELINE_SOURCE.into(),
        created_at: unix_now_secs(),
        host_class: None,
        ingress: None,
        host_registration: None,
        session_id: None,
        host_model: None,
        eval_arm_sha256: None,
    };
    let mut limitations = vec![
        "model_transport_disabled".into(),
        "no_active_release_zero_skill_baseline".into(),
        "tool_only_cannot_claim_attached_or_used".into(),
    ];
    if caller.host_class.is_some() {
        limitations.push("uncertified_host".into());
    }
    let prepared = Prepared {
        run: run.clone(),
        skills: Vec::new(),
        limitations,
    };
    let run_val = serde_json::to_value(&run).unwrap();
    store.runs.insert(run_id, (caller.actor, run_val));
    store
        .prepare_v1_by_key
        .insert(key, (payload_digest, prepared.clone()));
    (
        StatusCode::OK,
        Json(serde_json::to_value(&prepared).unwrap()),
    )
        .into_response()
}

async fn prepare_v2(
    state: &MockAppState,
    route: &str,
    caller: &MockIdentity,
    raw_val: &Value,
) -> Response {
    if caller.role != "agent" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    // Check reserved scope prefixes explicitly so the dedicated 400 code fires first.
    if let Some(scopes) = raw_val
        .get("memory")
        .and_then(|m| m.get("scope_chain"))
        .and_then(Value::as_array)
    {
        for scope in scopes {
            if let Some(s) = scope.as_str()
                && (s.starts_with("sess:") || s == "@session")
            {
                return state.err_response(
                    route,
                    StatusCode::BAD_REQUEST,
                    "reserved_scope_prefix",
                    None,
                );
            }
        }
    }
    if state
        .schemas
        .validate("prepare-v2.request.schema.json", raw_val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_prepare_payload",
            None,
        );
    }
    if state.config.faults.delivery_mismatch_v2 {
        return state.err_response(
            route,
            StatusCode::CONFLICT,
            "delivery_environment_mismatch",
            None,
        );
    }

    let req_key = raw_val["request_key"].as_str().unwrap().to_string();
    let goal = raw_val["goal"].as_str().unwrap().to_string();
    let capabilities: Vec<Value> = raw_val
        .get("capabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let session_id = raw_val.get("session_id").cloned().unwrap_or(Value::Null);
    let host_model = raw_val.get("host_model").cloned().unwrap_or(Value::Null);
    let memory_norm = match raw_val.get("memory") {
        Some(m) if m.is_object() => {
            let bank_id = m["bank_id"].as_str().unwrap();
            let bank_epoch_id = m["bank_epoch_id"].as_str().unwrap();
            let Some(bank) = state
                .config
                .banks
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .find(|b| b.bank_id == bank_id)
            else {
                return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
            };
            if bank.bank_epoch_id != bank_epoch_id {
                return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
            }
            json!({
                "bank_id": bank_id,
                "bank_epoch_id": bank_epoch_id,
                "scope_chain": m["scope_chain"].clone(),
                "snapshot_id": m.get("snapshot_id").cloned().unwrap_or(Value::Null),
                "mode": m.get("mode").cloned().unwrap_or_else(|| json!("relevance")),
            })
        }
        _ => Value::Null,
    };

    let preimage = json!({
        "schema_version": "rsia.prepare_operation.v4",
        "request": {
            "protocol_version": 2,
            "request_key": req_key,
            "goal": goal,
            "capabilities": capabilities,
            "session_id": session_id,
            "host_model": host_model,
            "memory": memory_norm,
        }
    });
    let payload_hash = sha256_hex(jcs_canonical(&preimage).as_bytes());

    let _inflight = match state.begin_inflight_prepare(route) {
        Ok(guard) => guard,
        Err(resp) => return *resp,
    };
    if let Some(hold) = &state.config.faults.prepare_hold {
        hold.wait_release().await;
    }

    let mut store = state.store.lock().expect("mock store lock");
    let key = (caller.actor.clone(), req_key.clone());
    if let Some((existing_hash, existing_resp)) = store.prepare_v2_by_key.get(&key) {
        if existing_hash != &payload_hash {
            return state.err_response(
                route,
                StatusCode::CONFLICT,
                "idempotency_payload_mismatch",
                None,
            );
        }
        let mut replayed = existing_resp.clone();
        replayed["replayed"] = json!(true);
        return state.ok_schema_response(route, "prepare-v2.response.schema.json", replayed);
    }
    if let Err(evo_core::Error::Capacity(conflict)) =
        CapacityItem::Run.admit(store.runs.len() as u64, 1)
    {
        return state.capacity_err_response(route, conflict);
    }
    if let Err(evo_core::Error::Capacity(conflict)) =
        CapacityItem::Skill.admit(store.skill_count(), 1)
    {
        return state.capacity_err_response(route, conflict);
    }

    let seq = store.next_id();
    let run_id = format!("run-mock-v2-{seq}");
    let mut run_obj = json!({
        "id": run_id,
        "owner": caller.actor,
        "goal": goal,
        "snapshot_id": format!("snap-mock-{seq}"),
        "improver_version": IMPROVER_VERSION,
        "capabilities": capabilities,
        "status": "prepared",
        "source": "baseline_zero_skill",
        "created_at": unix_now_secs(),
    });
    if let Some(hc) = &caller.host_class {
        run_obj["host_class"] = json!(hc);
    }
    if let Some(ing) = &caller.ingress {
        run_obj["ingress"] = json!(ing);
    }
    if let Some(sid) = session_id.as_str() {
        run_obj["session_id"] = json!(sid);
    }
    if let Some(hm) = host_model.as_str() {
        run_obj["host_model"] = json!(hm);
    }

    let (memory_context, receipt, mem_sha) = if memory_norm.is_object() {
        let bank_id = memory_norm["bank_id"].as_str().unwrap();
        let bank_epoch_id = memory_norm["bank_epoch_id"].as_str().unwrap();
        let inner = "\n[1] command: cargo test -> exit 0\ntest result: ok. 3 passed\n";
        let sha = sha256_hex(inner.as_bytes());
        let text_block = format!(
            "<rsia_memory_context watermark=\"rsia-derived:{sha}\">{inner}</rsia_memory_context>"
        );
        let rcpt_pre = json!({
            "schema": "rsia.memory_recall_receipt.v1",
            "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id,
            "actor": caller.actor,
            "request_key": req_key,
        });
        let rcpt_id = format!(
            "rcpt_{}",
            &sha256_hex(jcs_canonical(&rcpt_pre).as_bytes())[..32]
        );
        let rec_id = format!("rec_{}", &sha[..32]);
        (
            json!({
                "text": text_block,
                "sha256": sha,
                "bytes": inner.len(),
            }),
            json!({
                "receipt_id": rcpt_id,
                "snapshot_id": memory_norm["snapshot_id"].clone(),
                "bank_id": bank_id,
                "bank_epoch_id": bank_epoch_id,
                "read_watermark_seq": 1,
                "ns_revoke_seq": 0,
                "policy_digest": sha256_hex(b"mock-policy-v1"),
                "offered_ids": [rec_id],
                "delivered_ids": [rec_id],
                "attached_status": "not_claimed",
            }),
            Value::String(sha),
        )
    } else {
        (Value::Null, Value::Null, Value::Null)
    };

    let req_digest_pre = json!({
        "schema": "rsia.request_digest.v2",
        "base": payload_hash,
        "memory_context_sha256": mem_sha,
    });
    let request_digest = sha256_hex(jcs_canonical(&req_digest_pre).as_bytes());

    let resp = json!({
        "protocol_version": 2,
        "run": run_obj,
        "skills": [],
        "limitations": ["memory_benefit_unverified"],
        "memory_context": memory_context,
        "receipt": receipt,
        "request_digest": request_digest,
        "replayed": false,
    });

    store
        .runs
        .insert(run_id, (caller.actor.clone(), resp["run"].clone()));
    store
        .prepare_v2_by_key
        .insert(key, (payload_hash, resp.clone()));
    state.ok_schema_response(route, "prepare-v2.response.schema.json", resp)
}

async fn feedback(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "POST /v1/tools/feedback";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let request: Feedback = match state.strict_typed(route, &body, "invalid_feedback_payload") {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if caller.role != "agent" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if request.validate().is_err() {
        return state.err_response(route, StatusCode::BAD_REQUEST, "invalid_input", None);
    }

    let payload_digest =
        sha256_hex(jcs_canonical(&serde_json::to_value(&request).unwrap()).as_bytes());
    let mut store = state.store.lock().expect("mock store lock");
    if !store.runs.contains_key(&request.run_id) {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    }
    let key = (caller.actor.clone(), request.request_key.clone());
    if let Some((existing_digest, existing)) = store.feedback_by_key.get(&key) {
        if existing_digest != &payload_digest {
            return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
        }
        return (
            StatusCode::OK,
            Json(serde_json::to_value(existing).unwrap()),
        )
            .into_response();
    }
    match store.runs.get(&request.run_id) {
        Some((owner, _)) if owner == &caller.actor => {}
        _ => return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None),
    }

    let seq = store.next_id();
    let fb_id = format!("fb-mock-{seq}");
    let record = FeedbackRecord {
        id: fb_id.clone(),
        owner: caller.actor.clone(),
        request,
        verification: "self_reported_unverified".into(),
    };
    store
        .feedbacks
        .insert(fb_id, (caller.actor, record.clone()));
    store
        .feedback_by_key
        .insert(key, (payload_digest, record.clone()));
    (StatusCode::OK, Json(serde_json::to_value(&record).unwrap())).into_response()
}

async fn propose(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "POST /v1/tools/propose";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let request: Proposal = match state.strict_typed(route, &body, "invalid_proposal_payload") {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if caller.role != "agent" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if request.validate().is_err() {
        return state.err_response(route, StatusCode::BAD_REQUEST, "invalid_input", None);
    }

    let payload_digest =
        sha256_hex(jcs_canonical(&serde_json::to_value(&request).unwrap()).as_bytes());
    let mut store = state.store.lock().expect("mock store lock");
    if !store.runs.contains_key(&request.run_id) {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    }
    let key = (caller.actor.clone(), request.request_key.clone());
    if let Some((existing_digest, existing)) = store.proposal_by_key.get(&key) {
        if existing_digest != &payload_digest {
            return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
        }
        let Some((_, current)) = store.candidates.get(&existing.id) else {
            return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
        };
        if matches!(
            current.state,
            CandidateState::Rejected | CandidateState::Retired | CandidateState::Revoked
        ) {
            return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
        }
        return (
            StatusCode::OK,
            Json(serde_json::to_value(existing).unwrap()),
        )
            .into_response();
    }
    let run_val = match store.runs.get(&request.run_id) {
        Some((owner, run_val)) if owner == &caller.actor => run_val.clone(),
        _ => return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None),
    };
    if run_val["snapshot_id"].as_str() != Some(request.parent_snapshot.as_str()) {
        return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
    }
    let run_caps: Vec<&str> = run_val["capabilities"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !request
        .required_capabilities
        .iter()
        .all(|cap| run_caps.contains(&cap.as_str()))
    {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if has_duplicates(&request.required_capabilities)
        || has_duplicates(&request.evidence_refs)
        || has_duplicates(&request.dependencies)
    {
        return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
    }
    for evidence_id in &request.evidence_refs {
        let Some((fb_owner, fb)) = store.feedbacks.get(evidence_id) else {
            return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
        };
        if fb_owner != &caller.actor {
            return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
        }
        if fb.request.run_id != request.run_id {
            return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
        }
    }
    for dependency_id in &request.dependencies {
        let Some((dep_owner, dep)) = store.candidates.get(dependency_id) else {
            return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
        };
        if dep_owner != &caller.actor {
            return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
        }
        if matches!(
            dep.state,
            CandidateState::Rejected | CandidateState::Retired | CandidateState::Revoked
        ) {
            return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
        }
    }

    if request.kind == ArtifactKind::Skill
        && let Err(evo_core::Error::Capacity(conflict)) =
            CapacityItem::Skill.admit(store.skill_count(), 1)
    {
        return state.capacity_err_response(route, conflict);
    }

    let seq = store.next_id();
    let cand_id = format!("cand-mock-{seq}");
    let candidate_digest = fingerprint(&request).expect("proposal fingerprint");
    let candidate = Candidate {
        id: cand_id.clone(),
        owner: caller.actor.clone(),
        proposal: request,
        digest: candidate_digest,
        state: CandidateState::Proposed,
        improver_version: IMPROVER_VERSION.into(),
        evaluation_id: None,
        approved_by: None,
        created_at: unix_now_secs(),
    };
    store
        .candidates
        .insert(cand_id, (caller.actor, candidate.clone()));
    store
        .proposal_by_key
        .insert(key, (payload_digest, candidate.clone()));
    (
        StatusCode::OK,
        Json(serde_json::to_value(&candidate).unwrap()),
    )
        .into_response()
}

async fn inspect(State(state): State<MockAppState>, headers: HeaderMap, body: Bytes) -> Response {
    let route = "POST /v1/tools/inspect";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let request: Inspect = match state.strict_typed(route, &body, "invalid_inspect_payload") {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if !matches!(caller.role.as_str(), "agent" | "host" | "admin") {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if identifier(&request.id).is_err() {
        return state.err_response(route, StatusCode::BAD_REQUEST, "invalid_input", None);
    }

    let store = state.store.lock().expect("mock store lock");
    let visible = |owner: &str| caller.role != "agent" || owner == caller.actor;
    let found = match request.kind {
        evo_core::EntityKind::Run => store
            .runs
            .get(&request.id)
            .filter(|(owner, _)| visible(owner))
            .map(|(_, v)| {
                json!({
                    "kind": "run",
                    "id": v["id"],
                    "owner": v["owner"],
                    "snapshot_id": v["snapshot_id"],
                    "status": v["status"],
                    "source": v["source"],
                    "created_at": v["created_at"],
                })
            })
            .or_else(|| {
                if caller.role == "agent" {
                    return None;
                }
                store.host_traces.get(&request.id).map(|(_, authority)| {
                    json!({
                        "kind": "run",
                        "id": authority.record.id,
                        "authority": "trusted_host",
                        "usable_as_trusted_source": true,
                        "parent_family": authority.record.parent_family,
                        "task_origin": authority.record.task_origin,
                        "execution_attestation": authority.record.execution_attestation,
                        "purpose": authority.record.purpose,
                        "source_digest": authority.trace.source_digest,
                        "outcome": authority.trace.outcome,
                    })
                })
            }),
        evo_core::EntityKind::Feedback => store
            .feedbacks
            .get(&request.id)
            .filter(|(owner, _)| visible(owner))
            .map(|(_, fb)| serde_json::to_value(fb).unwrap()),
        evo_core::EntityKind::Candidate => store
            .candidates
            .get(&request.id)
            .filter(|(owner, _)| visible(owner))
            .map(|(_, c)| serde_json::to_value(c).unwrap()),
        _ => None,
    };
    match found {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => state.err_response(route, StatusCode::NOT_FOUND, "not_found", None),
    }
}

/// Wire mirror of `evo_engine::evidence::StoredRunRecord` kept local to
/// `tests/` so `evo-bridge` never depends on `evo-engine` (plan2:MT-16).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRunRecordWire {
    id: String,
    body: Vec<u8>,
    parent_family: String,
    task_origin: TaskOrigin,
    execution_attestation: ExecutionAttestation,
    purpose: Purpose,
}

/// Wire mirror of `evo_engine::evidence::StoredTraceAuthority` (plan2:MT-16).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTraceAuthorityWire {
    schema_version: String,
    record: StoredRunRecordWire,
    trace: OptimizationTrace,
    excerpt_start: usize,
    excerpt_end: usize,
}

impl StoredTraceAuthorityWire {
    fn validate(&self) -> Result<(), StatusCode> {
        let r = &self.record;
        let t = &self.trace;
        if self.schema_version != "rsia.optimization.source.v1"
            || r.task_origin != TaskOrigin::TrustedRun
            || r.execution_attestation != ExecutionAttestation::TrustedHost
            || r.purpose != Purpose::Development
            || t.purpose != r.purpose
            || t.run_id != r.id
            || t.parent_family != r.parent_family
            || t.source_digest != hash(&r.body)
            || r.body.get(self.excerpt_start..self.excerpt_end) != Some(t.excerpt.as_bytes())
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if identifier(&r.id).is_err() || identifier(&r.parent_family).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        verify_evidence_member_content_v3(
            &EvidenceMember {
                source_id: r.id.clone(),
                content_digest: t.source_digest.clone(),
                task_origin: r.task_origin,
                execution_attestation: r.execution_attestation,
                purpose: r.purpose,
            },
            &r.body,
        )
        .map_err(|_| StatusCode::FORBIDDEN)?;
        Ok(())
    }
}

async fn host_trace(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let route = "POST /v1/host/trace";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    // Parse and type-check the closed payload BEFORE checking the caller role,
    // matching `evo-http` and the normative `routes.json` check order.
    let raw_val = match state.parse_closed_body(route, &body, "invalid_trace_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let authority: StoredTraceAuthorityWire = match serde_json::from_slice(&body) {
        Ok(a) => a,
        Err(_) => {
            return state.err_response(
                route,
                StatusCode::BAD_REQUEST,
                "invalid_trace_payload",
                None,
            );
        }
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    // Normative phase-2 request constraints (plan2:AM-57): reject diagnosis,
    // blank/NUL/>16 KiB excerpt, and capture-family echo tags before authority checks.
    if authority.trace.diagnosis.is_some()
        || text(&authority.trace.excerpt, "trace excerpt", 16 * 1024).is_err()
        || state
            .schemas
            .validate("host-trace.request-constraints.schema.json", &raw_val)
            .is_err()
    {
        return state.err_response(route, StatusCode::BAD_REQUEST, "invalid_input", None);
    }
    if let Err(status) = authority.validate() {
        let code = if status == StatusCode::BAD_REQUEST {
            "invalid_input"
        } else {
            "forbidden"
        };
        return state.err_response(route, status, code, None);
    }

    let fp = fingerprint(&authority).expect("trace authority fingerprint");
    let mut store = state.store.lock().expect("mock store lock");
    if let Some((existing_fp, _)) = store.host_traces.get(&authority.record.id) {
        if existing_fp != &fp {
            return state.err_response(route, StatusCode::CONFLICT, "conflict", None);
        }
    } else {
        store
            .host_traces
            .insert(authority.record.id.clone(), (fp, authority.clone()));
    }
    (
        StatusCode::OK,
        Json(json!({"id": authority.record.id, "stored": true})),
    )
        .into_response()
}

async fn memory_ingest_trace(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let route = "POST /v1/host/memory/ingest_trace";
    if let Err(resp) = state.check_body_size(route, &body, MAX_INGEST_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let val = match state.parse_closed_body(route, &body, "invalid_memory_ingest_trace_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if let Some(scope) = val.get("scope_id").and_then(Value::as_str)
        && scope.starts_with("sess:")
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "reserved_scope_prefix",
            None,
        );
    }
    if state
        .schemas
        .validate("ingest-trace.request.schema.json", &val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_memory_ingest_trace_payload",
            None,
        );
    }

    let bank_id = val["bank_id"].as_str().unwrap().to_string();
    let bank_epoch_id = val["bank_epoch_id"].as_str().unwrap().to_string();
    let ingest_id = val["ingest_id"].as_str().unwrap().to_string();
    let run_id = val["run_id"].as_str().unwrap().to_string();
    let scope_id = val["scope_id"].as_str().unwrap().to_string();

    let Some(bank) = state
        .config
        .banks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|b| b.bank_id == bank_id)
    else {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    };
    if bank.bank_epoch_id != bank_epoch_id {
        return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
    }
    if bank.state == "archived" {
        return state.err_response(route, StatusCode::CONFLICT, "bank_archived", None);
    }

    let payload_hash = sha256_hex(jcs_canonical(&val).as_bytes());
    let mut store = state.store.lock().expect("mock store lock");
    if !store.runs.contains_key(&run_id) {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    }
    let key = (bank_id.clone(), bank_epoch_id.clone(), ingest_id.clone());
    if let Some((existing_hash, existing_resp)) = store.ingests.get(&key) {
        if existing_hash != &payload_hash {
            return state.err_response(
                route,
                StatusCode::CONFLICT,
                "ingest_payload_mismatch",
                None,
            );
        }
        let mut replayed = existing_resp.clone();
        replayed["replayed"] = json!(true);
        return state.ok_schema_response(route, "ingest-trace.response.schema.json", replayed);
    }

    let seq = store.next_id();
    let signal_sha = sha256_hex(
        jcs_canonical(&json!({
            "schema": "rsia.memory_signal.v1",
            "family": "command",
            "subject": format!("ingest-{ingest_id}"),
            "qualifier": Value::Null,
        }))
        .as_bytes(),
    );
    let rec_sha = sha256_hex(
        jcs_canonical(&json!({
            "schema": "rsia.memory_record.v1",
            "bank_id": bank_id,
            "bank_epoch_id": bank_epoch_id,
            "ingest_id": ingest_id,
            "signal_sha256": signal_sha,
        }))
        .as_bytes(),
    );
    let lin_sha = sha256_hex(
        jcs_canonical(&json!({
            "schema": "rsia.memory_lineage.v1",
            "bank_id": bank_id,
            "scope_id": scope_id,
            "signal_sha256": signal_sha,
        }))
        .as_bytes(),
    );
    let content_sha = sha256_hex(
        jcs_canonical(&json!({
            "schema": "rsia.memory_record_content.v1",
            "kind": "working_fact",
            "narrative_summary": format!("command: ingest-{ingest_id} -> exit 0"),
            "own_details": Value::Null,
            "inherited_details_block": Value::Null,
        }))
        .as_bytes(),
    );
    let record_id = format!("rec_{}", &rec_sha[..32]);
    let lineage_id = format!("lin_{}", &lin_sha[..32]);
    let resp = json!({
        "status": "committed",
        "ingest_id": ingest_id,
        "bank_epoch_id": bank_epoch_id,
        "commit_seq_range": [seq, seq],
        "records": [{
            "record_id": record_id,
            "lineage_id": lineage_id,
            "scope_id": scope_id,
            "state": "active",
            "supersedes": Value::Null,
            "content_sha256": content_sha,
        }],
        "thread_id": Value::Null,
        "round_seq": Value::Null,
        "redactions": {},
        "echo_spans_truncated": false,
        "gap_reasons": [],
        "replayed": false,
    });
    store
        .records
        .insert(record_id, (lineage_id, scope_id, content_sha));
    store.ingests.insert(key, (payload_hash, resp.clone()));
    state.ok_schema_response(route, "ingest-trace.response.schema.json", resp)
}

async fn memory_snapshot(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let route = "POST /v1/host/memory/snapshot";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let val = match state.parse_closed_body(route, &body, "invalid_memory_snapshot_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if let Some(chain) = val.get("scope_chain").and_then(Value::as_array) {
        for s in chain {
            if s.as_str().is_some_and(|v| v.starts_with("sess:")) {
                return state.err_response(
                    route,
                    StatusCode::BAD_REQUEST,
                    "reserved_scope_prefix",
                    None,
                );
            }
        }
    }
    if state
        .schemas
        .validate("memory-snapshot.request.schema.json", &val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_memory_snapshot_payload",
            None,
        );
    }

    let bank_id = val["bank_id"].as_str().unwrap().to_string();
    let bank_epoch_id = val["bank_epoch_id"].as_str().unwrap().to_string();
    let freeze_request_id = val["freeze_request_id"].as_str().unwrap().to_string();
    let lease_secs = val["lease_secs"].as_u64().unwrap();

    let Some(bank) = state
        .config
        .banks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|b| b.bank_id == bank_id)
    else {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    };
    if bank.bank_epoch_id != bank_epoch_id {
        return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
    }

    let req_digest = sha256_hex(jcs_canonical(&val).as_bytes());
    let mut store = state.store.lock().expect("mock store lock");
    let key = (
        bank_id.clone(),
        bank_epoch_id.clone(),
        freeze_request_id.clone(),
    );
    if let Some((existing_digest, existing_resp)) = store.snapshots.get(&key) {
        if existing_digest != &req_digest {
            return state.err_response(
                route,
                StatusCode::CONFLICT,
                "snapshot_request_mismatch",
                None,
            );
        }
        let mut replayed = existing_resp.clone();
        replayed["replayed"] = json!(true);
        return state.ok_schema_response(route, "memory-snapshot.response.schema.json", replayed);
    }

    let snap_pre = json!({
        "schema": "rsia.memory_snapshot.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "freeze_request_id": freeze_request_id,
    });
    let snapshot_id = format!(
        "snap_{}",
        &sha256_hex(jcs_canonical(&snap_pre).as_bytes())[..32]
    );
    let expires_at_ms = 1_760_000_000_000u64 + lease_secs * 1000;
    let resp = json!({
        "snapshot_id": snapshot_id,
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "read_watermark_seq": 1,
        "ns_revoke_seq": 0,
        "expires_at_ms": expires_at_ms,
        "replayed": false,
    });
    store
        .snapshots_by_id
        .insert(snapshot_id, (bank_id, bank_epoch_id, expires_at_ms));
    store.snapshots.insert(key, (req_digest, resp.clone()));
    state.ok_schema_response(route, "memory-snapshot.response.schema.json", resp)
}

async fn memory_snapshot_renew(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let route = "POST /v1/host/memory/snapshot/renew";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let val = match state.parse_closed_body(route, &body, "invalid_memory_snapshot_renew_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if state
        .schemas
        .validate("memory-snapshot-renew.request.schema.json", &val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_memory_snapshot_renew_payload",
            None,
        );
    }
    let snap_id = val["snapshot_id"].as_str().unwrap();
    let epoch = val["bank_epoch_id"].as_str().unwrap();
    let extend_secs = val["extend_secs"].as_u64().unwrap();
    let mut store = state.store.lock().expect("mock store lock");
    let Some((_, stored_epoch, exp)) = store.snapshots_by_id.get_mut(snap_id) else {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    };
    if stored_epoch != epoch {
        return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
    }
    *exp += extend_secs * 1000;
    let new_exp = *exp;
    (
        StatusCode::OK,
        Json(json!({
            "snapshot_id": snap_id,
            "expires_at_ms": new_exp,
        })),
    )
        .into_response()
}

async fn memory_promote_scope(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let route = "POST /v1/host/memory/promote_scope";
    if let Err(resp) = state.check_body_size(route, &body, MAX_HTTP_BODY_BYTES) {
        return *resp;
    }
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let val = match state.parse_closed_body(route, &body, "invalid_memory_promote_scope_payload") {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    if let Some(target) = val.get("target_scope").and_then(Value::as_str)
        && (target.starts_with("sess:") || target == "@session")
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "reserved_scope_prefix",
            None,
        );
    }
    if let Some(source) = val.get("source_scope").and_then(Value::as_str)
        && source.starts_with("sess:")
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "reserved_scope_prefix",
            None,
        );
    }
    if state
        .schemas
        .validate("memory-promote-scope.request.schema.json", &val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_memory_promote_scope_payload",
            None,
        );
    }

    let bank_id = val["bank_id"].as_str().unwrap().to_string();
    let bank_epoch_id = val["bank_epoch_id"].as_str().unwrap().to_string();
    let intent_id = val["intent_id"].as_str().unwrap().to_string();
    let source_run_id = val["source_run_id"].as_str().unwrap().to_string();
    let source_scope = val["source_scope"].as_str().unwrap().to_string();
    let target_scope = val["target_scope"].as_str().unwrap().to_string();
    let payload_sha256 = val["payload_sha256"].as_str().unwrap().to_string();
    let att_digest = val["acceptance_attestation_digest"]
        .as_str()
        .unwrap()
        .to_string();

    if att_digest.len() != 64
        || !att_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return state.err_response(route, StatusCode::CONFLICT, "invalid_attestation", None);
    }

    let Some(bank) = state
        .config
        .banks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|b| b.bank_id == bank_id)
    else {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    };
    if state.config.faults.promotion_disabled || !bank.allow_host_scope_promotion {
        return state.err_response(route, StatusCode::FORBIDDEN, "promotion_disabled", None);
    }
    if bank.bank_epoch_id != bank_epoch_id {
        return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
    }

    let mut sorted_records = val["selected_records"].as_array().unwrap().clone();
    sorted_records.sort_by(|a, b| {
        a["record_id"]
            .as_str()
            .unwrap()
            .cmp(b["record_id"].as_str().unwrap())
    });
    let recomputed_pre = json!({
        "schema": "rsia.memory_promotion_payload.v1",
        "bank_id": bank_id,
        "source_run_id": source_run_id,
        "source_scope": source_scope,
        "target_scope": target_scope,
        "selected_records": sorted_records,
        "acceptance_attestation_digest": att_digest,
    });
    let recomputed_sha = sha256_hex(jcs_canonical(&recomputed_pre).as_bytes());
    if recomputed_sha != payload_sha256 {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "payload_digest_mismatch",
            None,
        );
    }

    let mut store = state.store.lock().expect("mock store lock");
    let key = (bank_id.clone(), bank_epoch_id.clone(), intent_id.clone());
    if let Some((existing_sha, existing_resp)) = store.promotions.get(&key) {
        if existing_sha != &payload_sha256 {
            return state.err_response(
                route,
                StatusCode::CONFLICT,
                "promotion_payload_mismatch",
                None,
            );
        }
        let mut replayed = existing_resp.clone();
        replayed["replayed"] = json!(true);
        return state.ok_schema_response(
            route,
            "memory-promote-scope.response.schema.json",
            replayed,
        );
    }

    let seq = store.next_id();
    let acc_pre = json!({
        "schema": "rsia.memory_acceptance_id.v1",
        "bank_id": bank_id,
        "bank_epoch_id": bank_epoch_id,
        "intent_id": intent_id,
    });
    let acceptance_id = format!(
        "macc-{}",
        &sha256_hex(jcs_canonical(&acc_pre).as_bytes())[..32]
    );

    let mut promoted = Vec::new();
    for item in &sorted_records {
        let src_id = item["record_id"].as_str().unwrap();
        let src_sha = item["content_sha256"].as_str().unwrap();
        let prom_rec_pre = json!({
            "schema": "rsia.memory_promoted_version.v1",
            "bank_id": bank_id,
            "source_record_id": src_id,
            "source_content_sha256": src_sha,
            "target_scope": target_scope,
        });
        let new_rec_id = format!(
            "rec_{}",
            &sha256_hex(jcs_canonical(&prom_rec_pre).as_bytes())[..32]
        );
        let new_lin_id = format!(
            "lin_{}",
            &sha256_hex(format!("{bank_id}:{target_scope}:{src_id}").as_bytes())[..32]
        );
        promoted.push(json!({
            "source_record_id": src_id,
            "record_id": new_rec_id,
            "lineage_id": new_lin_id,
            "scope_id": target_scope,
            "supersedes": Value::Null,
            "lineage_restarted": false,
        }));
    }

    let resp = json!({
        "status": "committed",
        "intent_id": intent_id,
        "bank_epoch_id": bank_epoch_id,
        "promoted": promoted,
        "skipped": [],
        "acceptance_id": acceptance_id,
        "commit_seq_range": [seq, seq],
        "replayed": false,
    });
    store.promotions.insert(key, (payload_sha256, resp.clone()));
    state.ok_schema_response(route, "memory-promote-scope.response.schema.json", resp)
}

async fn memory_promotion(
    State(state): State<MockAppState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    let route = "GET /v1/host/memory/promotion";
    let caller = match state.authenticate(route, &headers) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    if caller.role != "host" {
        return state.err_response(route, StatusCode::FORBIDDEN, "forbidden", None);
    }
    let query_val = Value::Object(
        params
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    );
    if state
        .schemas
        .validate("memory-promotion.request.schema.json", &query_val)
        .is_err()
    {
        return state.err_response(
            route,
            StatusCode::BAD_REQUEST,
            "invalid_memory_promotion_payload",
            None,
        );
    }
    let bank_id = params.get("bank_id").unwrap();
    let bank_epoch_id = params.get("bank_epoch_id").unwrap();
    let intent_id = params.get("intent_id").unwrap();
    let Some(bank) = state
        .config
        .banks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|b| &b.bank_id == bank_id)
    else {
        return state.err_response(route, StatusCode::NOT_FOUND, "not_found", None);
    };
    if &bank.bank_epoch_id != bank_epoch_id {
        return state.err_response(route, StatusCode::CONFLICT, "epoch_mismatch", None);
    }
    let store = state.store.lock().expect("mock store lock");
    let key = (bank_id.clone(), bank_epoch_id.clone(), intent_id.clone());
    match store.promotions.get(&key) {
        Some((_, resp)) => {
            state.ok_schema_response(route, "memory-promotion.response.schema.json", resp.clone())
        }
        None => state.err_response(route, StatusCode::NOT_FOUND, "not_found", None),
    }
}

/// Workspace manifests, build scripts, migrations, embedded assets, and source
/// directories that feed into `cargo build -p rsia`. Editing any of these
/// makes a previously built `target/<profile>/rsia` stale.
pub fn rsia_dependency_source_paths(workspace_root: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        workspace_root.join("Cargo.toml"),
        workspace_root.join("Cargo.lock"),
        workspace_root.join("LICENSE"),
        workspace_root.join("examples/reference-host/src/curriculum_target.rs"),
    ];
    for pkg in [
        "apps/rsia",
        "crates/evo-core",
        "crates/evo-storage",
        "crates/evo-engine",
        "crates/evo-http",
        "crates/evo-mcp",
        "crates/evo-mcp-schema",
        "crates/evo-bridge",
    ] {
        let pkg_dir = workspace_root.join(pkg);
        paths.push(pkg_dir.join("Cargo.toml"));
        let build_rs = pkg_dir.join("build.rs");
        if build_rs.exists() {
            paths.push(build_rs);
        }
        paths.push(pkg_dir.join("src"));
        let migrations = pkg_dir.join("migrations");
        if migrations.exists() {
            paths.push(migrations);
        }
        let builtin = pkg_dir.join("builtin");
        if builtin.exists() {
            paths.push(builtin);
        }
    }
    paths
}

fn newest_mtime_in_path(path: &Path) -> Result<Option<(SystemTime, PathBuf)>, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to stat source path {}: {e}", path.display()))?;
    if meta.is_file() {
        let mtime = meta
            .modified()
            .map_err(|e| format!("failed to read mtime of {}: {e}", path.display()))?;
        return Ok(Some((mtime, path.to_path_buf())));
    }
    if !meta.is_dir() {
        return Ok(None);
    }
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in
        fs::read_dir(path).map_err(|e| format!("failed to read dir {}: {e}", path.display()))?
    {
        let entry =
            entry.map_err(|e| format!("failed to read dir entry in {}: {e}", path.display()))?;
        let child = entry.path();
        if let Some(candidate) = newest_mtime_in_path(&child)? {
            let replace = newest
                .as_ref()
                .is_none_or(|(best_time, _)| candidate.0 > *best_time);
            if replace {
                newest = Some(candidate);
            }
        }
    }
    Ok(newest)
}

/// Fails loudly if `bin_path` is older than any file in `source_paths`, so a
/// stale local `target/<profile>/rsia` can never produce false-green parity.
pub fn check_binary_freshness(bin_path: &Path, source_paths: &[PathBuf]) -> Result<(), String> {
    let bin_mtime = fs::metadata(bin_path)
        .and_then(|m| m.modified())
        .map_err(|e| format!("failed to read mtime of {}: {e}", bin_path.display()))?;
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for root in source_paths {
        if !root.exists() {
            continue;
        }
        if let Some(candidate) = newest_mtime_in_path(root)? {
            let replace = newest
                .as_ref()
                .is_none_or(|(best_time, _)| candidate.0 > *best_time);
            if replace {
                newest = Some(candidate);
            }
        }
    }
    if let Some((newest_mtime, newest_path)) = newest
        && newest_mtime > bin_mtime
    {
        return Err(format!(
            "rsia binary {} is stale (older than {}); rebuild it first with `cargo build -p rsia` (or set RSIA_BIN explicitly)",
            bin_path.display(),
            newest_path.display()
        ));
    }
    Ok(())
}

/// Formats the diagnostic line printed when `RSIA_BIN` explicitly overrides
/// the auto-discovered `rsia` binary.
pub fn format_explicit_rsia_bin_notice(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read explicit RSIA_BIN {}: {e}", path.display()))?;
    let digest = sha256_hex(&bytes);
    Ok(format!(
        "contract tests using explicit RSIA_BIN: path={} sha256={digest}",
        path.display()
    ))
}

/// Resolves the `rsia` executable without relying on `CARGO_BIN_EXE_rsia`
/// (which is unavailable outside the `rsia` package). Always fails loudly if
/// the binary is missing or older than its dependency crate sources.
/// When `RSIA_BIN` is explicitly supplied, mtime checking is skipped and the
/// resolved path plus SHA-256 digest are printed to stderr.
pub fn resolve_rsia_binary_from(override_path: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = override_path {
        if path.is_file() {
            let notice = format_explicit_rsia_bin_notice(&path)?;
            eprintln!("{notice}");
            return Ok(path);
        }
        return Err(format!(
            "rsia binary specified via RSIA_BIN does not exist: {}",
            path.display()
        ));
    }
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to inspect current test executable path: {e}"))?;
    let target_profile_dir = exe
        .parent()
        .and_then(|p| {
            if p.file_name().and_then(|n| n.to_str()) == Some("deps") {
                p.parent()
            } else {
                Some(p)
            }
        })
        .ok_or_else(|| {
            format!(
                "cannot determine target profile directory from {}",
                exe.display()
            )
        })?;
    let candidate = target_profile_dir.join(format!("rsia{}", std::env::consts::EXE_SUFFIX));
    if !candidate.is_file() {
        return Err(format!(
            "rsia binary not found at {}; build it with `cargo build -p rsia` or set RSIA_BIN",
            candidate.display()
        ));
    }
    let sources = rsia_dependency_source_paths(&repo_root());
    check_binary_freshness(&candidate, &sources)?;
    Ok(candidate)
}

pub fn resolve_rsia_binary() -> PathBuf {
    resolve_rsia_binary_from(std::env::var_os("RSIA_BIN").map(PathBuf::from))
        .expect("rsia binary must be present for dual-run contract tests")
}

fn parse_unique_value(body: &[u8]) -> Result<Value, ()> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = UniqueValue::deserialize(&mut deserializer).map_err(|_| ())?;
    deserializer.end().map_err(|_| ())?;
    Ok(value.0)
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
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

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueValue)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.into())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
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
