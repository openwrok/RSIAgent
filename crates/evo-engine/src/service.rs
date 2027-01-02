//! Shared host-facing business service for HTTP, MCP, and the CLI.
//!
//! Protocol adapters authenticate callers. This module owns validation,
//! idempotency and Store consumption. A HostService is bound to one trusted
//! host identity and one namespace at startup; request payloads cannot change
//! either value.

use crate::evidence::{StoredTraceAuthority, load_stored_source, store_trace_authority_in_session};
use crate::release_store::{
    CompletePrepareRunRequest, HostApplicationRecord,
    LoadedRunApplicationSnapshot as RunApplicationSnapshot, PersistentRelease, PrepareRunRequest,
    ReadCandidate, ReleaseStore, TrustedHostExecutionEvidence,
};
use evo_core::contract::{AppliedReceipt, CapabilityLevel};
pub use evo_core::prepare_contract::{CompleteHostPrepareConfig, HostPrepareConfig};
use evo_core::prepare_contract::{CompletePrepareOperation, PrepareOperation};
use evo_core::{
    ArtifactKind, Candidate, CandidateState, Context, EntityKind, Error, Feedback, FeedbackRecord,
    Improvement, Inspect, Job, Prepared, Proposal, Receipt, Release, Result, Role, Run, Skill,
    Validate, fingerprint, hash, identifier,
};
use evo_storage::{Session, Store};
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;

// E03 owns Store kind=`run` for its trusted authority envelope. Service runs
// therefore live in the existing generic artifact kind and are linked to the
// separately frozen RunApplicationSnapshot.
pub(crate) const SERVICE_RUN_KIND: &str = "artifact";
const CAPTURE_PARENT_FAMILY: &str = "rsia-capture-sessions";
const CAPTURE_SOURCE_HEADER_SCHEMA: &str = "rsia.capture_source_header.v1";
const CAPTURE_HEADER_TOOLS: [&str; 8] = [
    "claude-code",
    "codex",
    "gemini-cli",
    "opencode",
    "antigravity",
    "cursor",
    "pi",
    "generic",
];

/// Persisted host scoping metadata read from a stored service [`Run`] object
/// body (plan2:AM-24, plan2:AM-42, plan2:MT-14, plan2:RV-87).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunHostScope {
    pub host_class: Option<String>,
    pub ingress: Option<evo_core::ServiceRunIngress>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureSourceHeaderV1 {
    batch: u64,
    project_scope: String,
    run_id: String,
    schema: String,
    session_id: String,
    tool: String,
}

fn parse_capture_source_header(authority: &StoredTraceAuthority) -> Result<CaptureSourceHeaderV1> {
    let bad = || Error::Invalid("record.body: invalid capture source header".into());
    let header_bytes = authority
        .record
        .body
        .get(..authority.excerpt_start)
        .ok_or_else(bad)?;
    let line_bytes = header_bytes.strip_suffix(b"\n").ok_or_else(bad)?;
    if line_bytes.is_empty() || line_bytes.contains(&b'\n') {
        return Err(bad());
    }
    let line = std::str::from_utf8(line_bytes).map_err(|_| bad())?;
    let value = evo_storage::lifecycle::parse_strict_json(line).map_err(|_| bad())?;
    let header: CaptureSourceHeaderV1 = serde_json::from_value(value).map_err(|_| bad())?;
    if header.schema != CAPTURE_SOURCE_HEADER_SCHEMA
        || header.batch < 1
        || header.project_scope.is_empty()
        || header.project_scope.len() > 128
        || header.project_scope.starts_with("sess:")
        || header.project_scope == "@session"
        || header
            .project_scope
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r')
        || identifier(&header.run_id).is_err()
        || header.session_id.len() != 32
        || !header
            .session_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !CAPTURE_HEADER_TOOLS.contains(&header.tool.as_str())
    {
        return Err(bad());
    }
    Ok(header)
}

#[cfg(test)]
type BeforeRecordApplicationWriteHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Clone)]
pub struct HostService {
    store: Store,
    trusted_host: Context,
    application_lock: Arc<Mutex<()>>,
    #[cfg(test)]
    before_application_write: Arc<Mutex<Option<BeforeRecordApplicationWriteHook>>>,
}

/// Store-owned RAII slot shared by all services of this deployment instance.
pub use evo_storage::capacity::InflightPrepareGuard;

/// Optional phase-2 metadata recorded on a prepared [`Run`] (plan2:ER-12,
/// plan2:D-59, plan2:MT-20, plan2:MT-21). All fields default to `None` so
/// single-identity v1 prepares emit the exact 9-key baseline `Run` object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceRunMeta {
    pub host_class: Option<String>,
    pub ingress: Option<evo_core::ServiceRunIngress>,
    pub host_registration: Option<evo_core::HostRegistration>,
    pub session_id: Option<String>,
    pub host_model: Option<String>,
    pub eval_arm_sha256: Option<String>,
}

impl HostService {
    pub fn new(store: Store, trusted_host: Context) -> Result<Self> {
        trusted_host.require(&[Role::Host])?;
        Ok(Self {
            store,
            trusted_host,
            application_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            before_application_write: Arc::new(Mutex::new(None)),
        })
    }

    #[cfg(test)]
    async fn set_before_application_write_hook(&self, hook: BeforeRecordApplicationWriteHook) {
        *self.before_application_write.lock().await = Some(hook);
    }

    #[cfg(test)]
    async fn run_before_application_write_hook(&self) {
        let hook = self.before_application_write.lock().await.take();
        if let Some(hook) = hook {
            hook().await;
        }
    }

    /// Walks every active profile pointer's formal registration version chain
    /// once at startup with zero writes and records failing `profile_id`s on
    /// the process-local `Store` so their active releases are refused across
    /// every runtime entrypoint until repaired and restarted
    /// (plan2:RV-180, plan2:UV-38).
    pub async fn validate_startup_pointer_registration_chains(
        self,
        ctx: &Context,
    ) -> Result<(Self, crate::formal_authority::StartupPointerChainReport)> {
        ctx.require(&[Role::Admin, Role::Host])?;
        if ctx.namespace() != self.trusted_host.namespace() {
            return Err(Error::Forbidden);
        }
        let report =
            crate::formal_authority::validate_startup_pointer_registration_chains(&self.store, ctx)
                .await?;
        Ok((self, report))
    }

    pub fn is_release_profile_blocked(&self, profile_id: &str) -> bool {
        self.store
            .is_release_profile_blocked(self.trusted_host.namespace(), profile_id)
            .unwrap_or(true)
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Pure identity gate, also used before HTTP review DTO parsing.
    pub fn authorize_review(&self, caller: &Context) -> Result<()> {
        if caller.require(&[Role::Admin]).is_err()
            || caller.namespace() != self.trusted_host.namespace()
        {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Review existing facts as the Admin of this gateway's trusted namespace.
    pub async fn review(
        &self,
        caller: &Context,
        request: crate::review::ReviewRequest,
    ) -> Result<crate::review::ReviewResponse> {
        self.authorize_review(caller)?;
        crate::review::review_stored(caller, &self.store, request).await
    }

    /// Prepares currently in flight in this process.
    pub fn inflight_prepare(&self) -> u64 {
        self.store.inflight_prepare()
    }

    pub fn begin_inflight_prepare(&self) -> Result<InflightPrepareGuard> {
        self.store.begin_inflight_prepare()
    }

    /// E16.5 / plan §3.3.1: a prepare derives a new run. Refuse it, inside the
    /// caller's session, once any MVP counter (runs, events, skills) is at its
    /// limit; the held prepare slot already admitted the in-flight bound.
    /// Counters are instance-wide (F24): a cap reached in any namespace refuses
    /// new runs in every namespace. Nothing is truncated; the caller is told
    /// which counter to scale or clean up.
    async fn admit_new_run(&self, session: &mut Session) -> Result<()> {
        use evo_core::capacity::CapacityItem::{Event, Run, Skill};
        session
            .admit_capacity(&[(Run, 1), (Event, 1), (Skill, 1)])
            .await
    }

    pub fn trusted_namespace(&self) -> &str {
        self.trusted_host.namespace()
    }

    pub fn trusted_host_actor(&self) -> &str {
        self.trusted_host.actor()
    }

    /// Orchestrate `POST /v1/host/memory/ingest_trace` with read-only preflight,
    /// off-lock extraction, and `plan2:D-38` deadline budget (plan2:A1-05, plan2:D-38,
    /// plan2:AM-42).
    pub async fn ingest_trace(
        &self,
        caller: &Context,
        attribution: &crate::memory_ingest::HostAttribution,
        request: crate::memory_ingest::ParsedIngestRequest,
        received_at: std::time::Instant,
    ) -> std::result::Result<
        evo_storage::memory::ingest::IngestResponse,
        crate::memory_ingest::IngestError,
    > {
        self.authorize_host_caller(caller)?;
        crate::memory_ingest::execute_ingest_trace(
            &self.store,
            caller,
            attribution,
            request,
            received_at,
            crate::memory_ingest::IngestDeadlineConfig::PRODUCTION,
        )
        .await
    }

    fn authorize_model_caller(&self, caller: &Context) -> Result<()> {
        caller.require(&[Role::Agent])?;
        if caller.namespace() != self.trusted_host.namespace() {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    fn authorize_host_caller(&self, caller: &Context) -> Result<()> {
        caller.require(&[Role::Host])?;
        if caller.namespace() != self.trusted_host.namespace()
            || caller.actor() != self.trusted_host.actor()
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    pub async fn prepare(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: &HostPrepareConfig,
    ) -> Result<Prepared> {
        Box::pin(self.prepare_inner(
            caller,
            request,
            PrepareConfiguration::legacy(config),
            ServiceRunMeta::default(),
            crate::delivery_surface::DeliveryMode::Serve,
            None,
        ))
        .await
    }
    pub async fn prepare_complete(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: &CompleteHostPrepareConfig,
    ) -> Result<Prepared> {
        Box::pin(self.prepare_inner(
            caller,
            request,
            PrepareConfiguration::complete(config),
            ServiceRunMeta::default(),
            crate::delivery_surface::DeliveryMode::Serve,
            None,
        ))
        .await
    }
    /// Prepares a run for single-process `rsia mcp`, which never writes
    /// delivery surface records and refuses releases carrying
    /// `delivery_environment_digest` with `conflict` (plan2:MT-10).
    pub async fn prepare_complete_standalone_mcp(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: &CompleteHostPrepareConfig,
    ) -> Result<Prepared> {
        Box::pin(self.prepare_inner(
            caller,
            request,
            PrepareConfiguration::complete(config),
            ServiceRunMeta::default(),
            crate::delivery_surface::DeliveryMode::StandaloneMcp,
            None,
        ))
        .await
    }
    /// Prepares a run using a complete host configuration together with optional
    /// phase-2 run metadata (`host_class`, `ingress`, `host_registration`,
    /// `session_id`, `host_model`, `eval_arm_sha256`, plan2:ER-12, plan2:MT-21).
    ///
    /// Multi-identity callers (`run_meta.host_class.is_some()`) without explicit
    /// certification default to [`crate::hosts::HostCertificationStatus::Uncertified`]
    /// so `Prepared.limitations` carries `"uncertified_host"` (plan2:MT-07).
    pub async fn prepare_complete_with_meta(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: &CompleteHostPrepareConfig,
        run_meta: ServiceRunMeta,
    ) -> Result<Prepared> {
        let certification = run_meta
            .host_class
            .as_ref()
            .map(|_| crate::hosts::HostCertificationStatus::Uncertified);
        Box::pin(self.prepare_inner(
            caller,
            request,
            PrepareConfiguration::complete(config),
            run_meta,
            crate::delivery_surface::DeliveryMode::Serve,
            certification,
        ))
        .await
    }
    /// Prepares a multi-identity run with an explicit host-certification status
    /// resolved from live `rsia.host_certification.v1` records (plan2:MT-07).
    pub async fn prepare_complete_with_meta_and_certification(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: &CompleteHostPrepareConfig,
        run_meta: ServiceRunMeta,
        certification: crate::hosts::HostCertificationStatus,
    ) -> Result<Prepared> {
        Box::pin(self.prepare_inner(
            caller,
            request,
            PrepareConfiguration::complete(config),
            run_meta,
            crate::delivery_surface::DeliveryMode::Serve,
            Some(certification),
        ))
        .await
    }
    async fn replay_cached_prepare_in_session(
        &self,
        session: &mut Session,
        caller: &Context,
        config: &PrepareConfiguration<'_>,
        existing: Prepared,
        delivery_mode: crate::delivery_surface::DeliveryMode,
    ) -> Result<Prepared> {
        let live = ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            session,
            &existing.run.id,
        )
        .await?;
        if delivery_mode == crate::delivery_surface::DeliveryMode::StandaloneMcp
            && live.delivery_environment_differs()
        {
            return Err(Error::Conflict(
                crate::delivery_surface::DELIVERY_ENVIRONMENT_MISMATCH_CODE.into(),
            ));
        }
        config.matches(&live)?;
        refuse_archived_service_run(session, &self.trusted_host, caller, &existing.run.id).await?;
        let run: Run = session
            .need(caller, SERVICE_RUN_KIND, &existing.run.id)
            .await?;
        caller.owns(&run.owner)?;
        if fingerprint(&run)? != fingerprint(&existing.run)? {
            return Err(Error::Conflict("cached service run changed".into()));
        }
        ReleaseStore::validate_run_capability_for_new_use_in_session(
            &self.trusted_host,
            session,
            &live,
        )
        .await?;
        Ok(existing)
    }

    async fn prepare_inner(
        &self,
        caller: &Context,
        request: evo_core::Prepare,
        config: PrepareConfiguration<'_>,
        run_meta: ServiceRunMeta,
        delivery_mode: crate::delivery_surface::DeliveryMode,
        certification: Option<crate::hosts::HostCertificationStatus>,
    ) -> Result<Prepared> {
        self.authorize_model_caller(caller)?;
        request.validate()?;
        config.validate()?;
        ensure_unique(&request.capabilities, "duplicate requested capability")?;
        if !config.host_capabilities.allows(&request.capabilities) {
            return Err(Error::Forbidden);
        }
        let operation = config.operation(&request);
        // Held until this function returns on any path.
        let _inflight = self.begin_inflight_prepare()?;
        let run_id = stable_id(
            "run",
            &[
                caller.namespace(),
                caller.actor(),
                config.run_component(),
                &request.request_key,
            ],
        );
        {
            let mut session = self.store.session().await?;
            if let Some(existing) = cached_prepare_or_archived(
                &mut session,
                &self.trusted_host,
                caller,
                &request.request_key,
                &operation,
                &run_id,
            )
            .await?
            {
                let verified = self
                    .replay_cached_prepare_in_session(
                        &mut session,
                        caller,
                        &config,
                        existing,
                        delivery_mode,
                    )
                    .await?;
                session.commit().await?;
                return Ok(verified);
            }
            // Idempotent replays above are not new derivations. A miss is:
            // refuse here, before the run snapshot is frozen, so a refused
            // prepare writes nothing at all.
            self.admit_new_run(&mut session).await?;
            refuse_taken_run_id(&mut session, caller, &run_id).await?;
            session.commit().await?;
        }

        let snapshot = match config.original {
            PrepareConfigOriginal::Complete(c) => {
                ReleaseStore::prepare_complete_run_with_mode(
                    &self.trusted_host,
                    &self.store,
                    CompletePrepareRunRequest {
                        run_id: run_id.clone(),
                        profile_id: config.profile_id.clone(),
                        system_snapshot: c.system_snapshot.clone(),
                        host_surface_id: config.host_surface_id.clone(),
                        host_capabilities: config.host_capabilities.clone(),
                        task_input_digest: hash(request.goal.as_bytes()),
                        evolution_enabled: config.evolution_enabled,
                        capability_level: config.capability_level,
                    },
                    delivery_mode,
                )
                .await?
            }
            PrepareConfigOriginal::Legacy(c) => {
                ReleaseStore::prepare_run(
                    &self.trusted_host,
                    &self.store,
                    PrepareRunRequest {
                        run_id: run_id.clone(),
                        profile_id: config.profile_id.clone(),
                        system_snapshot: c.system_snapshot.clone(),
                        host_surface_id: config.host_surface_id.clone(),
                        host_capabilities: config.host_capabilities.clone(),
                        task_input_digest: hash(request.goal.as_bytes()),
                        evolution_enabled: config.evolution_enabled,
                        capability_level: config.capability_level,
                    },
                )
                .await?
            }
        };
        let run = Run {
            id: run_id.clone(),
            owner: caller.actor().into(),
            goal: request.goal.clone(),
            snapshot_id: snapshot.id.clone(),
            improver_version: "unavailable".into(),
            capabilities: request.capabilities.clone(),
            status: "prepared".into(),
            source: "trusted_host_snapshot".into(),
            created_at: self.store.now()?,
            host_class: run_meta.host_class,
            ingress: run_meta.ingress,
            host_registration: run_meta.host_registration,
            session_id: run_meta.session_id,
            host_model: run_meta.host_model,
            eval_arm_sha256: run_meta.eval_arm_sha256,
        };
        let skills = self.projection_skills(&snapshot).await?;
        let mut limitations = vec!["model_transport_disabled".into()];
        if snapshot.release_id.is_none() {
            limitations.push("no_active_release_zero_skill_baseline".into());
        }
        if snapshot.capability_level == CapabilityLevel::ToolOnly {
            limitations.push("tool_only_cannot_claim_attached_or_used".into());
        }
        if snapshot.delivery_environment_differs() {
            limitations
                .push(crate::delivery_surface::EVIDENCE_ENVIRONMENT_DIFFERS_LIMITATION.into());
        }
        if run.host_class.is_some()
            && certification != Some(crate::hosts::HostCertificationStatus::Certified)
        {
            limitations.push(crate::hosts::UNCERTIFIED_HOST_LIMITATION.into());
        }
        let prepared = Prepared {
            run,
            skills,
            limitations,
        };

        let mut session = self.store.session().await?;
        if let Some(existing) = cached_prepare_or_archived(
            &mut session,
            &self.trusted_host,
            caller,
            &request.request_key,
            &operation,
            &run_id,
        )
        .await?
        {
            let verified = self
                .replay_cached_prepare_in_session(
                    &mut session,
                    caller,
                    &config,
                    existing,
                    delivery_mode,
                )
                .await?;
            session.commit().await?;
            return Ok(verified);
        }
        let live = ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            &run_id,
        )
        .await?;
        config.matches(&live)?;
        if let Some(existing) = session
            .get::<Run>(caller, SERVICE_RUN_KIND, &run_id)
            .await?
        {
            if fingerprint(&existing)? != fingerprint(&prepared.run)? {
                return Err(Error::Conflict(
                    "service run id reused with different content".into(),
                ));
            }
        } else {
            // Service runs live in the artifact kind, so `Session::put`'s run
            // bound does not see them: re-admit in the session that inserts
            // the run, which is the authoritative count-then-insert.
            self.admit_new_run(&mut session).await?;
            // Likewise: a trace may have been stored since the first check.
            refuse_taken_run_id(&mut session, caller, &run_id).await?;
            session
                .put(
                    caller,
                    SERVICE_RUN_KIND,
                    &run_id,
                    caller.actor(),
                    &prepared.run,
                )
                .await?;
            session
                .put_edge(caller, SERVICE_RUN_KIND, &run_id, "artifact", &snapshot.id)
                .await?;
        }
        session
            .cache(
                caller,
                "service.prepare",
                &request.request_key,
                &operation,
                &run_id,
                &prepared,
            )
            .await?;
        session
            .audit_service_success(
                caller,
                &run_id,
                evo_storage::ServiceSuccessKind::Prepare,
                &run_id,
            )
            .await?;
        session.commit().await?;
        Ok(prepared)
    }

    pub async fn feedback(&self, caller: &Context, request: Feedback) -> Result<FeedbackRecord> {
        self.authorize_model_caller(caller)?;
        request.validate()?;
        let mut session = self.store.session().await?;
        ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            &request.run_id,
        )
        .await?;
        refuse_archived_service_run(&mut session, &self.trusted_host, caller, &request.run_id)
            .await?;
        if let Some(existing) = session
            .cached::<FeedbackRecord, _>(caller, "service.feedback", &request.request_key, &request)
            .await?
        {
            let current: FeedbackRecord = session.need(caller, "feedback", &existing.id).await?;
            caller.owns(&current.owner)?;
            if fingerprint(&current)? != fingerprint(&existing)? {
                return Err(Error::Conflict("cached feedback changed".into()));
            }
            session.commit().await?;
            return Ok(existing);
        }
        let run: Run = session
            .need(caller, SERVICE_RUN_KIND, &request.run_id)
            .await?;
        caller.owns(&run.owner)?;
        let id = stable_id(
            "feedback",
            &[caller.namespace(), caller.actor(), &request.request_key],
        );
        let record = FeedbackRecord {
            id: id.clone(),
            owner: caller.actor().into(),
            request: request.clone(),
            verification: "self_reported_unverified".into(),
        };
        session
            .put(caller, "feedback", &id, caller.actor(), &record)
            .await?;
        session
            .put_edge(caller, "feedback", &id, SERVICE_RUN_KIND, &run.id)
            .await?;
        session
            .cache(
                caller,
                "service.feedback",
                &request.request_key,
                &request,
                &id,
                &record,
            )
            .await?;
        session
            .audit_service_success(
                caller,
                &run.id,
                evo_storage::ServiceSuccessKind::Feedback,
                &id,
            )
            .await?;
        session.commit().await?;
        Ok(record)
    }

    pub async fn propose(&self, caller: &Context, request: Proposal) -> Result<Candidate> {
        self.authorize_model_caller(caller)?;
        request.validate()?;
        let mut session = self.store.session().await?;
        ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            &request.run_id,
        )
        .await?;
        refuse_archived_service_run(&mut session, &self.trusted_host, caller, &request.run_id)
            .await?;
        if let Some(existing) = session
            .cached::<Candidate, _>(caller, "service.propose", &request.request_key, &request)
            .await?
        {
            let current: Candidate = session.need(caller, "candidate", &existing.id).await?;
            caller.owns(&current.owner)?;
            if matches!(
                current.state,
                CandidateState::Rejected | CandidateState::Retired | CandidateState::Revoked
            ) {
                return Err(Error::Forbidden);
            }
            if fingerprint(&current)? != fingerprint(&existing)? {
                return Err(Error::Conflict("cached candidate changed".into()));
            }
            let run: Run = session
                .need(caller, SERVICE_RUN_KIND, &request.run_id)
                .await?;
            caller.owns(&run.owner)?;
            if request.kind == evo_core::ArtifactKind::Skill {
                reject_tool_only_skill_evidence(
                    &mut session,
                    &self.trusted_host,
                    &run.id,
                    &request.evidence_refs,
                )
                .await?;
            }
            session.commit().await?;
            return Ok(existing);
        }
        let run: Run = session
            .need(caller, SERVICE_RUN_KIND, &request.run_id)
            .await?;
        caller.owns(&run.owner)?;
        if request.parent_snapshot != run.snapshot_id {
            return Err(Error::Conflict(
                "proposal parent does not match frozen run snapshot".into(),
            ));
        }
        if !request
            .required_capabilities
            .iter()
            .all(|cap| run.capabilities.contains(cap))
        {
            return Err(Error::Forbidden);
        }
        ensure_unique(
            &request.required_capabilities,
            "duplicate required capability",
        )?;
        ensure_unique(&request.evidence_refs, "duplicate evidence reference")?;
        ensure_unique(&request.dependencies, "duplicate dependency")?;
        for evidence_id in &request.evidence_refs {
            let feedback =
                live_record::<FeedbackRecord>(&mut session, caller, "feedback", evidence_id)
                    .await?;
            let Some(feedback) = feedback else {
                if request.kind == evo_core::ArtifactKind::Skill {
                    reject_tool_only_skill_evidence(
                        &mut session,
                        &self.trusted_host,
                        &run.id,
                        std::slice::from_ref(evidence_id),
                    )
                    .await?;
                }
                return Err(Error::NotFound);
            };
            caller.owns(&feedback.owner)?;
            if feedback.request.run_id != run.id {
                return Err(Error::Conflict(
                    "evidence reference belongs to a different run".into(),
                ));
            }
        }
        for dependency_id in &request.dependencies {
            let dependency =
                live_record::<Candidate>(&mut session, caller, "candidate", dependency_id)
                    .await?
                    .ok_or(Error::NotFound)?;
            caller.owns(&dependency.owner)?;
            if matches!(
                dependency.state,
                CandidateState::Rejected | CandidateState::Retired | CandidateState::Revoked
            ) {
                return Err(Error::Forbidden);
            }
        }
        let id = stable_id(
            "candidate",
            &[caller.namespace(), caller.actor(), &request.request_key],
        );
        if request.kind == ArtifactKind::Skill {
            session
                .admit_capacity(&[(evo_core::capacity::CapacityItem::Skill, 1)])
                .await?;
        }
        let candidate = Candidate {
            id: id.clone(),
            owner: caller.actor().into(),
            digest: fingerprint(&request)?,
            proposal: request.clone(),
            state: CandidateState::Proposed,
            improver_version: "unavailable".into(),
            evaluation_id: None,
            approved_by: None,
            created_at: session.now()?,
        };
        session
            .put(caller, "candidate", &id, caller.actor(), &candidate)
            .await?;
        session
            .put_edge(caller, "candidate", &id, SERVICE_RUN_KIND, &run.id)
            .await?;
        for evidence_id in &request.evidence_refs {
            session
                .put_edge(caller, "candidate", &id, "feedback", evidence_id)
                .await?;
        }
        for dependency_id in &request.dependencies {
            session
                .put_edge(caller, "candidate", &id, "candidate", dependency_id)
                .await?;
        }
        session
            .cache(
                caller,
                "service.propose",
                &request.request_key,
                &request,
                &id,
                &candidate,
            )
            .await?;
        session
            .audit_service_success(
                caller,
                &run.id,
                evo_storage::ServiceSuccessKind::Propose,
                &id,
            )
            .await?;
        session.commit().await?;
        Ok(candidate)
    }

    pub async fn inspect(&self, caller: &Context, request: Inspect) -> Result<Value> {
        self.inspect_with_host_class(caller, request, None).await
    }

    /// Inspects a stored record, enforcing multi-identity Host `host_class`
    /// scoping on service runs and `HostApplicationRecord` receipts when
    /// `caller.role() == Role::Host` and `host_class` is `Some`
    /// (plan2:AM-24, plan2:MT-14). Single-identity calls (`None`) and all
    /// other roles/kinds remain byte-for-byte unchanged.
    pub async fn inspect_with_host_class(
        &self,
        caller: &Context,
        request: Inspect,
        host_class: Option<&str>,
    ) -> Result<Value> {
        self.authorize_inspector(caller)?;
        identifier(&request.id)?;
        let scoped_host_class = (caller.role() == Role::Host)
            .then_some(host_class)
            .flatten();
        let mut session = self.store.session().await?;
        let value = match request.kind {
            EntityKind::Run => {
                if let Some(archived) = session
                    .valid_archived_service_run(&self.trusted_host, &request.id)
                    .await?
                {
                    caller.owns(&archived.owner)?;
                    if let Some(expected_host_class) = scoped_host_class
                        && archived.host_class.as_deref() != Some(expected_host_class)
                    {
                        return Err(Error::NotFound);
                    }
                    let mut view = json!({
                        "kind": "run",
                        "id": archived.id,
                        "owner": archived.owner,
                        "snapshot_id": archived.snapshot_id,
                        "status": "archived",
                        "source": "trusted_host_snapshot",
                        "created_at": archived.created_at
                    });
                    let diagnostic_id = crate::monitoring::tool_only_diagnostic_id(
                        caller.namespace(),
                        &archived.id,
                    )?;
                    if let Some(diagnostic) =
                        crate::monitoring::load_tool_only_diagnostic_in_session(
                            &mut session,
                            &self.trusted_host,
                            &diagnostic_id,
                            &archived.id,
                        )
                        .await?
                    {
                        view["diagnostic"] = json!({
                            "id": diagnostic.id,
                            "route": diagnostic.route,
                            "consumer": diagnostic.consumer,
                            "state": diagnostic.state,
                            "failure_kind": diagnostic.failure_kind,
                        });
                    }
                    view
                } else if let Some(raw) = session
                    .get::<Value>(caller, SERVICE_RUN_KIND, &request.id)
                    .await?
                {
                    let run: Run = serde_json::from_value(raw).map_err(|_| Error::NotFound)?;
                    caller.owns(&run.owner)?;
                    if let Some(expected_host_class) = scoped_host_class
                        && run.host_class.as_deref() != Some(expected_host_class)
                    {
                        return Err(Error::NotFound);
                    }
                    let mut view = json!({
                        "kind": "run",
                        "id": run.id,
                        "owner": run.owner,
                        "snapshot_id": run.snapshot_id,
                        "status": run.status,
                        "source": run.source,
                        "created_at": run.created_at
                    });
                    let diagnostic_id =
                        crate::monitoring::tool_only_diagnostic_id(caller.namespace(), &run.id)?;
                    if let Some(diagnostic) =
                        crate::monitoring::load_tool_only_diagnostic_in_session(
                            &mut session,
                            &self.trusted_host,
                            &diagnostic_id,
                            &run.id,
                        )
                        .await?
                    {
                        view["diagnostic"] = json!({
                            "id": diagnostic.id,
                            "route": diagnostic.route,
                            "consumer": diagnostic.consumer,
                            "state": diagnostic.state,
                            "failure_kind": diagnostic.failure_kind,
                        });
                    }
                    view
                } else {
                    self.inspect_trace_authority(caller, &mut session, &request.id)
                        .await?
                }
            }
            EntityKind::Feedback => {
                owned_value::<FeedbackRecord>(caller, &mut session, "feedback", &request.id).await?
            }
            EntityKind::Candidate => {
                owned_value::<Candidate>(caller, &mut session, "candidate", &request.id).await?
            }
            EntityKind::Job => owned_value::<Job>(caller, &mut session, "job", &request.id).await?,
            EntityKind::Release => {
                owned_value::<Release>(caller, &mut session, "release", &request.id).await?
            }
            EntityKind::Receipt => {
                let raw: Value = session.need(caller, "receipt", &request.id).await?;
                if raw.get("schema_version").is_some() {
                    if caller.role() == Role::Agent {
                        return Err(Error::NotFound);
                    }
                    let record = serde_json::from_value::<HostApplicationRecord>(raw.clone())
                        .map_err(|_| Error::NotFound)?;
                    if let Some(expected_host_class) = scoped_host_class {
                        if let Some(archived) = session
                            .valid_archived_service_run(&self.trusted_host, &record.run_id)
                            .await?
                        {
                            if archived.host_class.as_deref() != Some(expected_host_class) {
                                return Err(Error::NotFound);
                            }
                        } else {
                            let run_raw: Value = session
                                .get(&self.trusted_host, SERVICE_RUN_KIND, &record.run_id)
                                .await?
                                .ok_or(Error::NotFound)?;
                            let run: Run =
                                serde_json::from_value(run_raw).map_err(|_| Error::NotFound)?;
                            if run.id != record.run_id
                                || run.source != "trusted_host_snapshot"
                                || run.host_class.as_deref() != Some(expected_host_class)
                            {
                                return Err(Error::NotFound);
                            }
                        }
                    }
                    raw
                } else {
                    owned_value_from::<Receipt>(caller, raw)?
                }
            }
            EntityKind::Improvement => {
                owned_value::<Improvement>(caller, &mut session, "improvement", &request.id).await?
            }
        };
        session.commit().await?;
        Ok(value)
    }

    fn authorize_inspector(&self, caller: &Context) -> Result<()> {
        caller.require(&[Role::Agent, Role::Host, Role::Admin])?;
        if caller.namespace() != self.trusted_host.namespace() {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    async fn inspect_trace_authority(
        &self,
        caller: &Context,
        session: &mut evo_storage::Session,
        id: &str,
    ) -> Result<Value> {
        if caller.role() == Role::Agent {
            return Err(Error::NotFound);
        }
        let raw: Value = session.need(caller, "run", id).await?;
        if raw.get("schema_version").and_then(Value::as_str) != Some("rsia.optimization.source.v1")
        {
            return Ok(json!({
                "kind": "run",
                "id": id,
                "authority": "unverified_legacy",
                "usable_as_trusted_source": false
            }));
        }
        let authority = load_stored_source(session, caller, id).await?;
        Ok(json!({
            "kind": "run",
            "id": authority.record.id,
            "authority": "trusted_host",
            "usable_as_trusted_source": true,
            "parent_family": authority.record.parent_family,
            "task_origin": authority.record.task_origin,
            "execution_attestation": authority.record.execution_attestation,
            "purpose": authority.record.purpose,
            "source_digest": authority.trace.source_digest,
            "outcome": authority.trace.outcome
        }))
    }

    /// Returns the persisted `(host_class, ingress)` of a prepare service run
    /// from its stored `Run` object body without consulting any identity file
    /// (plan2:AM-24, plan2:AM-42, plan2:MT-14, plan2:RV-87).
    pub async fn run_host_scope(&self, caller: &Context, run_id: &str) -> Result<RunHostScope> {
        self.authorize_host_caller(caller)?;
        identifier(run_id)?;
        let mut session = self.store.session().await?;
        if let Some(archived) = session
            .valid_archived_service_run(&self.trusted_host, run_id)
            .await?
        {
            session.commit().await?;
            return Ok(RunHostScope {
                host_class: archived.host_class,
                ingress: map_storage_ingress(archived.ingress),
            });
        }
        let raw: Value = session
            .get(&self.trusted_host, SERVICE_RUN_KIND, run_id)
            .await?
            .ok_or(Error::NotFound)?;
        let run: Run = serde_json::from_value(raw).map_err(|_| Error::NotFound)?;
        if run.id != run_id || run.source != "trusted_host_snapshot" {
            return Err(Error::NotFound);
        }
        session.commit().await?;
        Ok(RunHostScope {
            host_class: run.host_class,
            ingress: run.ingress,
        })
    }

    pub async fn read_run_snapshot(
        &self,
        caller: &Context,
        run_id: &str,
    ) -> Result<RunApplicationSnapshot> {
        self.authorize_host_caller(caller)?;
        ReleaseStore::validate_run_snapshot_live(&self.trusted_host, &self.store, run_id).await
    }

    pub async fn record_trace(
        &self,
        caller: &Context,
        authority: &StoredTraceAuthority,
    ) -> Result<()> {
        self.record_trace_with_attribution(caller, authority, None)
            .await
    }

    /// Validates and persists a trusted host trace with optional multi-identity
    /// [`evo_core::HostAttribution`] metadata, enforcing request constraints,
    /// session capture header and echo-tag rules, and check order
    /// (plan2:AM-32, plan2:AM-42, plan2:AM-57, plan2:D-97, plan2:D-120,
    /// plan2:D-121, plan2:MT-14).
    pub async fn record_trace_with_attribution(
        &self,
        caller: &Context,
        authority: &StoredTraceAuthority,
        attribution: Option<&evo_core::HostAttribution>,
    ) -> Result<()> {
        self.authorize_host_caller(caller)?;
        if let Some(attr) = attribution {
            attr.validate()?;
        }
        if authority.trace.diagnosis.is_some() {
            return Err(Error::Invalid("host trace cannot carry diagnosis".into()));
        }
        evo_core::text(&authority.trace.excerpt, "trace excerpt", 16 * 1024)?;
        let capture_header = if authority.record.parent_family == CAPTURE_PARENT_FAMILY {
            if crate::memory_extract::echo::contains_wrapper_tag(&authority.trace.excerpt) {
                return Err(Error::Invalid(
                    "session trace excerpt contains forbidden wrapper tag".into(),
                ));
            }
            Some(parse_capture_source_header(authority)?)
        } else {
            None
        };
        authority.validate()?;

        let mut session = self.store.session().await?;
        if session
            .get::<Value>(&self.trusted_host, "tombstone", &authority.record.id)
            .await?
            .is_some()
        {
            return Err(Error::Forbidden);
        }
        if session
            .get::<Value>(&self.trusted_host, "run", &authority.record.id)
            .await?
            .is_some()
        {
            let old =
                load_stored_source(&mut session, &self.trusted_host, &authority.record.id).await?;
            if fingerprint(&old)? != fingerprint(authority)? {
                return Err(Error::Conflict("immutable source authority differs".into()));
            }
            session.commit().await?;
            return Ok(());
        }

        let mut effective_attribution = attribution.cloned();
        if let Some(header) = capture_header {
            if let Some(archived) = session
                .valid_archived_service_run(&self.trusted_host, &header.run_id)
                .await?
            {
                if archived.session_id.as_deref() != Some(header.session_id.as_str()) {
                    return Err(Error::NotFound);
                }
                if let Some(attr) = effective_attribution.as_ref()
                    && archived.host_class.as_deref() != Some(attr.actor_host_class.as_str())
                {
                    return Err(Error::NotFound);
                }
                crate::revocation_gate::ensure_dependencies_live(
                    &self.trusted_host,
                    &mut session,
                    &[(SERVICE_RUN_KIND.into(), header.run_id.clone())],
                    "session trace",
                )
                .await?;
                return Err(Error::Conflict("run_archived".into()));
            }
            let raw: Value = session
                .get(&self.trusted_host, SERVICE_RUN_KIND, &header.run_id)
                .await?
                .ok_or(Error::NotFound)?;
            let run: Run = serde_json::from_value(raw).map_err(|_| Error::NotFound)?;
            if run.id != header.run_id
                || run.source != "trusted_host_snapshot"
                || run.session_id.as_deref() != Some(header.session_id.as_str())
            {
                return Err(Error::NotFound);
            }
            if let Some(attr) = effective_attribution.as_mut() {
                if run.host_class.as_deref() != Some(attr.actor_host_class.as_str()) {
                    return Err(Error::NotFound);
                }
                if run.ingress.is_some() {
                    attr.source_ingress = run.ingress;
                }
            }
        }

        store_trace_authority_in_session(
            &mut session,
            &self.trusted_host,
            authority,
            effective_attribution.as_ref(),
        )
        .await?;
        session.commit().await
    }

    /// Capture a service run's authenticated service-success facts exactly once:
    /// the source id is fixed per (namespace, run), so a replay over the same
    /// facts returns the same immutable source, and a later capture after new
    /// facts is the `immutable source authority differs` conflict, never a
    /// second source or a rewrite. This is not a dialogue recorder, Native
    /// writer, Skill-use receipt, feedback verification or score.
    pub async fn record_service_facts(
        &self,
        caller: &Context,
        service_run_id: &str,
    ) -> Result<StoredTraceAuthority> {
        self.authorize_host_caller(caller)?;
        identifier(service_run_id)?;
        let mut session = self.store.session().await?;
        let row = session
            .object_row(caller, SERVICE_RUN_KIND, service_run_id)
            .await?
            .ok_or(Error::NotFound)?;
        if let Some(archived) = session
            .valid_archived_service_run(&self.trusted_host, service_run_id)
            .await?
        {
            if row.owner != archived.owner {
                return Err(Error::Conflict("service run binding differs".into()));
            }
            let snapshot = ReleaseStore::validate_run_snapshot_live_in_session(
                &self.trusted_host,
                &mut session,
                service_run_id,
            )
            .await?;
            if snapshot.id != archived.snapshot_id {
                return Err(Error::Conflict("service run snapshot differs".into()));
            }
            crate::revocation_gate::ensure_dependencies_live(
                &self.trusted_host,
                &mut session,
                &[(SERVICE_RUN_KIND.into(), service_run_id.into())],
                "service fact source",
            )
            .await?;
            return Err(Error::Conflict("run_archived".into()));
        }
        let run: Run = serde_json::from_str(&row.body)
            .map_err(|_| Error::Conflict("invalid service run".into()))?;
        if run.id != service_run_id
            || row.owner != run.owner
            || run.source != "trusted_host_snapshot"
        {
            return Err(Error::Conflict("service run binding differs".into()));
        }
        let snapshot = ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            service_run_id,
        )
        .await?;
        if snapshot.id != run.snapshot_id {
            return Err(Error::Conflict("service run snapshot differs".into()));
        }
        crate::revocation_gate::ensure_dependencies_live(
            &self.trusted_host,
            &mut session,
            &[(SERVICE_RUN_KIND.into(), service_run_id.into())],
            "service fact source",
        )
        .await?;
        let facts = session
            .service_success_facts(caller, service_run_id)
            .await?;
        if facts.iter().any(|(actor, _)| actor != &run.owner) {
            return Err(Error::Conflict(
                "service facts belong to another caller".into(),
            ));
        }
        let authority = crate::evidence::service_fact_authority(
            caller.namespace(),
            service_run_id,
            facts.into_iter().map(|(_, fact)| fact).collect(),
        )?;
        crate::evidence::store_trace_authority_in_session(
            &mut session,
            &self.trusted_host,
            &authority,
            None,
        )
        .await?;
        session
            .put_edge(
                caller,
                "run",
                &authority.record.id,
                SERVICE_RUN_KIND,
                service_run_id,
            )
            .await?;
        session.commit().await?;
        Ok(authority)
    }

    pub async fn record_application(
        &self,
        caller: &Context,
        run_id: &str,
        evidence: TrustedHostExecutionEvidence,
    ) -> Result<HostApplicationRecord> {
        self.record_application_with_attribution(caller, run_id, evidence, None)
            .await
    }

    fn validate_application_evidence(
        &self,
        snapshot: &crate::release_store::LoadedRunApplicationSnapshot,
        evidence: &TrustedHostExecutionEvidence,
    ) -> Result<(String, Option<AppliedReceipt>)> {
        let actual_request_digest =
            snapshot.applied_request_digest(&evidence.actual_request_material)?;
        if actual_request_digest != snapshot.request_digest
            || evidence.actual_request_material != snapshot.request_material
            || evidence.environment_digest != snapshot.environment_digest
            || evidence.host_surface_digest != snapshot.host_surface_digest
            || evidence.host_capabilities_digest != snapshot.host_capabilities_digest
        {
            return Err(Error::Conflict(
                "actual applied request differs from frozen run".into(),
            ));
        }
        let expected_receipt = match &snapshot.bundle_digest {
            Some(bundle_digest) => {
                let receipt = AppliedReceipt {
                    offered: evidence.offered.clone(),
                    attached: evidence.attached.clone(),
                    used: evidence.used.clone(),
                    verified_benefit: Vec::new(),
                    bundle_digest: bundle_digest.clone(),
                    request_digest: actual_request_digest.clone(),
                    capability_level: snapshot.capability_level,
                    truncated: evidence.truncated,
                    attested_by: self.trusted_host.actor().into(),
                };
                receipt.validate()?;
                Some(receipt)
            }
            None => {
                if !evidence.offered.is_empty()
                    || !evidence.attached.is_empty()
                    || !evidence.used.is_empty()
                    || evidence.execution_receipt_id.is_some()
                {
                    return Err(Error::Invalid(
                        "zero-skill baseline cannot claim application".into(),
                    ));
                }
                None
            }
        };
        Ok((actual_request_digest, expected_receipt))
    }

    pub async fn record_application_with_attribution(
        &self,
        caller: &Context,
        run_id: &str,
        evidence: TrustedHostExecutionEvidence,
        attribution: Option<&evo_core::HostAttribution>,
    ) -> Result<HostApplicationRecord> {
        self.authorize_host_caller(caller)?;
        if let Some(attr) = attribution {
            attr.validate()?;
        }
        identifier(run_id)?;
        let _guard = self.application_lock.lock().await;
        let id = format!("host-application-{run_id}");
        let mut session = self.store.session().await?;
        let snapshot = ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            run_id,
        )
        .await?;
        crate::revocation_gate::ensure_dependencies_live(
            &self.trusted_host,
            &mut session,
            &[(SERVICE_RUN_KIND.into(), run_id.into())],
            "host application",
        )
        .await?;
        if let Some(existing) = session
            .get::<HostApplicationRecord>(&self.trusted_host, "receipt", &id)
            .await?
        {
            let (actual_request_digest, expected_receipt) =
                self.validate_application_evidence(&snapshot, &evidence)?;
            let same = existing.actual_request_digest == actual_request_digest
                && existing.execution_receipt_id == evidence.execution_receipt_id
                && fingerprint(&existing.receipt)? == fingerprint(&expected_receipt)?;
            session.commit().await?;
            if same {
                #[cfg(test)]
                self.run_before_application_write_hook().await;
                return ReleaseStore::record_applied_request_with_attribution(
                    &self.trusted_host,
                    &self.store,
                    run_id,
                    evidence,
                    attribution,
                )
                .await;
            }
            return Err(Error::Conflict(
                "run application already recorded with different evidence".into(),
            ));
        }
        if let Some(archived) = session
            .valid_archived_service_run(&self.trusted_host, run_id)
            .await?
        {
            if snapshot.id != archived.snapshot_id {
                return Err(Error::Conflict("service run snapshot differs".into()));
            }
            return Err(Error::Conflict("run_archived".into()));
        }
        self.validate_application_evidence(&snapshot, &evidence)?;
        session.commit().await?;
        #[cfg(test)]
        self.run_before_application_write_hook().await;
        ReleaseStore::record_applied_request_with_attribution(
            &self.trusted_host,
            &self.store,
            run_id,
            evidence,
            attribution,
        )
        .await
    }

    async fn projection_skills(&self, snapshot: &RunApplicationSnapshot) -> Result<Vec<Skill>> {
        let Some(release_id) = &snapshot.release_id else {
            if !snapshot.projection.instructions.is_empty() || snapshot.bundle_digest.is_some() {
                return Err(Error::Conflict(
                    "zero-skill snapshot contains an active projection".into(),
                ));
            }
            return Ok(Vec::new());
        };
        let mut session = self.store.session().await?;
        let current_snapshot = ReleaseStore::validate_run_snapshot_live_in_session(
            &self.trusted_host,
            &mut session,
            &snapshot.run_id,
        )
        .await?;
        if fingerprint(&current_snapshot)? != fingerprint(snapshot)? {
            return Err(Error::Conflict("frozen run snapshot changed".into()));
        }
        let release: PersistentRelease = session
            .need(&self.trusted_host, "release", release_id)
            .await?;
        let candidate: ReadCandidate = session
            .need(&self.trusted_host, "artifact", &release.candidate_id)
            .await?;
        candidate.current()?;
        crate::release_store::validate_read_candidate_in_session(
            &mut session,
            &self.trusted_host,
            &candidate,
        )
        .await?;
        session.commit().await?;
        project_current_skill_material(
            &candidate.id,
            candidate.current()?.bundle.clone(),
            snapshot.bundle_digest.as_deref(),
            &snapshot.projection.instructions,
        )
    }
}

// References locate stored facts; neither a prefix nor self-reported feedback
// can establish this cause. Both the initial and cached Skill paths use this gate.
async fn reject_tool_only_skill_evidence(
    session: &mut Session,
    host: &Context,
    run_id: &str,
    evidence_refs: &[String],
) -> Result<()> {
    for id in evidence_refs {
        if crate::monitoring::load_tool_only_diagnostic_in_session(session, host, id, run_id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict("host_capability_tool_only".into()));
        }
        if *id == crate::monitoring::tool_only_diagnostic_id(host.namespace(), run_id)? {
            return Err(Error::NotFound);
        }
    }
    Ok(())
}

// Content projection only. The caller must first reload and validate the real
// release, candidate and original compiler inputs in its Store Session.
fn project_current_skill_material(
    candidate_id: &str,
    bundle: evo_core::contract::ResolvedBundleV3,
    expected_digest: Option<&str>,
    instructions: &[String],
) -> Result<Vec<Skill>> {
    crate::compiler::ReadBundle::from_current(bundle.clone())?.validate_identity()?;
    if expected_digest != Some(bundle.digest.as_str()) {
        return Err(Error::Conflict(
            "prepared projection bundle identity changed".into(),
        ));
    }
    let expected = if bundle.skill.content.is_empty() && bundle.skill.applicability.is_empty() {
        Vec::new()
    } else {
        vec![bundle.skill.content.clone()]
    };
    if instructions != expected {
        return Err(Error::Conflict(
            "prepared projection differs from the active bundle".into(),
        ));
    }
    if expected.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![Skill {
        id: candidate_id.into(),
        digest: hash(bundle.skill.content.as_bytes()),
        content: bundle.skill.content,
        applicability: bundle.skill.applicability,
        counterexample: bundle.skill.counterexample,
    }])
}

/// A feedback or candidate record to build on. The placeholder that a
/// revocation cleanup left in its place is refused by name, to its owner only.
async fn live_record<T: serde::de::DeserializeOwned>(
    session: &mut Session,
    caller: &Context,
    kind: &str,
    id: &str,
) -> Result<Option<T>> {
    let Some(row) = session.object_row(caller, kind, id).await? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&row.body).map_err(|_| Error::Internal)?;
    if value["schema_version"] == "rsia.redacted.v1" {
        caller.owns(&row.owner)?;
        return Err(Error::Conflict(format!("{kind} {id} was revoked")));
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| Error::Internal)
}

async fn owned_value<T>(
    caller: &Context,
    session: &mut evo_storage::Session,
    kind: &str,
    id: &str,
) -> Result<Value>
where
    T: serde::de::DeserializeOwned + Serialize + OwnedRecord,
{
    let raw: Value = session.need(caller, kind, id).await?;
    owned_value_from::<T>(caller, raw)
}

fn owned_value_from<T>(caller: &Context, raw: Value) -> Result<Value>
where
    T: serde::de::DeserializeOwned + Serialize + OwnedRecord,
{
    if caller.role() == Role::Agent {
        let owner = raw
            .get("owner")
            .and_then(Value::as_str)
            .ok_or(Error::NotFound)?;
        caller.owns(owner)?;
    }
    let record: T = serde_json::from_value(raw).map_err(|_| Error::NotFound)?;
    caller.owns(record.owner())?;
    serde_json::to_value(record).map_err(|_| Error::Internal)
}

trait OwnedRecord {
    fn owner(&self) -> &str;
}

impl OwnedRecord for FeedbackRecord {
    fn owner(&self) -> &str {
        &self.owner
    }
}
impl OwnedRecord for Candidate {
    fn owner(&self) -> &str {
        &self.owner
    }
}

impl OwnedRecord for Job {
    fn owner(&self) -> &str {
        &self.owner
    }
}
impl OwnedRecord for Release {
    fn owner(&self) -> &str {
        &self.owner
    }
}
impl OwnedRecord for Receipt {
    fn owner(&self) -> &str {
        &self.owner
    }
}
impl OwnedRecord for Improvement {
    fn owner(&self) -> &str {
        &self.owner
    }
}

fn map_storage_ingress(
    ingress: Option<evo_storage::revocation::ServiceRunIngress>,
) -> Option<evo_core::ServiceRunIngress> {
    ingress.map(|ing| match ing {
        evo_storage::revocation::ServiceRunIngress::Http => evo_core::ServiceRunIngress::Http,
        evo_storage::revocation::ServiceRunIngress::McpBridge => {
            evo_core::ServiceRunIngress::McpBridge
        }
    })
}

/// Returns `Err(Error::Conflict("run_archived"))` (410) when `run_id` has been
/// archived in place to `rsia.service_run_archive.v1` (plan2:A1-17, plan2:D-84,
/// plan2:RV-61). Cross-agent callers still get `NotFound` without leaking existence.
async fn refuse_archived_service_run(
    session: &mut Session,
    trusted_host: &Context,
    caller: &Context,
    run_id: &str,
) -> Result<()> {
    let Some(archived) = session
        .valid_archived_service_run(trusted_host, run_id)
        .await?
    else {
        return Ok(());
    };
    caller.owns(&archived.owner)?;
    crate::revocation_gate::ensure_dependencies_live(
        trusted_host,
        session,
        &[(SERVICE_RUN_KIND.into(), run_id.into())],
        "service run",
    )
    .await?;
    Err(Error::Conflict("run_archived".into()))
}

/// Checks `service.prepare` idempotency using the existing payload-first order
/// (plan2:RV-60). When a matching-payload replay hits a redacted entry whose
/// service run was archived (rather than revoked), returns `run_archived` (410).
async fn cached_prepare_or_archived<A: Serialize>(
    session: &mut Session,
    trusted_host: &Context,
    caller: &Context,
    request_key: &str,
    operation: &A,
    run_id: &str,
) -> Result<Option<Prepared>> {
    match session
        .cached::<Prepared, _>(caller, "service.prepare", request_key, operation)
        .await
    {
        Ok(cached) => Ok(cached),
        Err(Error::Conflict(message))
            if message == "subject was deleted; request cannot be replayed" =>
        {
            refuse_archived_service_run(session, trusted_host, caller, run_id).await?;
            Err(Error::Conflict(message))
        }
        Err(error) => Err(error),
    }
}

/// A revocation tombstone is keyed by id alone: never create a service run under
/// the id of a trusted run or of a tombstone. A memory record has an id of
/// another form (plan2:D-104).
async fn refuse_taken_run_id(session: &mut Session, caller: &Context, id: &str) -> Result<()> {
    if session
        .get::<serde_json::Value>(caller, "tombstone", id)
        .await?
        .is_some()
    {
        return Err(Error::Forbidden);
    }
    if session
        .registered_revocable_source(
            caller,
            evo_core::evidence::RevocableSourceKind::TrustedRun,
            id,
        )
        .await?
    {
        return Err(Error::Conflict(format!(
            "service run {id} cannot be created: a run already has this id \
             (a revocation tombstone is keyed by id)"
        )));
    }
    Ok(())
}

fn stable_id(prefix: &str, parts: &[&str]) -> String {
    let digest = hash(parts.join("\0").as_bytes());
    format!("{prefix}-{}", &digest[..24])
}

fn ensure_unique(values: &[String], message: &str) -> Result<()> {
    let unique = values.iter().collect::<std::collections::BTreeSet<_>>();
    if unique.len() != values.len() {
        return Err(Error::Conflict(message.into()));
    }
    Ok(())
}

#[cfg(test)]
mod current_projection_controls {
    use super::*;
    #[test]
    fn current_bundle_projection_keeps_complete_v3_skill_material() {
        let (bundle, _legacy) =
            crate::compiler::current_carrier_content_controls::content_bundles();
        let wire = serde_json::to_vec(&bundle).unwrap();
        let projected = project_current_skill_material(
            "content-candidate",
            bundle.clone(),
            Some(&bundle.digest),
            std::slice::from_ref(&bundle.skill.content),
        )
        .unwrap();
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].id, "content-candidate");
        assert_eq!(projected[0].digest, hash(bundle.skill.content.as_bytes()));
        assert_eq!(projected[0].content, bundle.skill.content);
        assert_eq!(projected[0].applicability, bundle.skill.applicability);
        assert_eq!(projected[0].counterexample, bundle.skill.counterexample);
        assert_eq!(serde_json::to_vec(&bundle).unwrap(), wire);
        assert!(
            matches!(project_current_skill_material("content-candidate", bundle.clone(), Some(&hash(b"another bundle")), std::slice::from_ref(&bundle.skill.content)),
            Err(Error::Conflict(reason)) if reason == "prepared projection bundle identity changed")
        );
        assert!(
            matches!(project_current_skill_material("content-candidate", bundle.clone(), Some(&bundle.digest), &["changed projection".into()]),
            Err(Error::Conflict(reason)) if reason == "prepared projection differs from the active bundle")
        );
        let mut tampered = bundle.clone();
        tampered.skill.counterexample.push_str(" changed");
        assert!(
            project_current_skill_material(
                "content-candidate",
                tampered,
                Some(&bundle.digest),
                std::slice::from_ref(&bundle.skill.content)
            )
            .is_err()
        );
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum PrepareOperationOriginal<'a> {
    Legacy(PrepareOperation<'a>),
    Complete(CompletePrepareOperation<'a>),
}
enum PrepareConfigOriginal<'a> {
    Legacy(&'a HostPrepareConfig),
    Complete(&'a CompleteHostPrepareConfig),
}
struct PrepareConfiguration<'a> {
    original: PrepareConfigOriginal<'a>,
    view: PrepareConfigurationView,
}
struct PrepareConfigurationView {
    profile_id: String,
    system_snapshot: evo_core::contract::LoadedSystemSnapshot,
    host_surface_id: String,
    host_capabilities: evo_core::contract::HostCapabilities,
    evolution_enabled: bool,
    capability_level: CapabilityLevel,
}
impl<'a> PrepareConfiguration<'a> {
    fn legacy(c: &'a HostPrepareConfig) -> Self {
        Self {
            original: PrepareConfigOriginal::Legacy(c),
            view: PrepareConfigurationView {
                profile_id: c.profile_id.clone(),
                system_snapshot: c.system_snapshot.clone().into(),
                host_surface_id: c.host_surface_id.clone(),
                host_capabilities: c.host_capabilities.clone(),
                evolution_enabled: c.evolution_enabled,
                capability_level: c.capability_level,
            },
        }
    }
    fn complete(c: &'a CompleteHostPrepareConfig) -> Self {
        Self {
            original: PrepareConfigOriginal::Complete(c),
            view: PrepareConfigurationView {
                profile_id: c.profile_id.clone(),
                system_snapshot: c.system_snapshot.clone().into(),
                host_surface_id: c.host_surface_id.clone(),
                host_capabilities: c.host_capabilities.clone(),
                evolution_enabled: c.evolution_enabled,
                capability_level: c.capability_level,
            },
        }
    }
    fn validate(&self) -> Result<()> {
        match self.original {
            PrepareConfigOriginal::Legacy(c) => c.validate(),
            PrepareConfigOriginal::Complete(c) => c.validate(),
        }
    }
    fn operation<'b>(&'b self, r: &'b evo_core::Prepare) -> PrepareOperationOriginal<'b> {
        match self.original {
            PrepareConfigOriginal::Legacy(c) => {
                PrepareOperationOriginal::Legacy(PrepareOperation {
                    request: r,
                    config: c,
                })
            }
            PrepareConfigOriginal::Complete(c) => {
                PrepareOperationOriginal::Complete(CompletePrepareOperation {
                    schema_version: "rsia.prepare_operation.v3",
                    request: r,
                    config: c,
                })
            }
        }
    }
    fn run_component(&self) -> &'static str {
        match self.original {
            PrepareConfigOriginal::Legacy(_) => "prepare",
            PrepareConfigOriginal::Complete(_) => "prepare.v3",
        }
    }
    fn matches(&self, run: &RunApplicationSnapshot) -> Result<()> {
        if run.profile_id != self.profile_id
            || run.host_surface_id != self.host_surface_id
            || fingerprint(&run.system_snapshot)? != fingerprint(&self.system_snapshot)?
            || run.host_capabilities_digest != fingerprint(&self.host_capabilities)?
            || run.evolution_enabled != self.evolution_enabled
            || run.capability_level != self.capability_level
            || (self.system_snapshot.complete().is_some() != run.current_v3().is_some())
        {
            return Err(Error::Conflict("configured live run source differs".into()));
        }
        Ok(())
    }
}
impl std::ops::Deref for PrepareConfiguration<'_> {
    type Target = PrepareConfigurationView;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}

#[cfg(test)]
mod tool_only_service_controls {
    use super::*;
    use crate::release_store::{AppliedRequestMaterial, RunApplicationSnapshotV2};
    use evo_core::contract::{HostCapabilities, RunProjection, SystemSnapshot};
    use evo_core::{ArtifactKind, Outcome, now};

    struct Component {
        _dir: tempfile::TempDir,
        service: HostService,
        host: Context,
        agent: Context,
        run: Run,
        snapshot: RunApplicationSnapshot,
        application: HostApplicationRecord,
    }
    impl Component {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("service-component.sqlite3"))
                .await
                .unwrap();
            let host = Context::new("service-component", "actual-host-writer", Role::Host).unwrap();
            let agent = Context::new("service-component", "run-owner-agent", Role::Agent).unwrap();
            let system = SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "component-profile".into(),
                host_id: "software-host".into(),
                host_version: "1".into(),
                model_id: "disabled".into(),
                tools: vec!["fs_read".into()],
                mandatory_context_digest: hash(b"component mandatory"),
            };
            let caps = HostCapabilities {
                available: Default::default(),
                granted: Default::default(),
            };
            let material = AppliedRequestMaterial {
                mandatory_context_digest: system.mandatory_context_digest.clone(),
                task_input_digest: hash(b"component task"),
                instructions: vec!["given frozen legacy component offering".into()],
                tools: system.tools.clone(),
            };
            let request_digest = fingerprint(&material).unwrap();
            let bundle_digest = hash(b"given legacy component bundle");
            let original = RunApplicationSnapshotV2 {
                id: "run-snapshot-component-run".into(),
                schema_version: "rsia.run_application.v2".into(),
                run_id: "component-run".into(),
                profile_id: system.profile_id.clone(),
                pointer_epoch: 0,
                release_id: None,
                bundle_digest: Some(bundle_digest.clone()),
                environment_digest: system.digest().unwrap(),
                system_snapshot: system,
                host_surface_id: "component-surface".into(),
                host_surface_digest: hash(b"given component surface"),
                host_capabilities_digest: fingerprint(&caps).unwrap(),
                host_capabilities: caps,
                projection: RunProjection {
                    bundle_digest: bundle_digest.clone(),
                    instructions: material.instructions.clone(),
                    tools: material.tools.clone(),
                },
                request_material: material,
                request_digest: request_digest.clone(),
                capability_level: CapabilityLevel::ToolOnly,
                evolution_enabled: true,
            };
            let snapshot: RunApplicationSnapshot =
                serde_json::from_value(serde_json::to_value(original).unwrap()).unwrap();
            assert!(
                snapshot.current_v3().is_none(),
                "component premises must stay legacy; no Active/P authority is seeded"
            );
            let application = HostApplicationRecord {
                id: "given-component-application".into(),
                schema_version: "rsia.host_application.v1".into(),
                run_id: snapshot.run_id.clone(),
                release_id: None,
                actual_request_digest: request_digest.clone(),
                execution_receipt_id: None,
                receipt: Some(AppliedReceipt {
                    offered: vec!["component-skill".into()],
                    attached: vec![],
                    used: vec![],
                    verified_benefit: vec![],
                    bundle_digest,
                    request_digest,
                    capability_level: CapabilityLevel::ToolOnly,
                    truncated: false,
                    attested_by: host.actor().into(),
                }),
            };
            let run = Run {
                id: snapshot.run_id.clone(),
                owner: agent.actor().into(),
                goal: "component given facts".into(),
                snapshot_id: snapshot.id.clone(),
                improver_version: "unavailable".into(),
                capabilities: vec![],
                status: "prepared".into(),
                source: "software_component_precondition".into(),
                created_at: now().unwrap(),
                host_class: None,
                ingress: None,
                host_registration: None,
                session_id: None,
                host_model: None,
                eval_arm_sha256: None,
            };
            let mut session = store.session().await.unwrap();
            session
                .put(&host, "artifact", &snapshot.id, host.actor(), &snapshot)
                .await
                .unwrap();
            crate::formal_authority::attest_content(
                &mut session,
                &host,
                "artifact",
                &snapshot.id,
                &snapshot,
            )
            .await
            .unwrap();
            session
                .put(
                    &host,
                    "receipt",
                    &application.id,
                    host.actor(),
                    &application,
                )
                .await
                .unwrap();
            crate::formal_authority::attest_content(
                &mut session,
                &host,
                "receipt",
                &application.id,
                &application,
            )
            .await
            .unwrap();
            session
                .put(&agent, SERVICE_RUN_KIND, &run.id, agent.actor(), &run)
                .await
                .unwrap();
            session
                .put_edge(&agent, SERVICE_RUN_KIND, &run.id, "artifact", &snapshot.id)
                .await
                .unwrap();
            session.commit().await.unwrap();
            let service = HostService::new(store, host.clone()).unwrap();
            Self {
                _dir: dir,
                service,
                host,
                agent,
                run,
                snapshot,
                application,
            }
        }
        async fn record(&self) -> String {
            let mut session = self.service.store.session().await.unwrap();
            crate::monitoring::record_tool_only_diagnostic_in_session(
                &mut session,
                &self.host,
                &self.snapshot,
                &self.application,
            )
            .await
            .unwrap();
            session.commit().await.unwrap();
            crate::monitoring::tool_only_diagnostic_id(self.host.namespace(), &self.run.id).unwrap()
        }
    }

    #[tokio::test]
    async fn diagnostic_reference_blocks_new_and_cached_skill_proposals() {
        let fixture = Component::new().await;
        let id = fixture.record().await;
        let request = Proposal {
            request_key: "component-proposal".into(),
            run_id: fixture.run.id.clone(),
            kind: ArtifactKind::Skill,
            parent_snapshot: fixture.run.snapshot_id.clone(),
            hypothesis: "component hypothesis".into(),
            applicability: "component scope".into(),
            counterexample: "a different environment".into(),
            content: "component proposed content".into(),
            evidence_refs: vec![id],
            required_capabilities: vec![],
            dependencies: vec![],
        };
        let mut session = fixture.service.store.session().await.unwrap();
        // Exercise the shared production gate at the new-write point, with
        // source premises stated above rather than a fabricated Current prepare.
        assert!(
            matches!(reject_tool_only_skill_evidence(&mut session, &fixture.host, &fixture.run.id, &request.evidence_refs).await,
            Err(Error::Conflict(reason)) if reason == "host_capability_tool_only")
        );
        assert_eq!(
            session
                .namespace_object_count(&fixture.agent, "candidate")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            session
                .namespace_object_count(&fixture.agent, "capability_request")
                .await
                .unwrap(),
            0
        );
        // Given an old proposed/cache record, the identical shared gate is also
        // required before returning it; this is a cache-consumer component test.
        let cached = Candidate {
            id: "given-cached-candidate".into(),
            owner: fixture.agent.actor().into(),
            digest: fingerprint(&request).unwrap(),
            proposal: request.clone(),
            state: CandidateState::Proposed,
            improver_version: "unavailable".into(),
            evaluation_id: None,
            approved_by: None,
            created_at: now().unwrap(),
        };
        session
            .put(
                &fixture.agent,
                "candidate",
                &cached.id,
                fixture.agent.actor(),
                &cached,
            )
            .await
            .unwrap();
        session
            .cache(
                &fixture.agent,
                "service.propose",
                &request.request_key,
                &request,
                &cached.id,
                &cached,
            )
            .await
            .unwrap();
        let replay: Candidate = session
            .cached(
                &fixture.agent,
                "service.propose",
                &request.request_key,
                &request,
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(reject_tool_only_skill_evidence(&mut session, &fixture.host, &replay.proposal.run_id, &replay.proposal.evidence_refs).await,
            Err(Error::Conflict(reason)) if reason == "host_capability_tool_only")
        );
        let mut changed = request.clone();
        changed.content.push_str(" changed");
        assert!(matches!(
            session
                .cached::<Candidate, _>(
                    &fixture.agent,
                    "service.propose",
                    &request.request_key,
                    &changed
                )
                .await,
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            session
                .namespace_object_count(&fixture.agent, "candidate")
                .await
                .unwrap(),
            1
        );
        session.commit().await.unwrap();
    }

    #[tokio::test]
    async fn inspect_tool_only_diagnostic_is_owned_and_retained() {
        let fixture = Component::new().await;
        let inspect = Inspect {
            kind: EntityKind::Run,
            id: fixture.run.id.clone(),
        };
        let original = fixture
            .service
            .inspect(&fixture.agent, inspect.clone())
            .await
            .unwrap();
        assert_eq!(
            original,
            json!({"kind":"run","id":fixture.run.id,"owner":fixture.run.owner,"snapshot_id":fixture.run.snapshot_id,
            "status":fixture.run.status,"source":fixture.run.source,"created_at":fixture.run.created_at})
        );
        let id = fixture.record().await;
        let mut expected = original;
        expected["diagnostic"] = json!({"id":id,"route":"environment","consumer":"inspect","state":"retained","failure_kind":"host_capability_tool_only"});
        assert_eq!(
            fixture
                .service
                .inspect(&fixture.agent, inspect.clone())
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            fixture
                .service
                .inspect(&fixture.host, inspect.clone())
                .await
                .unwrap(),
            expected
        );
        let other = Context::new(fixture.host.namespace(), "another-agent", Role::Agent).unwrap();
        assert!(matches!(
            fixture.service.inspect(&other, inspect.clone()).await,
            Err(Error::NotFound)
        ));
        let foreign =
            Context::new("foreign-namespace", fixture.agent.actor(), Role::Agent).unwrap();
        assert!(matches!(
            fixture.service.inspect(&foreign, inspect.clone()).await,
            Err(Error::Forbidden)
        ));
        assert_eq!(expected["diagnostic"].as_object().unwrap().len(), 5);
        let wire = fixture
            .service
            .inspect(&fixture.agent, inspect)
            .await
            .unwrap()
            .to_string();
        assert!(!wire.contains(fixture.host.actor()));
        assert!(!wire.contains("snapshot_digest"));
        assert!(!wire.contains("application_id"));
        assert!(!wire.contains("given frozen"));
        let mut session = fixture.service.store.session().await.unwrap();
        let stored: Value = session.need(&fixture.host, "artifact", &id).await.unwrap();
        assert_eq!(stored["state"], "retained");
        session.commit().await.unwrap();
    }

    #[tokio::test]
    async fn normal_feedback_not_selected_and_unknown_keep_original_proposal_rules() {
        let fixture = Component::new().await;
        let mut session = fixture.service.store.session().await.unwrap();
        for case in ["not_selected", "unknown", "truncated"] {
            let mut snapshot = serde_json::to_value(&fixture.snapshot).unwrap();
            let mut application = fixture.application.clone();
            match case {
                "not_selected" => {
                    snapshot["bundle_digest"] = Value::Null;
                    application.receipt = None;
                }
                "unknown" => application.receipt.as_mut().unwrap().offered.clear(),
                "truncated" => application.receipt.as_mut().unwrap().truncated = true,
                _ => unreachable!(),
            }
            let snapshot: RunApplicationSnapshot = serde_json::from_value(snapshot).unwrap();
            crate::monitoring::record_tool_only_diagnostic_in_session(
                &mut session,
                &fixture.host,
                &snapshot,
                &application,
            )
            .await
            .unwrap();
            let id = crate::monitoring::tool_only_diagnostic_id(
                fixture.host.namespace(),
                &snapshot.run_id,
            )
            .unwrap();
            assert!(
                crate::monitoring::load_tool_only_diagnostic_in_session(
                    &mut session,
                    &fixture.host,
                    &id,
                    &snapshot.run_id,
                )
                .await
                .unwrap()
                .is_none(),
                "{case} must not produce a diagnostic"
            );
            assert!(
                matches!(
                    reject_tool_only_skill_evidence(
                        &mut session,
                        &fixture.host,
                        &snapshot.run_id,
                        std::slice::from_ref(&id),
                    )
                    .await,
                    Err(Error::NotFound)
                ),
                "{case} keeps the missing diagnostic reference error"
            );
        }
        // Self-reported wording alone cannot mint a fixed diagnostic or block a
        // normal feedback reference; it retains the original feedback contract.
        let request = Feedback {
            request_key: "ordinary-feedback".into(),
            run_id: fixture.run.id.clone(),
            outcome: Outcome::Failure,
            details: "host_capability_tool_only".into(),
            failure_class: Default::default(),
        };
        let feedback = FeedbackRecord {
            id: "ordinary-feedback".into(),
            owner: fixture.agent.actor().into(),
            request,
            verification: "self_reported_unverified".into(),
        };
        session
            .put(
                &fixture.agent,
                "feedback",
                &feedback.id,
                fixture.agent.actor(),
                &feedback,
            )
            .await
            .unwrap();
        reject_tool_only_skill_evidence(
            &mut session,
            &fixture.host,
            &fixture.run.id,
            std::slice::from_ref(&feedback.id),
        )
        .await
        .unwrap();
        assert_eq!(
            session
                .namespace_object_count(&fixture.agent, "candidate")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            session
                .namespace_object_count(&fixture.agent, "capability_request")
                .await
                .unwrap(),
            0
        );
        session.commit().await.unwrap();
    }

    async fn setup_real_v3_service_run_for_archive_race(
        store: &Store,
        db_path: &std::path::Path,
        ns: &str,
        request_key: &str,
        age_days: i64,
    ) -> (
        HostService,
        Context,
        Context,
        Context,
        String,
        TrustedHostExecutionEvidence,
    ) {
        use evo_core::contract::{
            HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
            ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
            ToolSourceV1,
        };
        use evo_core::prepare_contract::CompleteHostPrepareConfig;
        let admin = Context::new(ns, "admin-1", Role::Admin).unwrap();
        let host = Context::new(ns, "gateway-host", Role::Host).unwrap();
        let agent = Context::new(ns, "agent-1", Role::Agent).unwrap();
        let surface_id = format!("surface-{ns}");
        let need_surface = {
            let mut s = store.session().await.unwrap();
            let missing = s
                .get::<Value>(&admin, "artifact", &surface_id)
                .await
                .unwrap()
                .is_none();
            s.commit().await.unwrap();
            missing
        };
        if need_surface {
            let source = ReviewedHostSourceEnvelopeV1 {
                schema_version: "rsia.host_source_envelope.v1".into(),
                source_kind: "reviewed_fixture".into(),
                source_schema: "rsia.host_reviewed_declarations.v1".into(),
                extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
                original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"none"}}]}"#.into(),
            };
            let registration = HostSurfaceRegistrationV2 {
                adapter_version: "adapter-v1".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "model identity stays host-owned".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            };
            ReleaseStore::register_host_surface_from_source(
                &admin,
                store,
                &surface_id,
                source,
                registration,
                None,
            )
            .await
            .unwrap();
        }

        let service = HostService::new(store.clone(), host.clone()).unwrap();
        let caps = HostCapabilities {
            available: ["fs_read".into()].into_iter().collect(),
            granted: ["fs_read".into()].into_iter().collect(),
        };
        let tool_source = ToolSourceV1 {
            schema_version: TOOL_SOURCE_SCHEMA.into(),
            domain: "mcp_protocol".into(),
            producer_id: "rmcp.ToolRouter.list_all".into(),
            producer_version: "rmcp-3.3.0".into(),
            definitions: serde_json::from_str(include_str!(
                "../tests/fixtures/ag168-actual-mcp-descriptors.json"
            ))
            .unwrap(),
        };
        let tools = tool_source.names().unwrap();
        let system_snapshot = SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: "profile-race".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools,
            tool_source,
            mandatory_context_digest: hash(b"race-mandatory"),
        };
        let cfg = CompleteHostPrepareConfig {
            profile_id: "profile-race".into(),
            system_snapshot,
            host_surface_id: surface_id,
            host_capabilities: caps,
            evolution_enabled: false,
            capability_level: CapabilityLevel::ToolOnly,
        };
        let prepared = service
            .prepare_complete(
                &agent,
                evo_core::Prepare {
                    request_key: request_key.into(),
                    goal: "race fixture goal".into(),
                    capabilities: vec!["fs_read".into()],
                },
                &cfg,
            )
            .await
            .unwrap();
        let run_id = prepared.run.id.clone();

        // Age the service run so `memory.cleanup.run` with `run_archive_after_days = 30` archives it.
        if age_days > 0 {
            let old_ts = evo_core::now().unwrap() - age_days * 86_400;
            let pool =
                evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
                    .await
                    .unwrap();
            let body: String = evo_storage::sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
            )
            .bind(ns)
            .bind(&run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let mut val: Value = serde_json::from_str(&body).unwrap();
            val["created_at"] = json!(old_ts);
            evo_storage::sqlx::query(
                "UPDATE objects SET body=? WHERE namespace=? AND kind='artifact' AND id=?",
            )
            .bind(val.to_string())
            .bind(ns)
            .bind(&run_id)
            .execute(&pool)
            .await
            .unwrap();
            pool.close().await;
        }

        let snapshot = {
            let mut s = store.session().await.unwrap();
            let snap = ReleaseStore::validate_run_snapshot_live_in_session(&host, &mut s, &run_id)
                .await
                .unwrap();
            s.commit().await.unwrap();
            snap
        };
        let evidence = TrustedHostExecutionEvidence {
            actual_request_material: snapshot.request_material.clone(),
            environment_digest: snapshot.environment_digest.clone(),
            host_surface_digest: snapshot.host_surface_digest.clone(),
            host_capabilities_digest: snapshot.host_capabilities_digest.clone(),
            offered: Vec::new(),
            attached: Vec::new(),
            used: Vec::new(),
            truncated: false,
            execution_receipt_id: None,
        };
        (service, admin, host, agent, run_id, evidence)
    }

    async fn archive_old_runs_via_cleanup(store: &Store, admin: &Context, req_key: &str) -> u64 {
        let bank_id = {
            let mut s = store.session().await.unwrap();
            let created = s
                .create_memory_bank(
                    admin,
                    evo_storage::memory::banks::InstanceKind::PersistentDev,
                    &evo_storage::memory::banks::CreateBankRequest {
                        request_key: format!("create-bank-{}", admin.namespace()),
                        repo_id: format!("repo-{}", admin.namespace()),
                        bank_label: "main".into(),
                        data_use: evo_storage::memory::banks::DataUse::Development,
                    },
                )
                .await
                .unwrap();
            s.commit().await.unwrap();
            created.bank_id
        };
        let dispatcher =
            crate::dispatch::ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let crate::dispatch::ManagementOutcome::Job(job) = dispatcher
            .execute(
                admin,
                "memory.cleanup.run",
                json!({
                    "request_key": req_key,
                    "bank_id": bank_id,
                    "receipt_retention_days": 30,
                    "run_archive_after_days": 30,
                }),
            )
            .await
            .unwrap()
        else {
            panic!("expected async cleanup job");
        };
        for _ in 0..200 {
            let view = dispatcher.status_view(admin, &job.id).await.unwrap();
            if view.state == crate::dispatch::ManagementJobState::Succeeded {
                let res = serde_json::to_value(view.result.unwrap()).unwrap();
                return res["runs_archived"].as_u64().unwrap();
            }
            assert_ne!(
                view.state,
                crate::dispatch::ManagementJobState::Failed,
                "cleanup failed: {view:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        panic!("memory.cleanup.run did not complete");
    }

    async fn receipt_and_applied_audit_counts(db_path: &std::path::Path, ns: &str) -> (i64, i64) {
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
                .await
                .unwrap();
        let receipts: i64 = evo_storage::sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace=? AND kind='receipt'",
        )
        .bind(ns)
        .fetch_one(&pool)
        .await
        .unwrap();
        let audits: i64 = evo_storage::sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit WHERE namespace=? AND json_extract(payload, '$.operation')='release.applied_request'",
        )
        .bind(ns)
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        (receipts, audits)
    }

    #[tokio::test]
    async fn record_application_concurrent_archive_between_tx_returns_410_zero_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("race-archive.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ns = "race-arch-ns";
        let (service, admin, host, _agent, run_id, evidence) =
            setup_real_v3_service_run_for_archive_race(&store, &db_path, ns, "prep-race-arch", 45)
                .await;

        let hook_store = store.clone();
        let hook_admin = admin.clone();
        service
            .set_before_application_write_hook(Arc::new(move || {
                let s = hook_store.clone();
                let a = hook_admin.clone();
                Box::pin(async move {
                    let archived = archive_old_runs_via_cleanup(&s, &a, "hook-archive-run").await;
                    assert_eq!(
                        archived, 1,
                        "hook must archive the service run between tx 1 and tx 2"
                    );
                })
            }))
            .await;

        let before = receipt_and_applied_audit_counts(&db_path, ns).await;
        let err = service
            .record_application(&host, &run_id, evidence)
            .await
            .expect_err("concurrent archive between check tx and write tx must return 410");
        assert!(
            matches!(&err, Error::Conflict(code) if code == "run_archived"),
            "expected Conflict(run_archived) (HTTP 410), got {err:?}"
        );
        assert_eq!(
            receipt_and_applied_audit_counts(&db_path, ns).await,
            before,
            "application count and audit rows must remain unchanged on 410 refusal"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn record_application_concurrent_revoke_between_tx_returns_409_zero_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("race-revoke.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ns = "race-rev-ns";
        let (service, admin, host, _agent, run_id, evidence) =
            setup_real_v3_service_run_for_archive_race(&store, &db_path, ns, "prep-race-rev", 0)
                .await;

        // 1) New application: revoke via begin_revoke (tombstone only, snapshot untouched)
        //    in the exact gap between tx 1 and tx 2 -> must return 409 with zero writes.
        let hook_store = store.clone();
        let hook_admin = admin.clone();
        let hook_run_id = run_id.clone();
        service
            .set_before_application_write_hook(Arc::new(move || {
                let s = hook_store.clone();
                let a = hook_admin.clone();
                let rid = hook_run_id.clone();
                Box::pin(async move {
                    evo_storage::lifecycle::LifecycleStore::begin_revoke(
                        &a,
                        &s,
                        evo_storage::lifecycle::TypedObjectRef {
                            kind: SERVICE_RUN_KIND.into(),
                            id: rid,
                        },
                        "concurrent revoke between record_application transactions",
                        100,
                    )
                    .await
                    .unwrap();
                })
            }))
            .await;

        let before = receipt_and_applied_audit_counts(&db_path, ns).await;
        let err = service
            .record_application(&host, &run_id, evidence)
            .await
            .expect_err("concurrent revoke between check tx and write tx must return 409");
        assert!(
            matches!(&err, Error::Conflict(code) if code != "run_archived"),
            "expected revocation 409 Conflict (not run_archived), got {err:?}"
        );
        assert_eq!(
            receipt_and_applied_audit_counts(&db_path, ns).await,
            before,
            "zero writes allowed on concurrent revocation refusal"
        );

        // 2) Pre-recorded application replay: revoke between tx 1 and tx 2 -> 409 beats replay.
        let (service2, admin2, host2, _agent2, run_id2, evidence2) =
            setup_real_v3_service_run_for_archive_race(&store, &db_path, ns, "prep-race-rev-2", 0)
                .await;
        service2
            .record_application(&host2, &run_id2, evidence2.clone())
            .await
            .unwrap();
        let hook_store2 = store.clone();
        let hook_admin2 = admin2.clone();
        let hook_run_id2 = run_id2.clone();
        service2
            .set_before_application_write_hook(Arc::new(move || {
                let s = hook_store2.clone();
                let a = hook_admin2.clone();
                let rid = hook_run_id2.clone();
                Box::pin(async move {
                    evo_storage::lifecycle::LifecycleStore::begin_revoke(
                        &a,
                        &s,
                        evo_storage::lifecycle::TypedObjectRef {
                            kind: SERVICE_RUN_KIND.into(),
                            id: rid,
                        },
                        "concurrent revoke before replay write tx",
                        200,
                    )
                    .await
                    .unwrap();
                })
            }))
            .await;
        let replay_err = service2
            .record_application(&host2, &run_id2, evidence2)
            .await
            .expect_err("revocation must beat identical replay across transactions");
        assert!(
            matches!(&replay_err, Error::Conflict(code) if code != "run_archived"),
            "expected revocation 409 on replay, got {replay_err:?}"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn release_store_record_applied_request_direct_enforces_archive_410_and_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("direct-archive.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let ns = "direct-arch-ns";
        let (_service1, admin, host, _agent1, run_unapplied, evidence_unapplied) =
            setup_real_v3_service_run_for_archive_race(
                &store,
                &db_path,
                ns,
                "prep-direct-unapplied",
                45,
            )
            .await;
        let (_service2, _admin2, _host2, _agent2, run_pre_applied, evidence_pre_applied) =
            setup_real_v3_service_run_for_archive_race(
                &store,
                &db_path,
                ns,
                "prep-direct-preapplied",
                45,
            )
            .await;

        // Record application on `run_pre_applied` BEFORE archiving.
        let recorded = ReleaseStore::record_applied_request_with_attribution(
            &host,
            &store,
            &run_pre_applied,
            evidence_pre_applied.clone(),
            None,
        )
        .await
        .unwrap();

        // Archive both old runs via real `memory.cleanup.run`.
        let archived = archive_old_runs_via_cleanup(&store, &admin, "direct-archive-both").await;
        assert_eq!(archived, 2);

        // 1) Direct write-layer call on archived unapplied run -> 410 `run_archived`, zero writes.
        let before = receipt_and_applied_audit_counts(&db_path, ns).await;
        let err = ReleaseStore::record_applied_request_with_attribution(
            &host,
            &store,
            &run_unapplied,
            evidence_unapplied,
            None,
        )
        .await
        .expect_err("direct write-layer call on archived run must return 410");
        assert!(
            matches!(&err, Error::Conflict(code) if code == "run_archived"),
            "expected Conflict(run_archived), got {err:?}"
        );
        assert_eq!(receipt_and_applied_audit_counts(&db_path, ns).await, before);

        // 2) Direct write-layer identical replay on archived pre-applied run -> Ok(existing).
        let replayed = ReleaseStore::record_applied_request_with_attribution(
            &host,
            &store,
            &run_pre_applied,
            evidence_pre_applied.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(replayed.id, recorded.id);

        // 3) Revoke the archived pre-applied run -> 409 beats both identical replay and 410!
        evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &admin,
            &store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: SERVICE_RUN_KIND.into(),
                id: run_pre_applied.clone(),
            },
            "revoke beats replay and archive at write layer",
            300,
        )
        .await
        .unwrap();
        let rev_err = ReleaseStore::record_applied_request_with_attribution(
            &host,
            &store,
            &run_pre_applied,
            evidence_pre_applied,
            None,
        )
        .await
        .expect_err("revocation must take 409 precedence over replay and archive");
        assert!(
            matches!(&rev_err, Error::Conflict(code) if code != "run_archived"),
            "expected 409 revocation precedence, got {rev_err:?}"
        );

        store.close().await;
    }
}
