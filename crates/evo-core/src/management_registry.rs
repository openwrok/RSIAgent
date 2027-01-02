//! The single typed management-operation registry (plan v4.7 §6.1.2 L799–858,
//! V100.a/e; phase 2 additions: plan2:AM-16).
//!
//! One authoring constant (`MANAGEMENT_CATALOG`) registers every concrete
//! operation name of the §6.1.2 table L815–L846 plus the one named action of
//! the closed control family (`control.review`, cited per §4, §6.5 L949–951
//! and E06), and the phase-2 names, anchored by `plan2_clause`. All name projections — `all_names`, `dispatch_names`,
//! `formal_names`, `offline_names`, the review name and its route — derive
//! from that one catalog, so there is no second fact table that can drift.
//!
//! This module is pure static registration metadata. It grants no authority,
//! creates no handler, job, budget or persistence, and does not claim that any
//! runtime consumes it: the existing seven dispatch handlers, the formal
//! authority commands and the offline restore keep their own real guards.

/// Execution plane of a registered operation (§6.1.2 plane notes L848–858).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Plane {
    /// `rsia serve` `/v1/manage/*` and `rsia manage`.
    Dispatch,
    /// `formal_local_host` Operator/Authority channel and trusted supervisor
    /// commands; never a generic manage call.
    FormalAuthority,
    /// Read-only backup and new-directory restore script.
    OfflineScript,
    /// The health probe routes (plan2:A0A-08); never a manage call and never a
    /// member of `admin_ops`.
    Health,
}

/// Who may execute a registered operation, per its table row. The variants
/// keep the table's conditions typed; none is flattened to a role list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleRequirement {
    /// Explicit Admin.
    Admin,
    /// The registered independent evaluation role.
    Evaluator,
    /// monitoring.environment.record: Host or Admin.
    HostOrAdmin,
    /// job.status/job.cancel: the job's owner identities (namespace, actor and
    /// role as persisted with the job), not a role class.
    JobOwner,
    /// development.control.register: Admin who is neither executor nor grader.
    AdminNotExecutorOrGrader,
    /// release.approve/canary/activate/rollback: Admin and the §4
    /// approval-subject separation.
    AdminWithApprovalSubjectSeparation,
    /// Formal-authority command fixed by the command to Host.
    FixedFormalHost,
    /// Formal-authority command fixed by the command to Evaluator.
    FixedFormalEvaluator,
    /// control.review: the Admin of this gateway's trusted namespace, per the
    /// cited clauses (§4, §6.5 L949–951, E06).
    TrustedGatewayAdmin,
    /// restore and the other offline commands: the operating-system operator.
    OperatingSystemOperator,
    /// health.read: Agent, Host, Admin or Evaluator (plan2:A0A-08).
    HealthReader,
    /// view.*: Admin or Evaluator; the Observer principal joins when the views
    /// are wired (plan2:AM-27).
    ViewReader,
    /// formal.authority.status: Host, grader or Admin peer of the formal
    /// socket (plan2:AM-43).
    FormalPeer,
}

/// Whether a registered operation spends money. Conditional rows keep their
/// condition; nothing is flattened to a bool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaidPolicy {
    /// 否 — never dispatches a paid call.
    Never,
    /// 是 — the operation itself dispatches paid work.
    Always,
    /// Paid only under the stated table condition (verbatim).
    Conditional(&'static str),
}

/// How a registered operation executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExecutionKind {
    /// Dispatch-plane async operation: submit persists and returns a job id
    /// (§6.1.2 L803). Registered names without a handler are refused before
    /// payload parsing or persistence.
    AsyncJob,
    /// job.status/job.cancel: dedicated lifecycle routes over existing jobs
    /// (§6.1.1), never a new job.
    JobLifecycle,
    /// Synchronous read-only control-plane view or probe: reads
    /// existing governance facts and creates no job, private input, audit row,
    /// budget call or model call (§6.1.2 L808, §6.5 L949–951, E06).
    SyncReadonlyView,
    /// Formal-authority command over its own channel (§4.2, E04/E05/E06).
    FormalCommand,
    /// Offline restore script (E08, V018).
    OfflineScript,
    /// Completes inside one write transaction and returns its result directly;
    /// creates no job (plan2:A0A-08).
    SyncCommand,
}

/// One registered operation with its table metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagementOperation {
    /// The exact operation name (`family.action`); the minimal code identifier.
    pub name: &'static str,
    /// The §6.1.2 table row this name is registered under (L815–L846); the
    /// 32 distinct rows are the 32 phase-1 families. `None` for phase 2.
    pub table_line: Option<u16>,
    /// The phase-2 family number (1–16); `None` for phase 1.
    pub plan2_family: Option<u8>,
    /// The `AM` id a phase-2 name is anchored to (plan2:A0A-10); it must exist
    /// among the clauses of `governance/plan2-manifest.json`.
    pub plan2_clause: Option<&'static str>,
    pub plane: Plane,
    pub role: RoleRequirement,
    pub paid: PaidPolicy,
    pub execution: ExecutionKind,
    /// The row's responsibility/clause cell; the control family cites the
    /// clauses its action is required by (V100.a). Never empty.
    pub clause: &'static str,
}

/// The route prefix of the dispatch plane (§6.1.2 plane note L849).
pub const MANAGE_ROUTE_PREFIX: &str = "/v1/manage/";

/// The one named action of the closed control family (family.action).
pub const REVIEW_OPERATION: &str = "control.review";

/// The concrete view route, concat-constructed from the registered name.
pub const REVIEW_ROUTE: &str = concat!("/v1/manage/", "control.review");

macro_rules! op {
    ($name:literal, $line:literal, $plane:ident, $role:ident, $paid:expr, $exec:ident, $clause:literal) => {
        ManagementOperation {
            name: $name,
            table_line: Some($line),
            plan2_family: None,
            plan2_clause: None,
            plane: Plane::$plane,
            role: RoleRequirement::$role,
            paid: $paid,
            execution: ExecutionKind::$exec,
            clause: $clause,
        }
    };
}

macro_rules! op2 {
    ($name:literal, $family:literal, $am:literal, $plane:ident, $role:ident, $exec:ident) => {
        ManagementOperation {
            name: $name,
            table_line: None,
            plan2_family: Some($family),
            plan2_clause: Some($am),
            plane: Plane::$plane,
            role: RoleRequirement::$role,
            paid: PaidPolicy::Never,
            execution: ExecutionKind::$exec,
            clause: concat!("plan2:", $am),
        }
    };
}

/// The single authoring catalog: every concrete name of §6.1.2 table
/// L815–L846 in table order, then the control family's one named action, then
/// the phase-2 names (plan2:D-91).
pub const MANAGEMENT_CATALOG: &[ManagementOperation] = &[
    // L815 experiment.register；evaluation.start/status
    op!(
        "experiment.register",
        815,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§6.6"
    ),
    op!(
        "evaluation.start",
        815,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§6.6"
    ),
    op!(
        "evaluation.status",
        815,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§6.6"
    ),
    // L816 exploration.start；replay.run；meta.start
    op!(
        "exploration.start",
        816,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09/E10/E14；§6.1"
    ),
    op!(
        "replay.run",
        816,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09/E10/E14；§6.1"
    ),
    op!(
        "meta.start",
        816,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09/E10/E14；§6.1"
    ),
    // L817 curriculum.step
    op!(
        "curriculum.step",
        817,
        Dispatch,
        Admin,
        PaidPolicy::Conditional("提案生成为是（占§8课程额度）"),
        AsyncJob,
        "E12；§8.1"
    ),
    // L818 job.status；job.cancel
    op!(
        "job.status",
        818,
        Dispatch,
        JobOwner,
        PaidPolicy::Never,
        JobLifecycle,
        "§6.1.1"
    ),
    op!(
        "job.cancel",
        818,
        Dispatch,
        JobOwner,
        PaidPolicy::Never,
        JobLifecycle,
        "§6.1.1"
    ),
    // L819 exploration.step（每次推进一个节点）
    op!(
        "exploration.step",
        819,
        Dispatch,
        Admin,
        PaidPolicy::Always,
        AsyncJob,
        "E09；§7.1–§7.2.3"
    ),
    // L820 optimization.step（G1单步内容优化）
    op!(
        "optimization.step",
        820,
        Dispatch,
        Admin,
        PaidPolicy::Always,
        AsyncJob,
        "E03/E07；§6.7"
    ),
    // L821 practice.register/run；skill_group.run — run为是
    op!(
        "practice.register",
        821,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09/E12；§7.7、§8.5"
    ),
    op!(
        "practice.run",
        821,
        Dispatch,
        Admin,
        PaidPolicy::Always,
        AsyncJob,
        "E09/E12；§7.7、§8.5"
    ),
    op!(
        "skill_group.run",
        821,
        Dispatch,
        Admin,
        PaidPolicy::Always,
        AsyncJob,
        "E09/E12；§7.7、§8.5"
    ),
    // L822 development.control.register
    op!(
        "development.control.register",
        822,
        Dispatch,
        AdminNotExecutorOrGrader,
        PaidPolicy::Never,
        AsyncJob,
        "E03/E09"
    ),
    // L823 development.probe_compose.enable/disable (registration only).
    op!(
        "development.probe_compose.enable",
        823,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09；§6.7.5（v4.5补充，Q-46）"
    ),
    op!(
        "development.probe_compose.disable",
        823,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09；§6.7.5（v4.5补充，Q-46）"
    ),
    // L824 consolidation.trigger；consolidation.run — trigger否、run是
    op!(
        "consolidation.trigger",
        824,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E13；§11.5"
    ),
    op!(
        "consolidation.run",
        824,
        Dispatch,
        Admin,
        PaidPolicy::Always,
        AsyncJob,
        "E13；§11.5"
    ),
    // L825 curriculum.register/record_cycle/proposal/select/record_applied_asset
    op!(
        "curriculum.register",
        825,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E12；§8.1.1、§8.4.1"
    ),
    op!(
        "curriculum.record_cycle",
        825,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E12；§8.1.1、§8.4.1"
    ),
    op!(
        "curriculum.proposal",
        825,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E12；§8.1.1、§8.4.1"
    ),
    op!(
        "curriculum.select",
        825,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E12；§8.1.1、§8.4.1"
    ),
    op!(
        "curriculum.record_applied_asset",
        825,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E12；§8.1.1、§8.4.1"
    ),
    // L826 monitoring.environment.record（Host/Admin）；monitoring.drift.record（Admin）
    op!(
        "monitoring.environment.record",
        826,
        Dispatch,
        HostOrAdmin,
        PaidPolicy::Never,
        AsyncJob,
        "E13"
    ),
    op!(
        "monitoring.drift.record",
        826,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E13"
    ),
    // L827 source.revoke; cleanup.continue (stopped cleanup jobs are only advanced by
    // cleanup.continue, never auto-resumed on startup; failed retry is Admin-only; plan2:D-124)
    op!(
        "source.revoke",
        827,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E08；§11.3.1"
    ),
    op!(
        "cleanup.continue",
        827,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E08；§11.3.1"
    ),
    // L828 budget.*（授权与记账）
    op!(
        "budget.root.authorize",
        828,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E04；§3.5.1、§6.6"
    ),
    op!(
        "budget.stage_plan.bind",
        828,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E04；§3.5.1、§6.6"
    ),
    op!(
        "budget.calls.list_open",
        828,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E04；§3.5.1、§6.6"
    ),
    op!(
        "budget.call.reconcile",
        828,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E04；§3.5.1、§6.6"
    ),
    // L829 host_surface.register（dispatch或启动流程）
    op!(
        "host_surface.register",
        829,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E02/E16.4；§5.5.1"
    ),
    // L830 import.register/execute
    op!(
        "import.register",
        830,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1；§6.3"
    ),
    op!(
        "import.execute",
        830,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1；§6.3"
    ),
    // L831 asset.stage/abort/handoff；export.prepare/complete/abort；trace.export
    op!(
        "asset.stage",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "asset.abort",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "asset.handoff",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "export.prepare",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "export.complete",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "export.abort",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    op!(
        "trace.export",
        831,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.1/E16.2；§11.2–§11.2.1"
    ),
    // L832 seed.install/reset_stage
    op!(
        "seed.install",
        832,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.3；§11.1.1"
    ),
    op!(
        "seed.reset_stage",
        832,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E16.3；§11.1.1"
    ),
    // L833 replay_economics.register/start/status/cancel — 否（执行时为是）
    op!(
        "replay_economics.register",
        833,
        Dispatch,
        Evaluator,
        PaidPolicy::Conditional("执行时为是"),
        AsyncJob,
        "E11"
    ),
    op!(
        "replay_economics.start",
        833,
        Dispatch,
        Evaluator,
        PaidPolicy::Conditional("执行时为是"),
        AsyncJob,
        "E11"
    ),
    op!(
        "replay_economics.status",
        833,
        Dispatch,
        Evaluator,
        PaidPolicy::Conditional("执行时为是"),
        AsyncJob,
        "E11"
    ),
    op!(
        "replay_economics.cancel",
        833,
        Dispatch,
        Evaluator,
        PaidPolicy::Conditional("执行时为是"),
        AsyncJob,
        "E11"
    ),
    // L834 backup.create
    op!(
        "backup.create",
        834,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E08/E16.5"
    ),
    // L835 正式权威平面：formal.host.bootstrap；formal.provider.register；
    // formal.meter.register；evaluation.control.register（控制登记为Evaluator）
    op!(
        "formal.host.bootstrap",
        835,
        FormalAuthority,
        Admin,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05；§4.2"
    ),
    op!(
        "formal.provider.register",
        835,
        FormalAuthority,
        Admin,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05；§4.2"
    ),
    op!(
        "formal.meter.register",
        835,
        FormalAuthority,
        Admin,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05；§4.2"
    ),
    op!(
        "evaluation.control.register",
        835,
        FormalAuthority,
        Evaluator,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05；§4.2"
    ),
    // L836 正式权威平面：release.approve/canary/activate/rollback（§4批准主体分离）
    op!(
        "release.approve",
        836,
        FormalAuthority,
        AdminWithApprovalSubjectSeparation,
        PaidPolicy::Never,
        FormalCommand,
        "E06；§6.2"
    ),
    op!(
        "release.canary",
        836,
        FormalAuthority,
        AdminWithApprovalSubjectSeparation,
        PaidPolicy::Never,
        FormalCommand,
        "E06；§6.2"
    ),
    op!(
        "release.activate",
        836,
        FormalAuthority,
        AdminWithApprovalSubjectSeparation,
        PaidPolicy::Never,
        FormalCommand,
        "E06；§6.2"
    ),
    op!(
        "release.rollback",
        836,
        FormalAuthority,
        AdminWithApprovalSubjectSeparation,
        PaidPolicy::Never,
        FormalCommand,
        "E06；§6.2"
    ),
    // L837 正式权威平面：formal.execute/grade/cost/capture_cost/finalize（按命令固定为Host或Evaluator）
    op!(
        "formal.execute",
        837,
        FormalAuthority,
        FixedFormalHost,
        PaidPolicy::Always,
        FormalCommand,
        "E04/E05"
    ),
    op!(
        "formal.grade",
        837,
        FormalAuthority,
        FixedFormalEvaluator,
        PaidPolicy::Conditional("调用计价的外部grader时为是（formal_evaluation阶段）"),
        FormalCommand,
        "E04/E05"
    ),
    op!(
        "formal.cost",
        837,
        FormalAuthority,
        FixedFormalHost,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05"
    ),
    op!(
        "formal.capture_cost",
        837,
        FormalAuthority,
        FixedFormalHost,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05"
    ),
    op!(
        "formal.finalize",
        837,
        FormalAuthority,
        FixedFormalEvaluator,
        PaidPolicy::Never,
        FormalCommand,
        "E04/E05"
    ),
    // L838 repair_template.register
    op!(
        "repair_template.register",
        838,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E09；§7.2.3"
    ),
    // L839 service.register (plan2:AM-38: loopback is unpaid; non-loopback runs one smoke test)
    op!(
        "service.register",
        839,
        Dispatch,
        Admin,
        PaidPolicy::Conditional("non_loopback_smoke"),
        AsyncJob,
        "E04；§4.2"
    ),
    // L840 direction_hint.register
    op!(
        "direction_hint.register",
        840,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E11；§9.1.1"
    ),
    // L841 safe_baseline.register
    op!(
        "safe_baseline.register",
        841,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E02；§5.3、§5.6"
    ),
    // L842 routing.preference.decide；routing.capability.review；diagnostic.resolve
    op!(
        "routing.preference.decide",
        842,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E03；§6.4"
    ),
    op!(
        "routing.capability.review",
        842,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E03；§6.4"
    ),
    op!(
        "diagnostic.resolve",
        842,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E03；§6.4"
    ),
    // L843 emergency.stop（停用受影响能力）
    op!(
        "emergency.stop",
        843,
        Dispatch,
        Admin,
        PaidPolicy::Never,
        AsyncJob,
        "E06/E13；§3.3、§11"
    ),
    // L844 ticket.void；holdout.epoch.close；anchor.version.register（独立评测负责人）
    op!(
        "ticket.void",
        844,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§3.2.1–§3.2.3"
    ),
    op!(
        "holdout.epoch.close",
        844,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§3.2.1–§3.2.3"
    ),
    op!(
        "anchor.version.register",
        844,
        Dispatch,
        Evaluator,
        PaidPolicy::Never,
        AsyncJob,
        "E01/E05；§3.2.1–§3.2.3"
    ),
    // L845 控制面登记与审阅（闭合族；本卡登记的唯一命名动作，按所引条款）
    op!(
        "control.review",
        845,
        Dispatch,
        TrustedGatewayAdmin,
        PaidPolicy::Never,
        SyncReadonlyView,
        "§6.1.2 L808；§4；§6.5 L949–951；E06 L1755–1771"
    ),
    // L846 离线脚本：restore
    op!(
        "restore",
        846,
        OfflineScript,
        OperatingSystemOperator,
        PaidPolicy::Never,
        OfflineScript,
        "E08；V018"
    ),
    // Phase 2, batch a.
    op2!(
        "memory.bank.create",
        1,
        "AM-16",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "memory.bank.configure",
        1,
        "AM-16",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "memory.bank.archive",
        1,
        "AM-16",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "memory.records.archive",
        2,
        "AM-16",
        Dispatch,
        Admin,
        AsyncJob
    ),
    op2!("memory.cleanup.run", 3, "AM-16", Dispatch, Admin, AsyncJob),
    op2!(
        "restore.scrub",
        4,
        "AM-47",
        OfflineScript,
        OperatingSystemOperator,
        OfflineScript
    ),
    op2!(
        "health.read",
        5,
        "AM-49",
        Health,
        HealthReader,
        SyncReadonlyView
    ),
    op2!(
        "upgrade.snapshot",
        16,
        "AM-59",
        OfflineScript,
        OperatingSystemOperator,
        OfflineScript
    ),
    // Phase 2, batch c.
    op2!(
        "view.candidates.list",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.candidate.diff",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.releases.chain",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.reports.list",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.skills.list",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.skills.search",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.jobs.list",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.budget.summary",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.memory.banks",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.memory.records",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.memory.recall",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "view.candidates.pending",
        6,
        "AM-27",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "memory.records.correct",
        7,
        "AM-36",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!("memory.taint.trace", 8, "AM-32", Dispatch, Admin, AsyncJob),
    op2!(
        "budget.root.amend",
        9,
        "AM-28",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "service.routing.bind",
        10,
        "AM-29",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "development.edit_template.register",
        11,
        "AM-43",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "development.improver_patch.register",
        11,
        "AM-43",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "optimization.source_selection.grant",
        11,
        "AM-43",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "formal.authority.status",
        12,
        "AM-43",
        FormalAuthority,
        FormalPeer,
        FormalCommand
    ),
    op2!(
        "memory.policy.enable",
        13,
        "AM-51",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "memory.policy.disable",
        13,
        "AM-51",
        Dispatch,
        Admin,
        SyncCommand
    ),
    // Phase 2, batch d.
    op2!(
        "view.findings.list",
        6,
        "AM-54",
        Dispatch,
        ViewReader,
        SyncReadonlyView
    ),
    op2!(
        "dev.channel.enable",
        14,
        "AM-53",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!(
        "dev.channel.disable",
        14,
        "AM-53",
        Dispatch,
        Admin,
        SyncCommand
    ),
    op2!("findings.ack", 15, "AM-54", Dispatch, Admin, SyncCommand),
];

// ---------------------------------------------------------------------------
// Derived projections. Every slice below is const-derived from
// MANAGEMENT_CATALOG alone; no name list is authored twice.
// ---------------------------------------------------------------------------
const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn plane_matches(entry: Plane, wanted: Plane) -> bool {
    matches!(
        (entry, wanted),
        (Plane::Dispatch, Plane::Dispatch)
            | (Plane::FormalAuthority, Plane::FormalAuthority)
            | (Plane::OfflineScript, Plane::OfflineScript)
            | (Plane::Health, Plane::Health)
    )
}

const fn count_plane(plane: Plane) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        if plane_matches(MANAGEMENT_CATALOG[i].plane, plane) {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn project_plane<const N: usize>(plane: Plane) -> [&'static str; N] {
    let mut out = [""; N];
    let mut i = 0;
    let mut j = 0;
    while i < MANAGEMENT_CATALOG.len() {
        if plane_matches(MANAGEMENT_CATALOG[i].plane, plane) {
            out[j] = MANAGEMENT_CATALOG[i].name;
            j += 1;
        }
        i += 1;
    }
    if j != N {
        panic!("plane projection count drifted from the catalog");
    }
    out
}

const fn project_all_names<const N: usize>() -> [&'static str; N] {
    let mut out = [""; N];
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        out[i] = MANAGEMENT_CATALOG[i].name;
        i += 1;
    }
    out
}

/// Total registered concrete names: 74 table names, `control.review` and the
/// 34 phase-2 names.
pub const REGISTERED_COUNT: usize = MANAGEMENT_CATALOG.len();

/// The families: the distinct §6.1.2 table rows (32) plus the distinct
/// phase-2 family numbers (16).
pub const FAMILY_COUNT: usize = count_families();

const fn count_families() -> usize {
    let mut seen: [u16; 64] = [0; 64];
    let mut n = 0;
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        let entry = &MANAGEMENT_CATALOG[i];
        // Table rows are above 800 and phase-2 family numbers below 100, so
        // the two keys cannot collide.
        let key = match (entry.table_line, entry.plan2_family) {
            (Some(line), None) => line,
            (None, Some(family)) => family as u16,
            _ => panic!("an operation needs exactly one anchor"),
        };
        let mut found = false;
        let mut k = 0;
        while k < n {
            if seen[k] == key {
                found = true;
                break;
            }
            k += 1;
        }
        if !found {
            seen[n] = key;
            n += 1;
        }
        i += 1;
    }
    n
}

const DISPATCH_COUNT: usize = count_plane(Plane::Dispatch);
const FORMAL_COUNT: usize = count_plane(Plane::FormalAuthority);
const OFFLINE_COUNT: usize = count_plane(Plane::OfflineScript);
const HEALTH_COUNT: usize = count_plane(Plane::Health);

/// All 109 registered names in catalog order.
pub const ALL_NAMES: [&str; REGISTERED_COUNT] = project_all_names::<REGISTERED_COUNT>();
/// The 91 dispatch-plane names; the projection `contract::admin_ops` serves.
pub const DISPATCH_NAMES: [&str; DISPATCH_COUNT] = project_plane::<DISPATCH_COUNT>(Plane::Dispatch);
/// The 14 formal-authority-plane names.
pub const FORMAL_NAMES: [&str; FORMAL_COUNT] =
    project_plane::<FORMAL_COUNT>(Plane::FormalAuthority);
/// The 3 offline-script names.
pub const OFFLINE_NAMES: [&str; OFFLINE_COUNT] =
    project_plane::<OFFLINE_COUNT>(Plane::OfflineScript);
/// The 1 health-plane name.
pub const HEALTH_NAMES: [&str; HEALTH_COUNT] = project_plane::<HEALTH_COUNT>(Plane::Health);

// Fail closed at compile time if the catalog drifts from the §6.1.2 counts,
// repeats a name, leaves a clause empty, or breaks the route derivation.
const _: () = assert!(REGISTERED_COUNT == 109, "catalog must hold 109 names");
const _: () = assert!(DISPATCH_COUNT == 91, "dispatch projection must be 91");
const _: () = assert!(FORMAL_COUNT == 14, "formal projection must be 14");
const _: () = assert!(OFFLINE_COUNT == 3, "offline projection must be 3");
const _: () = assert!(HEALTH_COUNT == 1, "health projection must be 1");
const _: () = assert!(FAMILY_COUNT == 48, "32 table rows and 16 phase-2 families");
const _: () = assert!(names_unique(), "duplicate registered name");
const _: () = assert!(clauses_cited(), "operation without a cited clause");
const _: () = assert!(
    review_entry_registered(),
    "control.review missing or malformed"
);
const _: () = assert!(
    route_is_concat_of_registered_name(),
    "route not concat-derived"
);

const fn names_unique() -> bool {
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        let mut j = i + 1;
        while j < MANAGEMENT_CATALOG.len() {
            if str_eq(MANAGEMENT_CATALOG[i].name, MANAGEMENT_CATALOG[j].name) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const fn clauses_cited() -> bool {
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        let entry = &MANAGEMENT_CATALOG[i];
        if entry.clause.is_empty() {
            return false;
        }
        match (entry.table_line, entry.plan2_family, entry.plan2_clause) {
            (Some(line), None, None) if line >= 815 && line <= 846 => {}
            (None, Some(family), Some(am)) if family >= 1 && family <= 16 && !am.is_empty() => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

const fn review_entry_registered() -> bool {
    let mut i = 0;
    while i < MANAGEMENT_CATALOG.len() {
        if str_eq(MANAGEMENT_CATALOG[i].name, REVIEW_OPERATION) {
            let entry = &MANAGEMENT_CATALOG[i];
            return matches!(entry.plane, Plane::Dispatch)
                && matches!(entry.execution, ExecutionKind::SyncReadonlyView)
                && matches!(entry.role, RoleRequirement::TrustedGatewayAdmin)
                && matches!(entry.table_line, Some(845));
        }
        i += 1;
    }
    false
}

const fn route_is_concat_of_registered_name() -> bool {
    let route = REVIEW_ROUTE.as_bytes();
    let prefix = MANAGE_ROUTE_PREFIX.as_bytes();
    let name = REVIEW_OPERATION.as_bytes();
    if route.len() != prefix.len() + name.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if route[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    let mut j = 0;
    while j < name.len() {
        if route[prefix.len() + j] != name[j] {
            return false;
        }
        j += 1;
    }
    true
}

/// Every registered name, in table order.
pub fn all_names() -> &'static [&'static str] {
    &ALL_NAMES
}

/// The dispatch-plane projection (`admin_ops`).
pub fn dispatch_names() -> &'static [&'static str] {
    &DISPATCH_NAMES
}

/// The formal-authority-plane projection; never an `admin_ops` or classify
/// Admin member.
pub fn formal_names() -> &'static [&'static str] {
    &FORMAL_NAMES
}

/// The offline-script projection.
pub fn offline_names() -> &'static [&'static str] {
    &OFFLINE_NAMES
}

/// The health-plane projection; never an `admin_ops` member.
pub fn health_names() -> &'static [&'static str] {
    &HEALTH_NAMES
}

/// The registered metadata of one name, or `None` for any dynamic or
/// off-table name (which stays rejected everywhere).
pub fn lookup(name: &str) -> Option<&'static ManagementOperation> {
    MANAGEMENT_CATALOG.iter().find(|entry| entry.name == name)
}

/// The metadata of the one registered synchronous read-only review action.
pub fn review_operation() -> &'static ManagementOperation {
    MANAGEMENT_CATALOG
        .iter()
        .find(|entry| entry.name == REVIEW_OPERATION)
        .expect("catalog asserts control.review is registered")
}

/// The dispatch-plane route of a registered name, concat-constructed from the
/// same registry (`MANAGE_ROUTE_PREFIX` + name).
pub fn manage_route(name: &str) -> String {
    format!("{MANAGE_ROUTE_PREFIX}{name}")
}
