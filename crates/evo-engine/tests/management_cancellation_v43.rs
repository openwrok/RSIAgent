//! Actual management consumers, scoped program fixtures and real persistent costs.
//! No external provider, OS isolation or real payment is claimed.
#[path = "support/model_answer.rs"]
mod model_answer;
#[path = "support/small_stack.rs"]
mod small_stack;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use async_trait::async_trait;
use evo_core::contract::{HostCapabilities, ImproverPatch, SkillSnapshot};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{
    EditSuggestion, ModelRequest, ModelStage, OptimizationTrace, SkillFailureDiagnosis,
    SkillFailureKind, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, ServicePrice, price_set_version};
use evo_core::skill_edit::{
    EvidenceClosure, EvidenceRef, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    SkillTextEdit, SkillTextField, TextEditOperation, skill_snapshot_digest,
};
use evo_core::{Context, Error, Result, Role, Strategy, fingerprint, hash, now};
use evo_engine::broker::{
    BrokerConfig, ModelTransport, PersistentModelBroker, TransportCompletion,
};
use evo_engine::curriculum_profiles::RegisteredPureFunctionProfileV1;
use evo_engine::development::{
    DevelopmentControlV1, DevelopmentEvidenceScope, DevelopmentTaskSpecV1,
    RegisteredDevelopmentRunner, RegisteredTargetInputV1, register_development_control,
    registered_runner_digest,
};
use evo_engine::dispatch::{
    ExperimentRegisterRequestV2, ManagementDispatcher, ManagementJobState, ManagementJobV2,
    OptimizationStepManagementRequest, VersionedManagementJob,
};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::formal_authority::CompilerInputRequest;
use evo_engine::model::{ModelExecutionProvenance, ModelPort};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, ManagementOptimizationSettings, RoutedOptimizationSettings,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::{StageBrokerAccount, StageBrokerRouter};
use evo_engine::streaming_evaluator::{
    FixedGraderMethod, FixedGraderSpec, IndependentEvaluationControl, ProtectedHoldoutRecordV2,
    RegisteredEvaluationControlV3,
};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetCallState, BudgetStage,
    RootBudgetAuthorization, RootStagePlanBindRequest, UsageCharge,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::routing::ServiceRegistration;
use evo_storage::{
    ManagementDiagnosticLedger, ManagementForeignLedgerCall, ManagementLedgerAmount,
    ManagementLedgerCallEvent, ManagementMissingLedgerCall, ManagementOptimizationResultV2,
    ManagementResultV2, Store, decode_management_job, sqlx,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

const LEGACY: &str = r###"{"world_terminal_suffix":{"namespace":"n","actor":"admin","role":"admin","job_id":"management-job-3ce1459b090ee3ab44e071cf","input_id":"management-input-3ce1459b090ee3ab44e071cf","request":{"request_key":"ag155-capture-world","schema_version":"rsia.management.exploration_start.v1","world":{"approved_parent_digest":"a50399b580df41a70a8fe9c128cbf6cc1133701d1435185e4b6112510eb9ae58","caps":{"max_depth":4,"max_nodes":12,"max_repair_dispatches_per_episode":1,"schema_version":"rsia.exploration_caps.v1","w_online":1},"context_signature":"5370337add2265337fd9b30a572fd87af8ae81dcdf0d86ca69fb99a5d1ac2665","current_branch_focus_actions":0,"current_branch_seq":null,"decision_round":0,"dependencies":[{"id":"run-failure","kind":"run"},{"id":"run-success","kind":"run"}],"dispatch_ids":[],"environment_digest":"ba5285161ba6eed0085fb13784ce5c92f70ebc268b94fd66aa1d68a32884204d","grader_digest":"cb8ef6444b43f18fedf1f8347c5cd667f442473878cc1c9547f74564ed6f865d","history_ids":[],"id":"ag155-capture-world","initial_baseline_quality_micros":500000,"model_digest":"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4","node_ids":[],"parent_bundle_digest":"a251f2c86e5b625537281fa11f41cfc88802d13d8be50d8af71bc63c045ea3cd","parent_skill_digest":"a8cf8c36ddeff7527a3e261587c39ab61b9347aa5f11f7e45c1f57a66778a8b3","policy":{"fairness_wait_rounds":4,"max_focus_actions":2,"schema_version":"rsia.elastic_priority.v1","significant_gain_micros":20000,"stagnation_abs_gain_micros":5000,"stagnation_window":2},"remaining_recovery_dispatches":2,"remaining_root_micros":1000,"root_opportunities":[{"action_seq":2,"branch_seq":2,"estimated_cost_upper_micros":10,"root_slot":2},{"action_seq":1,"branch_seq":1,"estimated_cost_upper_micros":10,"root_slot":1}],"rules_digest":"6c621d1a05138a7888d37d9269a9da8e2e11e4aced2f6cfd24b05ab1b9e61bb0","schema_version":"rsia.exploration_world.v1","simulation":{"online":{"fixed_seed":7}},"source_watermark":1,"state":"collecting","successor_cost_upper_micros":10,"tools_digest":"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281","waits":[]}},"objects":[{"namespace":"n","kind":"artifact","id":"management-input-3ce1459b090ee3ab44e071cf","owner":"admin","body":"{\"id\":\"management-input-3ce1459b090ee3ab44e071cf\",\"schema_version\":\"rsia.management_private_input.v1\",\"operation\":\"exploration.start\",\"payload_digest\":\"972e83d33d7b6d5cd497f2bab921f434a8b6a3fef9a4834331680199d2470b52\",\"payload\":{\"operation\":\"exploration_start\",\"request_key\":\"ag155-capture-world\",\"schema_version\":\"rsia.management.exploration_start.v1\",\"world\":{\"approved_parent_digest\":\"a50399b580df41a70a8fe9c128cbf6cc1133701d1435185e4b6112510eb9ae58\",\"caps\":{\"max_depth\":4,\"max_nodes\":12,\"max_repair_dispatches_per_episode\":1,\"schema_version\":\"rsia.exploration_caps.v1\",\"w_online\":1},\"context_signature\":\"5370337add2265337fd9b30a572fd87af8ae81dcdf0d86ca69fb99a5d1ac2665\",\"current_branch_focus_actions\":0,\"current_branch_seq\":null,\"decision_round\":0,\"dependencies\":[{\"id\":\"run-failure\",\"kind\":\"run\"},{\"id\":\"run-success\",\"kind\":\"run\"}],\"dispatch_ids\":[],\"environment_digest\":\"ba5285161ba6eed0085fb13784ce5c92f70ebc268b94fd66aa1d68a32884204d\",\"grader_digest\":\"cb8ef6444b43f18fedf1f8347c5cd667f442473878cc1c9547f74564ed6f865d\",\"history_ids\":[],\"id\":\"ag155-capture-world\",\"initial_baseline_quality_micros\":500000,\"model_digest\":\"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4\",\"node_ids\":[],\"parent_bundle_digest\":\"a251f2c86e5b625537281fa11f41cfc88802d13d8be50d8af71bc63c045ea3cd\",\"parent_skill_digest\":\"a8cf8c36ddeff7527a3e261587c39ab61b9347aa5f11f7e45c1f57a66778a8b3\",\"policy\":{\"fairness_wait_rounds\":4,\"max_focus_actions\":2,\"schema_version\":\"rsia.elastic_priority.v1\",\"significant_gain_micros\":20000,\"stagnation_abs_gain_micros\":5000,\"stagnation_window\":2},\"remaining_recovery_dispatches\":2,\"remaining_root_micros\":1000,\"root_opportunities\":[{\"action_seq\":2,\"branch_seq\":2,\"estimated_cost_upper_micros\":10,\"root_slot\":2},{\"action_seq\":1,\"branch_seq\":1,\"estimated_cost_upper_micros\":10,\"root_slot\":1}],\"rules_digest\":\"6c621d1a05138a7888d37d9269a9da8e2e11e4aced2f6cfd24b05ab1b9e61bb0\",\"schema_version\":\"rsia.exploration_world.v1\",\"simulation\":{\"online\":{\"fixed_seed\":7}},\"source_watermark\":1,\"state\":\"collecting\",\"successor_cost_upper_micros\":10,\"tools_digest\":\"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281\",\"waits\":[]}}}","revision":1},{"namespace":"n","kind":"job","id":"management-job-3ce1459b090ee3ab44e071cf","owner":"admin","body":"{\"id\":\"management-job-3ce1459b090ee3ab44e071cf\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"exploration.start\",\"request_key\":\"ag155-capture-world\",\"payload_digest\":\"972e83d33d7b6d5cd497f2bab921f434a8b6a3fef9a4834331680199d2470b52\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"succeeded\",\"step\":\"exploration_started:cancel_after_side_effect\",\"private_input_ref\":\"management-input-3ce1459b090ee3ab44e071cf\",\"result\":{\"result\":\"exploration_started\",\"world_id\":\"ag155-capture-world\",\"context_signature\":\"5370337add2265337fd9b30a572fd87af8ae81dcdf0d86ca69fb99a5d1ac2665\",\"prefix_digest\":\"4a489b56ff0ebcd3df831e27cc78c048c449396746ba7d424efef4b357fc0dcc\",\"legal_actions_digest\":\"0f8eebdaca13c2e768864211215051e4ef4ce329f238828b293af86e5d82763c\",\"policy_digest\":\"1ad1c74c6632e1edc116c7e430f0ec32d7aec0dbe34617612cdc9009aa30c423\",\"caps_digest\":\"81f3bf209b41d41276ab87a00fa7fd30e9fdf3792ed08b27174c0f27a0cdf67f\",\"action\":{\"decision\":\"dispatch\",\"action_ids\":[\"root-1\"],\"action_seqs\":[1],\"reason\":\"first_preregistered_root\",\"estimated_cost_upper_micros\":10}},\"error_code\":null,\"cancel_requested\":true,\"lease_token\":null,\"lease_until\":0,\"generation\":1,\"diagnostics\":[],\"created_at\":1793306575}","revision":5}],"cache":[{"namespace":"n","actor":"admin","operation":"exploration.start","request_key":"ag155-capture-world","payload_hash":"972e83d33d7b6d5cd497f2bab921f434a8b6a3fef9a4834331680199d2470b52","subject_id":"management-job-3ce1459b090ee3ab44e071cf","response":"{\"id\":\"management-job-3ce1459b090ee3ab44e071cf\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"exploration.start\",\"request_key\":\"ag155-capture-world\",\"payload_digest\":\"972e83d33d7b6d5cd497f2bab921f434a8b6a3fef9a4834331680199d2470b52\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"queued\",\"step\":\"accepted\",\"private_input_ref\":\"management-input-3ce1459b090ee3ab44e071cf\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":null,\"lease_until\":0,\"generation\":0,\"diagnostics\":[],\"created_at\":1793306575}","redacted":0}]},"queued":{"namespace":"n","actor":"admin","role":"admin","job_id":"management-job-00afd430bef6dd4b64430af5","input_id":"management-input-00afd430bef6dd4b64430af5","request":{"request_key":"ag155-capture-meta","schema_version":"rsia.management.meta_start.v1"},"objects":[{"namespace":"n","kind":"artifact","id":"management-input-00afd430bef6dd4b64430af5","owner":"admin","body":"{\"id\":\"management-input-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_private_input.v1\",\"operation\":\"meta.start\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"payload\":{\"operation\":\"blocked\",\"request_key\":\"ag155-capture-meta\",\"schema_version\":\"rsia.management.meta_start.v1\"}}","revision":1},{"namespace":"n","kind":"job","id":"management-job-00afd430bef6dd4b64430af5","owner":"admin","body":"{\"id\":\"management-job-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"meta.start\",\"request_key\":\"ag155-capture-meta\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"queued\",\"step\":\"accepted\",\"private_input_ref\":\"management-input-00afd430bef6dd4b64430af5\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":null,\"lease_until\":0,\"generation\":0,\"diagnostics\":[],\"created_at\":1793306574}","revision":1}],"cache":[{"namespace":"n","actor":"admin","operation":"meta.start","request_key":"ag155-capture-meta","payload_hash":"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242","subject_id":"management-job-00afd430bef6dd4b64430af5","response":"{\"id\":\"management-job-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"meta.start\",\"request_key\":\"ag155-capture-meta\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"queued\",\"step\":\"accepted\",\"private_input_ref\":\"management-input-00afd430bef6dd4b64430af5\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":null,\"lease_until\":0,\"generation\":0,\"diagnostics\":[],\"created_at\":1793306574}","redacted":0}]},"running":{"namespace":"n","actor":"admin","role":"admin","job_id":"management-job-00afd430bef6dd4b64430af5","input_id":"management-input-00afd430bef6dd4b64430af5","request":{"request_key":"ag155-capture-meta","schema_version":"rsia.management.meta_start.v1"},"objects":[{"namespace":"n","kind":"artifact","id":"management-input-00afd430bef6dd4b64430af5","owner":"admin","body":"{\"id\":\"management-input-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_private_input.v1\",\"operation\":\"meta.start\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"payload\":{\"operation\":\"blocked\",\"request_key\":\"ag155-capture-meta\",\"schema_version\":\"rsia.management.meta_start.v1\"}}","revision":1},{"namespace":"n","kind":"job","id":"management-job-00afd430bef6dd4b64430af5","owner":"admin","body":"{\"id\":\"management-job-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"meta.start\",\"request_key\":\"ag155-capture-meta\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"running\",\"step\":\"claimed\",\"private_input_ref\":\"management-input-00afd430bef6dd4b64430af5\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":\"fbd1eb475a4795774e9fbdd927aa81c47dab87b4ffda41fc3d898af871d175af\",\"lease_until\":1793306634,\"generation\":1,\"diagnostics\":[],\"created_at\":1793306574}","revision":2}],"cache":[{"namespace":"n","actor":"admin","operation":"meta.start","request_key":"ag155-capture-meta","payload_hash":"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242","subject_id":"management-job-00afd430bef6dd4b64430af5","response":"{\"id\":\"management-job-00afd430bef6dd4b64430af5\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"meta.start\",\"request_key\":\"ag155-capture-meta\",\"payload_digest\":\"c51b53dfa977533870649ff77ebee74378aa647c782d3274fffb24496198d242\",\"owner_actor\":\"admin\",\"owner_role\":\"admin\",\"state\":\"queued\",\"step\":\"accepted\",\"private_input_ref\":\"management-input-00afd430bef6dd4b64430af5\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":null,\"lease_until\":0,\"generation\":0,\"diagnostics\":[],\"created_at\":1793306574}","redacted":0}]},"control_committed_holdout_not_committed":{"namespace":"n","actor":"evaluator","role":"evaluator","job_id":"management-job-ae10c9ec67325b06cea1ff97","input_id":"management-input-ae10c9ec67325b06cea1ff97","request":{"control":{"alpha_plan":{"allocations":[{"alpha":"0.04","attempt_id":"attempt-1","claim_id":"fixed-gain","kind":"fixed_sample_gain"},{"alpha":"0.01","attempt_id":"attempt-1","claim_id":"early-reject","kind":"sequential_reject"}],"alpha_total":"0.05","research_family_id":"family-e05","schema_version":"rsia.research_family_alpha_plan.v1"},"anchor_matrix":{"critical_capabilities":[{"anchor_ids":["anchor-1"],"capability_id":"safety"}],"profile_id":"quality-gain","schema_version":"rsia.anchor_coverage_matrix.v1","version":"anchors-v1"},"approver_actor":"approver","attempt_id":"attempt-1","billing_scope":"billing-1","created_at_unix_seconds":2,"early_stop_plan":null,"evaluator_actor":"evaluator","evidence_scope":"program_fixture","executor_actor":"executor","fixed_grader":{"method":"exact_json_answer_v1","schema_version":"rsia.fixed_grader.v1","version":"exact-json-v1"},"fixed_sample_claim_id":"fixed-gain","formal_plan":{"alpha_plan_digest":"b4c896cd5e152cdcd465cb0c3739601a95b6b99a6dd10534bbab13196e0c9e0d","anchor_coverage_digest":"98744fd878573309c1dee0b58fe926e814adb024a48281c303de833650ef021b","execution_authority":"not_issued","n_planned":2,"optimization_budget_digest":"95f5e72267264a4f42a4071c13303db9660b3d813a0e087f7504b295d263cdb6","optimizer_comparison_digest":"f5a65644332761fde1c427b9ed687748f2bc2c58c866b80d8d621eeaacec4e57","prefix_selection":"frozen_continuous_order","preregistration_receipt_digest":"3e8ac5236ba3cb5c5018eb5dda6f156d02eef753bf2420bc73593d861365d05e","profile":"quality_gain","research_family_id":"family-e05","schema_version":"rsia.formal_experiment_plan.v4_1","source_sampling_digest":"52630e4131f9862ea34c8ded9741fae2176c56c55c74827b2bd30cd1ef9eb37b","statistical_assumptions_digest":"50b8c3d1ac87e1da574e773ec4a396a4c74213407d7845ab17672f4cf2ad30b2","statistical_unit":"independent_task_cluster","v1_plan_snapshot_digest":"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1","weighting":"equal_units"},"grader_digest":"649c2cd5a8aebd7c31c6378e9294b5a991bb86dd7c8dd9cedcdae722d1d5b92a","id":"control-1","optimization_budget":{"admin_authorization_receipt_digest":"ec70f47b06c5879902c6546b934c89514f6b315fb04d20d94e9ebe9fcb6c7ce9","payer_id":"payer","root_budget_scope_id":"billing-1","root_total":{"amount":"0.001","currency":"USD","pricing_version":"pricing-v1"},"schema_version":"rsia.optimization_budget_plan.v1","stages":[{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"history_collection"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"reflection"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"merge"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"ranking"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"development_execution"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"development_scoring"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"practice"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"consolidation"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"guidance"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"human_review"},{"experiment_total":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"per_call_limit":{"amount":"0","currency":"USD","pricing_version":"pricing-v1"},"stage":"storage_cpu"}]},"optimizer_comparison":{"c_simple":{"arm":"c_simple","authorized_materials_digest":"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88","base_model_digest":"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4","budget_limit":{"amount":"0.001","currency":"USD","pricing_version":"pricing-v1"},"context_limit_tokens":4096,"implementation_digest":"a7a39b72f29718e653e73503210fbb597057b7a1c77d1fe321a1afcff041d4e1","initial_s0_digest":"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513","root_budget_scope_id":"billing-1","task_partition_digest":"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254","tools_digest":"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281"},"c_skillopt":{"arm":"c_skillopt","authorized_materials_digest":"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88","base_model_digest":"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4","budget_limit":{"amount":"0.001","currency":"USD","pricing_version":"pricing-v1"},"context_limit_tokens":4096,"implementation_digest":"d97dddf1b4635724f6d5eea620a2679bd7667da5dd6a3b3b9a2245852ea1c33a","initial_s0_digest":"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513","root_budget_scope_id":"billing-1","task_partition_digest":"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254","tools_digest":"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281"},"d_starts_from":"c_skillopt","schema_version":"rsia.optimizer_comparison_contract.v1"},"oracle_digest":"9297ea092eae8ad974be8d2c9d294283d0e5aeed5a3e34886dfb954dcf1ac6e3","proposer_actor":"proposer","schema_version":"rsia.registered_evaluation_control.v2","v1_plan_snapshot":{"alpha_total":0.05,"candidate_digest":null,"conditions":["frozen_a","static_harness_b1","fixed_improver_c"],"dataset_epoch":"dev_pilot_unfunded","first_round":true,"frozen":true,"frozen_at":1,"id":"formal-e05","max_cost_ratio":1.1,"max_p95_latency_ratio":1.2,"min_effect":0.02,"monetary_budget":{"amount":"0.001","currency":"USD","pricing_version":"pricing-v1"},"n_planned":2,"noninferior_bound":-0.01,"objective_version":"rsia.attainment_auc.v1","profile":"quality_gain","query_limit":3,"savings_ratio":0.1,"schema_version":"rsia.experiment_plan.v1","stats_version":"rsia.empirical_bernstein.v2","stop_on_harm":true}},"holdout":{"anchor_inputs":[{"cluster_or_anchor_id":"anchor-1","input_artifact_id":"input-a0","input_digest":"b9805f3bf0893bf6519130720c2e7d21f85d4eb30d611a00512953d9ec93e459","target_id":"a0"}],"baseline_bundle_digest":"42d582727e80985cc3d2140697d6cd801fb0e79deea844f4fb3a48ea4469b2ae","candidate_bundle_digest":"f0f5e9a60c5fbf07649b2e866d97133a74f613e613759fdcaf645cabd0a8d3e1","id":"holdout-1","manifest":{"alpha_plan_digest":"b4c896cd5e152cdcd465cb0c3739601a95b6b99a6dd10534bbab13196e0c9e0d","anchor_coverage_digest":"98744fd878573309c1dee0b58fe926e814adb024a48281c303de833650ef021b","candidate_pair_digest":"ce7d106a252e85ee6fd0da0bba6613ba7b500690fc75e36edd80585ad02d751f","environment_digest":"ba5285161ba6eed0085fb13784ce5c92f70ebc268b94fd66aa1d68a32884204d","epoch_id":"epoch-1","grader_digest":"649c2cd5a8aebd7c31c6378e9294b5a991bb86dd7c8dd9cedcdae722d1d5b92a","issued_at_unix_ms":4,"oracle_version":"9297ea092eae8ad974be8d2c9d294283d0e5aeed5a3e34886dfb954dcf1ac6e3","ordered_task_cluster_ids":["cluster-0","cluster-1"],"private_seed_commitment":"075612c8ddff488680ca76418cd909f39954a7ce13390c9f1e5bae1c1d1307d4","research_family_id":"family-e05","sampler_version":"sampler-v1","schema_version":"rsia.dual_timescale_holdout.v1","sequence_commitment":"92c6d50a920a2eadade4aedcb47d8761d2436411147fbecabdcbcffcf1939e32","sequential_mode":{"mode":"disabled"},"slice_id":"slice-1","source_closure_digests":["cf3d9e40a268fd493c714ed760a8a7fbc85aeba6f0cbf13c6f539d5b5bc03fc8","e371df7ae3fa5d8c47400dd643ff7f10232089df78f7bf21c3bc21a8e2e05c26"],"v1_plan_snapshot_digest":"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1"},"oracle_entries":[{"expected_answer_json":"\"ok\"","target_id":"r0"},{"expected_answer_json":"\"ok\"","target_id":"r1"},{"expected_answer_json":"\"ok\"","target_id":"a0"}],"oracle_payload_digest":"fd25ac3b5815657ea841251905e5e1aa6132b547cb2c6d148e7e2ea73560fe4a","pair":{"baseline_digest":"09fc333c79554abaf2b12d0aa64c34c1aa4f9dd2fe552f2bc18d71e8a86a77d7","candidate_digest":"dda18a0e21ae47c53b4309434cbc02ae8bf764fa83a6defbb719431242722aa7","frozen_at_unix_ms":3,"schema_version":"rsia.frozen_candidate_pair.v1","v1_plan_snapshot_digest":"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1"},"registration_id":"control-1","rotating_inputs":[{"cluster_or_anchor_id":"cluster-0","input_artifact_id":"input-r0","input_digest":"50ebdd6498f1d21eda818311e14b64d456ba12479633c68bafd0308a41dfff8d","target_id":"r0"},{"cluster_or_anchor_id":"cluster-1","input_artifact_id":"input-r1","input_digest":"79f20cb26ce6973c742cf84981d1eb180a330de4f174bc83de8b8397abc0c779","target_id":"r1"}],"schema_version":"rsia.protected_holdout_record.v1"},"request_key":"ag155-capture-registration","schema_version":"rsia.management.experiment_register.v1"},"objects":[{"namespace":"n","kind":"artifact","id":"management-input-ae10c9ec67325b06cea1ff97","owner":"evaluator","body":"{\"id\":\"management-input-ae10c9ec67325b06cea1ff97\",\"schema_version\":\"rsia.management_private_input.v1\",\"operation\":\"experiment.register\",\"payload_digest\":\"d22f58f331a893f330c9280c5a8570ebaea912a807678a2bbadbf5c1124aebc6\",\"payload\":{\"control\":{\"alpha_plan\":{\"allocations\":[{\"alpha\":\"0.04\",\"attempt_id\":\"attempt-1\",\"claim_id\":\"fixed-gain\",\"kind\":\"fixed_sample_gain\"},{\"alpha\":\"0.01\",\"attempt_id\":\"attempt-1\",\"claim_id\":\"early-reject\",\"kind\":\"sequential_reject\"}],\"alpha_total\":\"0.05\",\"research_family_id\":\"family-e05\",\"schema_version\":\"rsia.research_family_alpha_plan.v1\"},\"anchor_matrix\":{\"critical_capabilities\":[{\"anchor_ids\":[\"anchor-1\"],\"capability_id\":\"safety\"}],\"profile_id\":\"quality-gain\",\"schema_version\":\"rsia.anchor_coverage_matrix.v1\",\"version\":\"anchors-v1\"},\"approver_actor\":\"approver\",\"attempt_id\":\"attempt-1\",\"billing_scope\":\"billing-1\",\"created_at_unix_seconds\":2,\"early_stop_plan\":null,\"evaluator_actor\":\"evaluator\",\"evidence_scope\":\"program_fixture\",\"executor_actor\":\"executor\",\"fixed_grader\":{\"method\":\"exact_json_answer_v1\",\"schema_version\":\"rsia.fixed_grader.v1\",\"version\":\"exact-json-v1\"},\"fixed_sample_claim_id\":\"fixed-gain\",\"formal_plan\":{\"alpha_plan_digest\":\"b4c896cd5e152cdcd465cb0c3739601a95b6b99a6dd10534bbab13196e0c9e0d\",\"anchor_coverage_digest\":\"98744fd878573309c1dee0b58fe926e814adb024a48281c303de833650ef021b\",\"execution_authority\":\"not_issued\",\"n_planned\":2,\"optimization_budget_digest\":\"95f5e72267264a4f42a4071c13303db9660b3d813a0e087f7504b295d263cdb6\",\"optimizer_comparison_digest\":\"f5a65644332761fde1c427b9ed687748f2bc2c58c866b80d8d621eeaacec4e57\",\"prefix_selection\":\"frozen_continuous_order\",\"preregistration_receipt_digest\":\"3e8ac5236ba3cb5c5018eb5dda6f156d02eef753bf2420bc73593d861365d05e\",\"profile\":\"quality_gain\",\"research_family_id\":\"family-e05\",\"schema_version\":\"rsia.formal_experiment_plan.v4_1\",\"source_sampling_digest\":\"52630e4131f9862ea34c8ded9741fae2176c56c55c74827b2bd30cd1ef9eb37b\",\"statistical_assumptions_digest\":\"50b8c3d1ac87e1da574e773ec4a396a4c74213407d7845ab17672f4cf2ad30b2\",\"statistical_unit\":\"independent_task_cluster\",\"v1_plan_snapshot_digest\":\"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1\",\"weighting\":\"equal_units\"},\"grader_digest\":\"649c2cd5a8aebd7c31c6378e9294b5a991bb86dd7c8dd9cedcdae722d1d5b92a\",\"id\":\"control-1\",\"optimization_budget\":{\"admin_authorization_receipt_digest\":\"ec70f47b06c5879902c6546b934c89514f6b315fb04d20d94e9ebe9fcb6c7ce9\",\"payer_id\":\"payer\",\"root_budget_scope_id\":\"billing-1\",\"root_total\":{\"amount\":\"0.001\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"schema_version\":\"rsia.optimization_budget_plan.v1\",\"stages\":[{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"history_collection\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"reflection\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"merge\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"ranking\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"development_execution\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"development_scoring\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"practice\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"consolidation\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"guidance\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"human_review\"},{\"experiment_total\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"per_call_limit\":{\"amount\":\"0\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"stage\":\"storage_cpu\"}]},\"optimizer_comparison\":{\"c_simple\":{\"arm\":\"c_simple\",\"authorized_materials_digest\":\"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88\",\"base_model_digest\":\"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4\",\"budget_limit\":{\"amount\":\"0.001\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"context_limit_tokens\":4096,\"implementation_digest\":\"a7a39b72f29718e653e73503210fbb597057b7a1c77d1fe321a1afcff041d4e1\",\"initial_s0_digest\":\"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513\",\"root_budget_scope_id\":\"billing-1\",\"task_partition_digest\":\"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254\",\"tools_digest\":\"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281\"},\"c_skillopt\":{\"arm\":\"c_skillopt\",\"authorized_materials_digest\":\"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88\",\"base_model_digest\":\"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4\",\"budget_limit\":{\"amount\":\"0.001\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"context_limit_tokens\":4096,\"implementation_digest\":\"d97dddf1b4635724f6d5eea620a2679bd7667da5dd6a3b3b9a2245852ea1c33a\",\"initial_s0_digest\":\"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513\",\"root_budget_scope_id\":\"billing-1\",\"task_partition_digest\":\"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254\",\"tools_digest\":\"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281\"},\"d_starts_from\":\"c_skillopt\",\"schema_version\":\"rsia.optimizer_comparison_contract.v1\"},\"oracle_digest\":\"9297ea092eae8ad974be8d2c9d294283d0e5aeed5a3e34886dfb954dcf1ac6e3\",\"proposer_actor\":\"proposer\",\"schema_version\":\"rsia.registered_evaluation_control.v2\",\"v1_plan_snapshot\":{\"alpha_total\":0.05,\"candidate_digest\":null,\"conditions\":[\"frozen_a\",\"static_harness_b1\",\"fixed_improver_c\"],\"dataset_epoch\":\"dev_pilot_unfunded\",\"first_round\":true,\"frozen\":true,\"frozen_at\":1,\"id\":\"formal-e05\",\"max_cost_ratio\":1.1,\"max_p95_latency_ratio\":1.2,\"min_effect\":0.02,\"monetary_budget\":{\"amount\":\"0.001\",\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\"},\"n_planned\":2,\"noninferior_bound\":-0.01,\"objective_version\":\"rsia.attainment_auc.v1\",\"profile\":\"quality_gain\",\"query_limit\":3,\"savings_ratio\":0.1,\"schema_version\":\"rsia.experiment_plan.v1\",\"stats_version\":\"rsia.empirical_bernstein.v2\",\"stop_on_harm\":true}},\"holdout\":{\"anchor_inputs\":[{\"cluster_or_anchor_id\":\"anchor-1\",\"input_artifact_id\":\"input-a0\",\"input_digest\":\"b9805f3bf0893bf6519130720c2e7d21f85d4eb30d611a00512953d9ec93e459\",\"target_id\":\"a0\"}],\"baseline_bundle_digest\":\"42d582727e80985cc3d2140697d6cd801fb0e79deea844f4fb3a48ea4469b2ae\",\"candidate_bundle_digest\":\"f0f5e9a60c5fbf07649b2e866d97133a74f613e613759fdcaf645cabd0a8d3e1\",\"id\":\"holdout-1\",\"manifest\":{\"alpha_plan_digest\":\"b4c896cd5e152cdcd465cb0c3739601a95b6b99a6dd10534bbab13196e0c9e0d\",\"anchor_coverage_digest\":\"98744fd878573309c1dee0b58fe926e814adb024a48281c303de833650ef021b\",\"candidate_pair_digest\":\"ce7d106a252e85ee6fd0da0bba6613ba7b500690fc75e36edd80585ad02d751f\",\"environment_digest\":\"ba5285161ba6eed0085fb13784ce5c92f70ebc268b94fd66aa1d68a32884204d\",\"epoch_id\":\"epoch-1\",\"grader_digest\":\"649c2cd5a8aebd7c31c6378e9294b5a991bb86dd7c8dd9cedcdae722d1d5b92a\",\"issued_at_unix_ms\":4,\"oracle_version\":\"9297ea092eae8ad974be8d2c9d294283d0e5aeed5a3e34886dfb954dcf1ac6e3\",\"ordered_task_cluster_ids\":[\"cluster-0\",\"cluster-1\"],\"private_seed_commitment\":\"075612c8ddff488680ca76418cd909f39954a7ce13390c9f1e5bae1c1d1307d4\",\"research_family_id\":\"family-e05\",\"sampler_version\":\"sampler-v1\",\"schema_version\":\"rsia.dual_timescale_holdout.v1\",\"sequence_commitment\":\"92c6d50a920a2eadade4aedcb47d8761d2436411147fbecabdcbcffcf1939e32\",\"sequential_mode\":{\"mode\":\"disabled\"},\"slice_id\":\"slice-1\",\"source_closure_digests\":[\"cf3d9e40a268fd493c714ed760a8a7fbc85aeba6f0cbf13c6f539d5b5bc03fc8\",\"e371df7ae3fa5d8c47400dd643ff7f10232089df78f7bf21c3bc21a8e2e05c26\"],\"v1_plan_snapshot_digest\":\"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1\"},\"oracle_entries\":[{\"expected_answer_json\":\"\\\"ok\\\"\",\"target_id\":\"r0\"},{\"expected_answer_json\":\"\\\"ok\\\"\",\"target_id\":\"r1\"},{\"expected_answer_json\":\"\\\"ok\\\"\",\"target_id\":\"a0\"}],\"oracle_payload_digest\":\"fd25ac3b5815657ea841251905e5e1aa6132b547cb2c6d148e7e2ea73560fe4a\",\"pair\":{\"baseline_digest\":\"09fc333c79554abaf2b12d0aa64c34c1aa4f9dd2fe552f2bc18d71e8a86a77d7\",\"candidate_digest\":\"dda18a0e21ae47c53b4309434cbc02ae8bf764fa83a6defbb719431242722aa7\",\"frozen_at_unix_ms\":3,\"schema_version\":\"rsia.frozen_candidate_pair.v1\",\"v1_plan_snapshot_digest\":\"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1\"},\"registration_id\":\"control-1\",\"rotating_inputs\":[{\"cluster_or_anchor_id\":\"cluster-0\",\"input_artifact_id\":\"input-r0\",\"input_digest\":\"50ebdd6498f1d21eda818311e14b64d456ba12479633c68bafd0308a41dfff8d\",\"target_id\":\"r0\"},{\"cluster_or_anchor_id\":\"cluster-1\",\"input_artifact_id\":\"input-r1\",\"input_digest\":\"79f20cb26ce6973c742cf84981d1eb180a330de4f174bc83de8b8397abc0c779\",\"target_id\":\"r1\"}],\"schema_version\":\"rsia.protected_holdout_record.v1\"},\"operation\":\"experiment_register\",\"request_key\":\"ag155-capture-registration\",\"schema_version\":\"rsia.management.experiment_register.v1\"}}","revision":1},{"namespace":"n","kind":"job","id":"management-job-ae10c9ec67325b06cea1ff97","owner":"evaluator","body":"{\"id\":\"management-job-ae10c9ec67325b06cea1ff97\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"experiment.register\",\"request_key\":\"ag155-capture-registration\",\"payload_digest\":\"d22f58f331a893f330c9280c5a8570ebaea912a807678a2bbadbf5c1124aebc6\",\"owner_actor\":\"evaluator\",\"owner_role\":\"evaluator\",\"state\":\"running\",\"step\":\"control_registered\",\"private_input_ref\":\"management-input-ae10c9ec67325b06cea1ff97\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":\"14dcb05f1c1b8ff1e55c12b53fd5c9ae80c0b8347a39930412db3ac0a1297bed\",\"lease_until\":1793306635,\"generation\":1,\"diagnostics\":[],\"created_at\":1793306575}","revision":3},{"namespace":"n","kind":"artifact","id":"e05-c08afb9d9cc84a6be5fb00e2f78986e0cef55ce1b808ec7c1c15464d26fa4724","owner":"evaluator","body":"{\"schema_version\":\"rsia.typed_artifact_envelope.v1\",\"id\":\"e05-c08afb9d9cc84a6be5fb00e2f78986e0cef55ce1b808ec7c1c15464d26fa4724\",\"record_kind\":\"registered_evaluation_control_v41\",\"payload\":{\"schema_version\":\"rsia.registered_evaluation_control.v2\",\"id\":\"control-1\",\"v1_plan_snapshot\":{\"schema_version\":\"rsia.experiment_plan.v1\",\"id\":\"formal-e05\",\"objective_version\":\"rsia.attainment_auc.v1\",\"stats_version\":\"rsia.empirical_bernstein.v2\",\"profile\":\"quality_gain\",\"conditions\":[\"frozen_a\",\"static_harness_b1\",\"fixed_improver_c\"],\"first_round\":true,\"min_effect\":0.02,\"noninferior_bound\":-0.01,\"savings_ratio\":0.1,\"max_cost_ratio\":1.1,\"max_p95_latency_ratio\":1.2,\"alpha_total\":0.05,\"n_planned\":2,\"query_limit\":3,\"monetary_budget\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0.001\"},\"stop_on_harm\":true,\"frozen\":true,\"frozen_at\":1,\"candidate_digest\":null,\"dataset_epoch\":\"dev_pilot_unfunded\"},\"formal_plan\":{\"schema_version\":\"rsia.formal_experiment_plan.v4_1\",\"v1_plan_snapshot_digest\":\"b75ff09d143239740c07008cc47c422c5927791e59afa7b088e583b8e9c2d5c1\",\"preregistration_receipt_digest\":\"3e8ac5236ba3cb5c5018eb5dda6f156d02eef753bf2420bc73593d861365d05e\",\"research_family_id\":\"family-e05\",\"alpha_plan_digest\":\"b4c896cd5e152cdcd465cb0c3739601a95b6b99a6dd10534bbab13196e0c9e0d\",\"optimizer_comparison_digest\":\"f5a65644332761fde1c427b9ed687748f2bc2c58c866b80d8d621eeaacec4e57\",\"optimization_budget_digest\":\"95f5e72267264a4f42a4071c13303db9660b3d813a0e087f7504b295d263cdb6\",\"anchor_coverage_digest\":\"98744fd878573309c1dee0b58fe926e814adb024a48281c303de833650ef021b\",\"source_sampling_digest\":\"52630e4131f9862ea34c8ded9741fae2176c56c55c74827b2bd30cd1ef9eb37b\",\"statistical_assumptions_digest\":\"50b8c3d1ac87e1da574e773ec4a396a4c74213407d7845ab17672f4cf2ad30b2\",\"profile\":\"quality_gain\",\"statistical_unit\":\"independent_task_cluster\",\"weighting\":\"equal_units\",\"prefix_selection\":\"frozen_continuous_order\",\"execution_authority\":\"not_issued\",\"n_planned\":2},\"alpha_plan\":{\"schema_version\":\"rsia.research_family_alpha_plan.v1\",\"research_family_id\":\"family-e05\",\"alpha_total\":\"0.05\",\"allocations\":[{\"claim_id\":\"fixed-gain\",\"attempt_id\":\"attempt-1\",\"kind\":\"fixed_sample_gain\",\"alpha\":\"0.04\"},{\"claim_id\":\"early-reject\",\"attempt_id\":\"attempt-1\",\"kind\":\"sequential_reject\",\"alpha\":\"0.01\"}]},\"optimizer_comparison\":{\"schema_version\":\"rsia.optimizer_comparison_contract.v1\",\"c_simple\":{\"arm\":\"c_simple\",\"implementation_digest\":\"a7a39b72f29718e653e73503210fbb597057b7a1c77d1fe321a1afcff041d4e1\",\"initial_s0_digest\":\"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513\",\"base_model_digest\":\"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4\",\"tools_digest\":\"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281\",\"authorized_materials_digest\":\"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88\",\"task_partition_digest\":\"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254\",\"context_limit_tokens\":4096,\"root_budget_scope_id\":\"billing-1\",\"budget_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0.001\"}},\"c_skillopt\":{\"arm\":\"c_skillopt\",\"implementation_digest\":\"d97dddf1b4635724f6d5eea620a2679bd7667da5dd6a3b3b9a2245852ea1c33a\",\"initial_s0_digest\":\"ec18eac8d758b1eba52d3c10d39adc6dd9806472cb4ae069635d383d9086a513\",\"base_model_digest\":\"9372c470eeadd5ecd9c3c74c2b3cb633f8e2f2fad799250a0f70d652b6b825e4\",\"tools_digest\":\"f9d35d43770d39092a663e665e82ae1d84a9e0da3d0d10c407acada6a40cd281\",\"authorized_materials_digest\":\"afba1a0ce1c8af744d1951b94989616cd777a1e709b570c717f957784835dd88\",\"task_partition_digest\":\"2df962d37ee229c547fb4ebef038a1eaecd0cd6f1c109746f4a9c1fa80329254\",\"context_limit_tokens\":4096,\"root_budget_scope_id\":\"billing-1\",\"budget_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0.001\"}},\"d_starts_from\":\"c_skillopt\"},\"optimization_budget\":{\"schema_version\":\"rsia.optimization_budget_plan.v1\",\"root_budget_scope_id\":\"billing-1\",\"payer_id\":\"payer\",\"root_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0.001\"},\"admin_authorization_receipt_digest\":\"ec70f47b06c5879902c6546b934c89514f6b315fb04d20d94e9ebe9fcb6c7ce9\",\"stages\":[{\"stage\":\"history_collection\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"reflection\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"merge\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"ranking\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"development_execution\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"development_scoring\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"practice\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"consolidation\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"guidance\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"human_review\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}},{\"stage\":\"storage_cpu\",\"per_call_limit\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"},\"experiment_total\":{\"currency\":\"USD\",\"pricing_version\":\"pricing-v1\",\"amount\":\"0\"}}]},\"early_stop_plan\":null,\"anchor_matrix\":{\"schema_version\":\"rsia.anchor_coverage_matrix.v1\",\"profile_id\":\"quality-gain\",\"version\":\"anchors-v1\",\"critical_capabilities\":[{\"capability_id\":\"safety\",\"anchor_ids\":[\"anchor-1\"]}]},\"attempt_id\":\"attempt-1\",\"fixed_sample_claim_id\":\"fixed-gain\",\"billing_scope\":\"billing-1\",\"executor_actor\":\"executor\",\"evaluator_actor\":\"evaluator\",\"proposer_actor\":\"proposer\",\"approver_actor\":\"approver\",\"oracle_digest\":\"9297ea092eae8ad974be8d2c9d294283d0e5aeed5a3e34886dfb954dcf1ac6e3\",\"grader_digest\":\"649c2cd5a8aebd7c31c6378e9294b5a991bb86dd7c8dd9cedcdae722d1d5b92a\",\"fixed_grader\":{\"schema_version\":\"rsia.fixed_grader.v1\",\"version\":\"exact-json-v1\",\"method\":\"exact_json_answer_v1\"},\"evidence_scope\":\"program_fixture\",\"created_at_unix_seconds\":2}}","revision":1}],"cache":[{"namespace":"n","actor":"evaluator","operation":"experiment.register","request_key":"ag155-capture-registration","payload_hash":"d22f58f331a893f330c9280c5a8570ebaea912a807678a2bbadbf5c1124aebc6","subject_id":"management-job-ae10c9ec67325b06cea1ff97","response":"{\"id\":\"management-job-ae10c9ec67325b06cea1ff97\",\"schema_version\":\"rsia.management_job.v1\",\"operation\":\"experiment.register\",\"request_key\":\"ag155-capture-registration\",\"payload_digest\":\"d22f58f331a893f330c9280c5a8570ebaea912a807678a2bbadbf5c1124aebc6\",\"owner_actor\":\"evaluator\",\"owner_role\":\"evaluator\",\"state\":\"queued\",\"step\":\"accepted\",\"private_input_ref\":\"management-input-ae10c9ec67325b06cea1ff97\",\"result\":null,\"error_code\":null,\"cancel_requested\":false,\"lease_token\":null,\"lease_until\":0,\"generation\":0,\"diagnostics\":[],\"created_at\":1793306575}","redacted":0}]}}"###;

struct LegacyFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    ctx: Context,
    sample: Value,
}
// Complete original audit chain from the closed qualified v1 C1 producer.
// Snapshot SHA256: d5fbb94dde78c4695acefe84075ccd3b9b1b7bc4a939098ec9ef67ffde4515b1.
// Restore existing evidence only; payload/hash bytes and the LEGACY wire stay unchanged.
const LEGACY_CONTROL_AUDIT: &[(i64, &str, &str, &str, &str)] = &[
    (
        1,
        "n",
        r#"{"actor":"host","entity":"streaming-fixture-source","operation":"optimization.source.host","role":"host","timestamp":1793306575}"#,
        "",
        "12424699ff7fd4abd7d5f5b24587f8773dea86eb74f7ec70ab80c7f1bfcef924",
    ),
    (
        2,
        "n",
        r#"{"actor":"fixture-admin","entity":"02673692096668edb0a49c5c3fb7ca66d76e4b7a33faf78448df42a6949c810a","operation":"formal.admin.content.v1.a07cf950b1bc482bd819c893a47b66e13af4ab92bc1ff814d49bba2c6da599ff","role":"admin","timestamp":1793306575}"#,
        "12424699ff7fd4abd7d5f5b24587f8773dea86eb74f7ec70ab80c7f1bfcef924",
        "d54b49601fae5cfa4a441bf50e1ea2403da0415fa03e323082464b21ad6c81f8",
    ),
    (
        3,
        "n",
        r#"{"actor":"fixture-admin","entity":"fixture-host-registration-e51c153243366bdf581641d00ff68a1f7c7326ae88697b0641647ab92da49579","operation":"formal.host.register","role":"admin","timestamp":1793306575}"#,
        "d54b49601fae5cfa4a441bf50e1ea2403da0415fa03e323082464b21ad6c81f8",
        "2a3c3200620ce04e459c215d0dfd07c98bd0f476cfd0bb4ba39b51e1220156bd",
    ),
    (
        4,
        "n",
        r#"{"actor":"fixture-admin","entity":"4b1e132402e18448f83772911dd3ee476ee8f958ba94e4246fc2ecbf84153453","operation":"formal.admin.content.v1.ba9ebd1eee0f5e2c614e9cc39225eb69225e55be2dfdd97ce96671abb20e46f0","role":"admin","timestamp":1793306575}"#,
        "2a3c3200620ce04e459c215d0dfd07c98bd0f476cfd0bb4ba39b51e1220156bd",
        "c601d8ba2ab891a9e778d8b8393612a1cc563d8a080cb63330e9831904a2e624",
    ),
    (
        5,
        "n",
        r#"{"actor":"fixture-admin","entity":"fixture-provider-e51c153243366bdf581641d00ff68a1f7c7326ae88697b0641647ab92da49579","operation":"formal.provider.register","role":"admin","timestamp":1793306575}"#,
        "c601d8ba2ab891a9e778d8b8393612a1cc563d8a080cb63330e9831904a2e624",
        "6e9da84daed1ac3e2386553eddc246ca96c477a63a89a067c73399b262d47db4",
    ),
    (
        6,
        "n",
        r#"{"actor":"fixture-admin","entity":"950bab00d73380d900f2826737fd409edda6745c213cf1cd343a9e2a43509a8d","operation":"formal.admin.content.v1.762edd98bd0eef4a18691965ab3274e157c17aeb56e04fba7b420ceb9c223590","role":"admin","timestamp":1793306575}"#,
        "6e9da84daed1ac3e2386553eddc246ca96c477a63a89a067c73399b262d47db4",
        "689f33f96a29b987e44619617ba41b2bfc74e8aa2a6c94ec3424e16048b64df8",
    ),
    (
        7,
        "n",
        r#"{"actor":"fixture-admin","entity":"5cc16aaf80a00de5ecdee53f0532ff902aeff44d94f2972742621b1b08331e89","operation":"formal.admin.content.v1.1e239501233ff7b05454086406895cf732a81b422ec436f9b87d412601fc0e6e","role":"admin","timestamp":1793306575}"#,
        "689f33f96a29b987e44619617ba41b2bfc74e8aa2a6c94ec3424e16048b64df8",
        "d82aac520466eec9c486089b1b7cace06d43fc43854a2d290427333b5f18632a",
    ),
    (
        8,
        "n",
        r#"{"actor":"fixture-admin","entity":"fixture-profile-e51c153243366bdf581641d00ff68a1f7c7326ae88697b0641647ab92da49579","operation":"formal.profile.freeze","role":"admin","timestamp":1793306575}"#,
        "d82aac520466eec9c486089b1b7cace06d43fc43854a2d290427333b5f18632a",
        "b72e681eb6b922cbe51da1381de3d8087877fc9518189a5c73b2c0cf787c4a25",
    ),
    (
        9,
        "n",
        r#"{"actor":"fixture-admin","entity":"93ad45cc85a3341974036b6d632dbc636873fd34067bc40e28dc3877a2491592","operation":"formal.admin.content.v1.34646c1739e937332dd9ca2601dfb2280a5758e4b3af7eec44fea3b635219f59","role":"admin","timestamp":1793306575}"#,
        "b72e681eb6b922cbe51da1381de3d8087877fc9518189a5c73b2c0cf787c4a25",
        "85d8e52f44975041b098f88d785b3f9a76c438c4c09ee1d4cb02f44b25b338c0",
    ),
    (
        10,
        "n",
        r#"{"actor":"fixture-admin","entity":"ae93c7d1c9c5f935c6b67ab985d84f7b2ee9275a3c4341191ca812b775ef541d","operation":"formal.admin.content.v1.f5d82295b6249c66c37dc821dd0066eb3e0402723ffa9a2d8115b313bdcf3871","role":"admin","timestamp":1793306575}"#,
        "85d8e52f44975041b098f88d785b3f9a76c438c4c09ee1d4cb02f44b25b338c0",
        "c6137788bc49a62b34a058762c778b9876256305bd2076ee359f7e3a5da60c20",
    ),
    (
        11,
        "n",
        r#"{"actor":"fixture-admin","entity":"fixture-root-e51c153243366bdf581641d00ff68a1f7c7326ae88697b0641647ab92da49579","operation":"formal.empty_root.authorize","role":"admin","timestamp":1793306575}"#,
        "c6137788bc49a62b34a058762c778b9876256305bd2076ee359f7e3a5da60c20",
        "726b142aa686c979a3aeb40b30adce466280bd57b23c149d7c89aeb475bd6f73",
    ),
    (
        12,
        "n",
        r#"{"actor":"proposer","entity":"formal-bundle-f0f5e9a60c5fbf07649b2e866d97133a74f613e613759fdcaf645cabd0a8d3e1","operation":"compiler.bundle.persist","role":"worker","timestamp":1793306575}"#,
        "726b142aa686c979a3aeb40b30adce466280bd57b23c149d7c89aeb475bd6f73",
        "85562d6b97a9d8eca8765352cc0f3cba6f7de0b7a2315d93fd3d7376f5886a9c",
    ),
    (
        13,
        "n",
        r#"{"actor":"proposer","entity":"dda18a0e21ae47c53b4309434cbc02ae8bf764fa83a6defbb719431242722aa7","operation":"release.candidate.stage","role":"worker","timestamp":1793306575}"#,
        "85562d6b97a9d8eca8765352cc0f3cba6f7de0b7a2315d93fd3d7376f5886a9c",
        "be247c9e54e88ad386857f85a7865b6177c32547c01dcc83fa9bb8db91b7324d",
    ),
    (
        14,
        "n",
        r#"{"actor":"evaluator","entity":"management-job-ae10c9ec67325b06cea1ff97","operation":"management.accept","role":"evaluator","timestamp":1793306575}"#,
        "be247c9e54e88ad386857f85a7865b6177c32547c01dcc83fa9bb8db91b7324d",
        "c8627d91ac38fb7e95e6e7676f6e7e394c7fda1dfc5ddade0f61949ebdb59733",
    ),
    (
        15,
        "n",
        r#"{"actor":"evaluator","entity":"management-job-ae10c9ec67325b06cea1ff97","operation":"management.job.claim","role":"evaluator","timestamp":1793306575}"#,
        "c8627d91ac38fb7e95e6e7676f6e7e394c7fda1dfc5ddade0f61949ebdb59733",
        "4244144d4ae71d38e3432bc28bde6280850b633ad36b0dc612fb8736d214c56f",
    ),
    (
        16,
        "n",
        r#"{"actor":"evaluator","entity":"ff9216822ca9449bc278327e7e3ebfd2cb7f0aea6c547ea196589feea218e6bc","operation":"formal.evaluator.content.v1.7e52aea275b6a4ac8ca719a537b55c0363920f6d71e472f1847e156ed07aac72","role":"evaluator","timestamp":1793306575}"#,
        "4244144d4ae71d38e3432bc28bde6280850b633ad36b0dc612fb8736d214c56f",
        "5b2c9847326785dd302c46d04527176936325a68ba97a0f142dd7996f0c23f46",
    ),
    (
        17,
        "n",
        r#"{"actor":"evaluator","entity":"control-1","operation":"register_evaluation_control","role":"evaluator","timestamp":1793306575}"#,
        "5b2c9847326785dd302c46d04527176936325a68ba97a0f142dd7996f0c23f46",
        "0ef25602a3fc12ddbe3a684c49d3bed3752fa6e32bd8f353e8a4618fdf3771e3",
    ),
];

async fn legacy(case: &str) -> LegacyFixture {
    let all: Value = serde_json::from_str(LEGACY).unwrap();
    let sample = all[case].clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("versions.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let role = if sample["role"] == "evaluator" {
        Role::Evaluator
    } else {
        Role::Admin
    };
    let ctx = Context::new(
        sample["namespace"].as_str().unwrap(),
        sample["actor"].as_str().unwrap(),
        role,
    )
    .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for row in sample["objects"].as_array().unwrap() {
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?,?,?,?,?,?)",
        )
        .bind(row["namespace"].as_str().unwrap())
        .bind(row["kind"].as_str().unwrap())
        .bind(row["id"].as_str().unwrap())
        .bind(row["owner"].as_str().unwrap())
        .bind(row["body"].as_str().unwrap())
        .bind(row["revision"].as_i64().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    for row in sample["cache"].as_array().unwrap() {
        sqlx::query("INSERT INTO idempotency(namespace,actor,operation,request_key,payload_hash,subject_id,response,redacted) VALUES(?,?,?,?,?,?,?,?)")
            .bind(row["namespace"].as_str().unwrap()).bind(row["actor"].as_str().unwrap())
            .bind(row["operation"].as_str().unwrap()).bind(row["request_key"].as_str().unwrap())
            .bind(row["payload_hash"].as_str().unwrap()).bind(row["subject_id"].as_str().unwrap())
            .bind(row["response"].as_str().unwrap()).bind(row["redacted"].as_i64().unwrap())
            .execute(&pool).await.unwrap();
    }
    if case == "control_committed_holdout_not_committed" {
        for &(seq, namespace, payload, previous_hash, digest) in LEGACY_CONTROL_AUDIT {
            sqlx::query(
                "INSERT INTO audit(seq,namespace,payload,previous_hash,digest) VALUES(?,?,?,?,?)",
            )
            .bind(seq)
            .bind(namespace)
            .bind(payload)
            .bind(previous_hash)
            .bind(digest)
            .execute(&pool)
            .await
            .unwrap();
        }
        assert_eq!(
            store.verify_audit(&ctx).await.unwrap(),
            LEGACY_CONTROL_AUDIT.len()
        );
    }
    pool.close().await;
    LegacyFixture {
        _dir: dir,
        path,
        store,
        ctx,
        sample,
    }
}
async fn legacy_body(fx: &LegacyFixture, kind: &str, id: &str) -> String {
    let mut s = fx.store.session().await.unwrap();
    let row = s.object_row(&fx.ctx, kind, id).await.unwrap().unwrap();
    s.commit().await.unwrap();
    row.body
}
async fn legacy_terminal(
    dispatcher: &ManagementDispatcher,
    fx: &LegacyFixture,
    id: &str,
) -> VersionedManagementJob {
    for _ in 0..500 {
        let row = dispatcher.status(&fx.ctx, id).await.unwrap();
        if matches!(
            row.identity().state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Cancelled
                | ManagementJobState::Blocked
        ) {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("real compatibility consumer did not close");
}

fn current(record: VersionedManagementJob) -> ManagementJobV2 {
    match record {
        VersionedManagementJob::V2(v) => v,
        VersionedManagementJob::V1(_) => panic!("expected real current producer"),
    }
}
async fn unclaimed(
    store: Store,
    ctx: Context,
    operation: &str,
    payload: Value,
) -> VersionedManagementJob {
    let operation = operation.to_owned();
    let accepted = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let accepted = runtime.block_on(async {
            ManagementDispatcher::new(store, vec![ctx.clone()])
                .unwrap()
                .submit(&ctx, &operation, payload)
                .await
                .unwrap()
        });
        drop(runtime);
        accepted
    })
    .await
    .unwrap();
    assert_eq!(accepted.identity().state, ManagementJobState::Queued);
    assert_eq!(accepted.generation(), 0);
    assert!(accepted.identity().lease_token.is_none());
    accepted
}
async fn raw_record(store: &Store, ctx: &Context, id: &str) -> String {
    let mut s = store.session().await.unwrap();
    let row = s.object_row(ctx, "job", id).await.unwrap().unwrap();
    s.commit().await.unwrap();
    row.body
}

#[tokio::test]
async fn cancel_before_first_commit_has_no_business_side_effect() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("queued.sqlite3"))
        .await
        .unwrap();
    let ctx = Context::new("n", "admin", Role::Admin).unwrap();
    let request = json!({"schema_version":"rsia.management.meta_start.v1","request_key":"cancel-never-claimed"});
    let accepted = unclaimed(store.clone(), ctx.clone(), "meta.start", request.clone()).await;
    let id = accepted.identity().id.to_owned();
    let d = ManagementDispatcher::new(store.clone(), vec![ctx.clone()]).unwrap();
    let stopped = current(d.cancel(&ctx, &id).await.unwrap());
    assert_eq!(stopped.state, ManagementJobState::Cancelled);
    assert_eq!(stopped.generation, 0);
    assert!(stopped.result.is_none());
    assert_eq!(
        stopped.cancel_arrival,
        Some(evo_storage::ManagementCancelArrival::BeforeSideEffect)
    );
    assert_eq!(
        d.submit(&ctx, "meta.start", request)
            .await
            .unwrap()
            .identity()
            .id,
        id
    );
    // A new Current job receives C as an input; it did not create that C.
    let fx = legacy("control_committed_holdout_not_committed").await;
    let d = ManagementDispatcher::new(fx.store.clone(), vec![fx.ctx.clone()]).unwrap();
    assert_eq!(d.recover_pending().await.unwrap(), 1);
    let prior = legacy_terminal(&d, &fx, fx.sample["job_id"].as_str().unwrap()).await;
    assert_eq!(prior.identity().state, ManagementJobState::Blocked);
    let mut c = fx.sample["request"]["control"].clone();
    c["schema_version"] = json!(RegisteredEvaluationControlV3::SCHEMA);
    c["id"] = json!("new-current-input-control");
    c["max_regression"] = json!(0.125);
    let control: RegisteredEvaluationControlV3 = serde_json::from_value(c).unwrap();
    control.validate().unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    fx.store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-1".into(),
                billing_scope: control.billing_scope.clone(),
                allowed_namespaces: vec!["n".into()],
                currency: control.optimization_budget.root_total.currency.clone(),
                pricing_version: control
                    .optimization_budget
                    .root_total
                    .pricing_version
                    .clone(),
                payment_subject: control.optimization_budget.payer_id.clone(),
                authorization_receipt_digest: control
                    .optimization_budget
                    .admin_authorization_receipt_digest
                    .clone()
                    .unwrap(),
                per_call_cap_micros: 100,
                total_limit_micros: 1000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    // A Current control registers only against a real active root stage plan.
    fx.store
        .bind_root_stage_plan(
            &admin,
            &RootStagePlanBindRequest {
                billing_scope: control.billing_scope.clone(),
                expected_seq: 0,
                plan: evo_core::evaluation::RootStageBudgetPlanV1::from_optimization_budget(
                    control.optimization_budget.clone(),
                ),
            },
        )
        .await
        .unwrap();
    IndependentEvaluationControl::register_current_control(&fx.ctx, &fx.store, control.clone())
        .await
        .unwrap();
    let mut h = fx.sample["request"]["holdout"].clone();
    h["schema_version"] = json!(ProtectedHoldoutRecordV2::SCHEMA);
    h["id"] = json!("new-current-input-holdout");
    h["registration_id"] = json!(control.id);
    h["frozen_configuration_digest"] =
        json!(control.frozen_configuration().unwrap().digest().unwrap());
    let holdout: ProtectedHoldoutRecordV2 = serde_json::from_value(h).unwrap();
    holdout.validate_against(&control).unwrap();
    let request = serde_json::to_value(ExperimentRegisterRequestV2 {
        schema_version: "rsia.management.experiment_register.v2".into(),
        request_key: "current-input-only".into(),
        control: control.clone(),
        holdout: holdout.clone(),
    })
    .unwrap();
    let c_before = IndependentEvaluationControl::registration_progress(
        &fx.ctx,
        &fx.store,
        &control.id,
        &holdout.id,
    )
    .await
    .unwrap();
    assert!(c_before.control_digest.is_some());
    assert!(c_before.holdout_digest.is_none());
    let accepted = unclaimed(
        fx.store.clone(),
        fx.ctx.clone(),
        "experiment.register",
        request,
    )
    .await;
    let cancelled = current(d.cancel(&fx.ctx, accepted.identity().id).await.unwrap());
    assert_eq!(cancelled.state, ManagementJobState::Cancelled);
    assert!(cancelled.result.is_none());
    assert_eq!(
        cancelled.cancel_arrival,
        Some(evo_storage::ManagementCancelArrival::BeforeSideEffect)
    );
    let status = d.status_view(&fx.ctx, &cancelled.id).await.unwrap();
    assert_eq!(
        serde_json::to_value(status.committed_side_effects).unwrap(),
        json!([])
    );
    assert_eq!(
        IndependentEvaluationControl::registration_progress(
            &fx.ctx,
            &fx.store,
            &control.id,
            &holdout.id
        )
        .await
        .unwrap(),
        c_before
    );
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER hold_current_finish BEFORE UPDATE OF body ON objects
         WHEN NEW.kind='job'
           AND json_extract(NEW.body,'$.request_key')='current-owned-holdout-true'
           AND json_extract(NEW.body,'$.step')='current_holdout_registered'
           AND json_extract(NEW.body,'$.state')='succeeded'
         BEGIN SELECT RAISE(ABORT,'hold actual Current completion'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    // The source selection is the holdout input, as in the real cleanup
    // consumer; its producer writes the run dependency before job submission.
    let source_id = "current-h-cleanup-source";
    let host = Context::new("n", "host", Role::Host).unwrap();
    store_trace_authority(
        &fx.store,
        &host,
        &StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: source_id.into(),
                body: source_id.as_bytes().to_vec(),
                parent_family: "current-h-cleanup-family".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: source_id.into(),
                parent_family: "current-h-cleanup-family".into(),
                source_digest: hash(source_id.as_bytes()),
                purpose: Purpose::Development,
                outcome: TraceOutcome::Success,
                diagnosis: None,
                excerpt: source_id.into(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: source_id.len(),
        },
    )
    .await
    .unwrap();
    let selection = SourceSelection {
        roots: vec![],
        run_ids: vec![source_id.into()],
        purpose: Purpose::Development,
        allow_model_excerpts: false,
    };
    store_source_selection(&fx.store, &host, &selection)
        .await
        .unwrap();
    for cancel_after in [false, true] {
        let mut produced = holdout.clone();
        produced.id = format!("current-owned-holdout-{cancel_after}");
        if cancel_after {
            produced.rotating_inputs[0].input_artifact_id =
                format!("optgrant-{}", fingerprint(&selection).unwrap());
        }
        let payload = serde_json::to_value(ExperimentRegisterRequestV2 {
            schema_version: "rsia.management.experiment_register.v2".into(),
            request_key: produced.id.clone(),
            control: control.clone(),
            holdout: produced.clone(),
        })
        .unwrap();
        let expected_result = json!({
            "result": "experiment_registered",
            "control_id": control.id,
            "control_digest": control.digest().unwrap(),
            "holdout_id": produced.id,
            "holdout_digest": produced.digest(&control).unwrap(),
        });
        let expected_effects = json!([{
            "kind": "holdout",
            "holdout_id": produced.id,
            "holdout_digest": produced.digest(&control).unwrap(),
        }]);
        let accepted = d
            .submit(&fx.ctx, "experiment.register", payload)
            .await
            .unwrap();
        let id = accepted.identity().id;
        if cancel_after {
            // The original producer committed H and the Full checkpoint. A
            // single local completion-write fault leaves its real supervisor
            // waiting, so the public cancel runs in the actual after window.
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let record = d.status(&fx.ctx, id).await.unwrap();
                    if record.step() == "current_holdout_registered" {
                        assert_eq!(
                            serde_json::to_value(record.result()).unwrap(),
                            expected_result
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("actual Current H checkpoint was not committed");
            let cancelled = d.cancel(&fx.ctx, id).await.unwrap();
            assert_eq!(cancelled.identity().state, ManagementJobState::Draining);
            assert_eq!(
                cancelled.cancel_arrival(),
                Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
            );
            assert_eq!(
                serde_json::to_value(cancelled.result()).unwrap(),
                expected_result
            );
        } else {
            let complete = legacy_terminal(&d, &fx, id).await;
            assert_eq!(complete.identity().state, ManagementJobState::Succeeded);
            assert_eq!(complete.step(), "current_holdout_registered");
            assert_eq!(
                serde_json::to_value(complete.result()).unwrap(),
                expected_result
            );
        }
        let view = d.status_view(&fx.ctx, id).await.unwrap();
        assert_eq!(
            serde_json::to_value(view.committed_side_effects).unwrap(),
            expected_effects
        );
        assert_eq!(serde_json::to_value(view.result).unwrap(), expected_result);
        if cancel_after {
            let mut cleanup = LifecycleStore::begin_revoke(
                &admin,
                &fx.store,
                TypedObjectRef {
                    kind: "run".into(),
                    id: source_id.into(),
                },
                "after actual Current H commit",
                now().unwrap(),
            )
            .await
            .unwrap();
            for _ in 0..100 {
                cleanup = LifecycleStore::cleanup_step(
                    &admin,
                    &fx.store,
                    &cleanup.job_id,
                    8,
                    now().unwrap(),
                )
                .await
                .unwrap();
                if cleanup.state == CleanupState::Complete {
                    break;
                }
            }
            assert_eq!(cleanup.state, CleanupState::Complete);
            let input: Value = serde_json::from_str(
                &legacy_body(&fx, "artifact", accepted.identity().private_input_ref).await,
            )
            .unwrap();
            assert_eq!(input["schema_version"], "rsia.redacted.v1");
            assert_eq!(input["original_schema"], "rsia.management_private_input.v1");
            let view = d.status_view(&fx.ctx, id).await.unwrap();
            assert_eq!(
                serde_json::to_value(view.committed_side_effects).unwrap(),
                expected_effects
            );
            assert_eq!(serde_json::to_value(view.result).unwrap(), expected_result);
            assert_eq!(
                view.cancel_arrival,
                Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
            );
            sqlx::query("DROP TRIGGER hold_current_finish")
                .execute(&pool)
                .await
                .unwrap();
            let done = tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    let record =
                        decode_management_job(&raw_record(&fx.store, &fx.ctx, id).await).unwrap();
                    if record.identity().state == ManagementJobState::Succeeded {
                        break record;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("actual observed Current worker did not finish");
            assert_eq!(done.step(), "current_holdout_registered");
            assert_eq!(
                serde_json::to_value(done.result()).unwrap(),
                expected_result
            );
            assert_eq!(
                done.cancel_arrival(),
                Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
            );
            // Completed source-derived results keep the original public
            // revocation refusal, while their durable references remain intact.
            assert!(matches!(
                d.status(&fx.ctx, id).await,
                Err(Error::Conflict(_))
            ));
        }
    }
    // Both C/H can already exist under a new business key. Returning the full
    // registration references is then a readonly workflow, not this job's DML.
    IndependentEvaluationControl::register_current_holdout(&fx.ctx, &fx.store, holdout.clone())
        .await
        .unwrap();
    let before = IndependentEvaluationControl::registration_progress(
        &fx.ctx,
        &fx.store,
        &control.id,
        &holdout.id,
    )
    .await
    .unwrap();
    let mut readonly = serde_json::to_value(ExperimentRegisterRequestV2 {
        schema_version: "rsia.management.experiment_register.v2".into(),
        request_key: "existing-registration-read".into(),
        control: control.clone(),
        holdout: holdout.clone(),
    })
    .unwrap();
    let accepted = unclaimed(
        fx.store.clone(),
        fx.ctx.clone(),
        "experiment.register",
        readonly.clone(),
    )
    .await;
    let d = ManagementDispatcher::new(fx.store.clone(), vec![fx.ctx.clone()]).unwrap();
    d.recover_pending().await.unwrap();
    let read = legacy_terminal(&d, &fx, accepted.identity().id).await;
    assert_eq!(read.identity().state, ManagementJobState::Succeeded);
    assert_eq!(read.step(), "experiment_already_registered");
    assert_eq!(
        serde_json::to_value(read.result()).unwrap()["result"],
        "experiment_registered"
    );
    let view = d.status_view(&fx.ctx, read.identity().id).await.unwrap();
    assert_eq!(
        serde_json::to_value(view.committed_side_effects).unwrap(),
        json!([])
    );
    assert_eq!(
        serde_json::to_value(view.fee_knowledge).unwrap()["state"],
        "known_none"
    );
    assert!(view.pending_fees.unwrap().is_empty());
    sqlx::query("CREATE TRIGGER cancel_readonly_checkpoint AFTER UPDATE OF body ON objects WHEN NEW.kind='job' AND json_extract(NEW.body,'$.request_key')='existing-registration-cancel' AND json_extract(NEW.body,'$.step')='experiment_already_registered' AND json_extract(NEW.body,'$.cancel_requested')=0 BEGIN UPDATE objects SET body=json_set(NEW.body,'$.cancel_requested',json('true')) WHERE namespace=NEW.namespace AND kind=NEW.kind AND id=NEW.id; END").execute(&pool).await.unwrap();
    readonly["request_key"] = json!("existing-registration-cancel");
    let accepted = d
        .submit(&fx.ctx, "experiment.register", readonly)
        .await
        .unwrap();
    let cancelled = legacy_terminal(&d, &fx, accepted.identity().id).await;
    assert_eq!(cancelled.identity().state, ManagementJobState::Cancelled);
    assert_eq!(
        cancelled.cancel_arrival(),
        Some(evo_storage::ManagementCancelArrival::BeforeSideEffect)
    );
    assert!(cancelled.result().is_none());
    assert_eq!(
        IndependentEvaluationControl::registration_progress(
            &fx.ctx,
            &fx.store,
            &control.id,
            &holdout.id
        )
        .await
        .unwrap(),
        before
    );
    pool.close().await;
}

#[tokio::test]
async fn cancel_after_control_commit_blocks_partial_and_skips_holdout() {
    let fx = legacy("control_committed_holdout_not_committed").await;
    let id = fx.sample["job_id"].as_str().unwrap();
    let input = fx.sample["input_id"].as_str().unwrap();
    let before_input = legacy_body(&fx, "artifact", input).await;
    let old = decode_management_job(&legacy_body(&fx, "job", id).await).unwrap();
    assert!(matches!(old, VersionedManagementJob::V1(_)));
    assert!(old.generation() > 0);
    assert_eq!(old.step(), "control_registered");
    let request = fx.sample["request"].clone();
    let cid = request["control"]["id"].as_str().unwrap();
    let hid = request["holdout"]["id"].as_str().unwrap();
    let progress =
        IndependentEvaluationControl::registration_progress(&fx.ctx, &fx.store, cid, hid)
            .await
            .unwrap();
    assert!(progress.control_digest.is_some());
    assert!(progress.holdout_digest.is_none());
    let d = ManagementDispatcher::new(fx.store.clone(), vec![fx.ctx.clone()]).unwrap();
    let cancelled = d.cancel(&fx.ctx, id).await.unwrap();
    assert!(cancelled.cancel_requested());
    assert_ne!(
        cancelled.cancel_arrival(),
        Some(evo_storage::ManagementCancelArrival::BeforeSideEffect)
    );
    d.recover_pending().await.unwrap();
    let done = legacy_terminal(&d, &fx, id).await;
    assert_eq!(done.identity().state, ManagementJobState::Blocked);
    assert_eq!(done.error_code(), Some("blocked_partial_commit"));
    assert_eq!(done.identity().id, id);
    assert_eq!(done.generation(), old.generation());
    assert_eq!(
        done.cancel_arrival(),
        Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
    );
    assert_eq!(
        IndependentEvaluationControl::registration_progress(&fx.ctx, &fx.store, cid, hid)
            .await
            .unwrap(),
        progress
    );
    assert_eq!(legacy_body(&fx, "artifact", input).await, before_input);
    assert_eq!(
        d.submit(&fx.ctx, "experiment.register", request)
            .await
            .unwrap()
            .identity()
            .id,
        id
    );
}

#[tokio::test]
async fn holdout_failure_keeps_actual_control_reference() {
    let fx = legacy("control_committed_holdout_not_committed").await;
    let id = fx.sample["job_id"].as_str().unwrap();
    let request = &fx.sample["request"];
    let cid = request["control"]["id"].as_str().unwrap();
    let hid = request["holdout"]["id"].as_str().unwrap();
    let progress =
        IndependentEvaluationControl::registration_progress(&fx.ctx, &fx.store, cid, hid)
            .await
            .unwrap();
    assert!(progress.control_digest.is_some());
    assert!(progress.holdout_digest.is_none());
    let d = ManagementDispatcher::new(fx.store.clone(), vec![fx.ctx.clone()]).unwrap();
    assert_eq!(d.recover_pending().await.unwrap(), 1);
    let done = legacy_terminal(&d, &fx, id).await;
    assert_eq!(done.identity().state, ManagementJobState::Blocked);
    assert_eq!(done.error_code(), Some("blocked_partial_commit"));
    assert!(!done.cancel_requested());
    let result = serde_json::to_value(done.result()).unwrap();
    assert_eq!(result["control_id"], cid);
    assert_eq!(
        result["control_digest"],
        progress.control_digest.as_deref().unwrap()
    );
    assert!(result.get("holdout_id").is_none());
    assert_eq!(
        IndependentEvaluationControl::registration_progress(&fx.ctx, &fx.store, cid, hid)
            .await
            .unwrap(),
        progress
    );
}

#[tokio::test]
async fn repeated_cancel_of_running_job_is_logically_zero_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("running.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let ctx = Context::new("n", "admin", Role::Admin).unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE owned_running_capture(id TEXT,owner TEXT,body TEXT,revision INTEGER)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("CREATE TRIGGER capture_running AFTER UPDATE OF body ON objects WHEN NEW.kind='job' AND json_extract(NEW.body,'$.schema_version')='rsia.management_job.v2' AND json_extract(NEW.body,'$.state')='running' AND NOT EXISTS(SELECT 1 FROM owned_running_capture) BEGIN INSERT INTO owned_running_capture VALUES(NEW.id,NEW.owner,NEW.body,NEW.revision); END").execute(&pool).await.unwrap();
    let d = ManagementDispatcher::new(store.clone(), vec![ctx.clone()]).unwrap();
    let accepted=d.submit(&ctx,"meta.start",json!({"schema_version":"rsia.management.meta_start.v1","request_key":"capture-running"})).await.unwrap();
    let id = accepted.identity().id.to_owned();
    for _ in 0..500 {
        if d.status(&ctx, &id).await.unwrap().identity().state == ManagementJobState::Blocked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let captured: String = sqlx::query_scalar("SELECT body FROM owned_running_capture WHERE id=?")
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let row = decode_management_job(&captured).unwrap();
    assert_eq!(row.identity().state, ManagementJobState::Running);
    assert!(row.generation() > 0);
    assert!(row.identity().lease_token.is_some());
    // Explicit reconstruction of the one complete real claim row; no business
    // output or fee record is manufactured, and this is not a crash capture.
    sqlx::query("UPDATE objects SET body=(SELECT body FROM owned_running_capture),revision=(SELECT revision FROM owned_running_capture) WHERE namespace='n' AND kind='job' AND id=?").bind(&id).execute(&pool).await.unwrap();
    d.cancel(&ctx, &id).await.unwrap();
    let before = full_image(&path);
    let again = d.cancel(&ctx, &id).await.unwrap();
    assert_eq!(again.generation(), row.generation());
    assert_eq!(again.identity().lease_token, row.identity().lease_token);
    assert_eq!(full_image(&path), before);
    pool.close().await;
}

#[derive(Clone)]
struct Witness {
    call_id: String,
    group: String,
    dispatch_id: String,
    charge: UsageCharge,
}
#[derive(Clone)]
struct Gate {
    mode: u8,
    calls: Arc<AtomicUsize>,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Semaphore>,
    witnesses: Arc<Mutex<Vec<Witness>>>,
}
impl Gate {
    fn new(mode: u8) -> Self {
        Self {
            mode,
            calls: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
            witnesses: Arc::new(Mutex::new(Vec::new())),
        }
    }
}
#[async_trait]
impl ModelTransport for Gate {
    fn provenance(&self) -> Option<ModelExecutionProvenance> {
        Some(ModelExecutionProvenance::Fixture)
    }
    async fn execute(
        &self,
        request: &ModelRequest,
        dispatch_id: &str,
    ) -> Result<TransportCompletion> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let output = match self.mode {
            0 | 3 => fixture_suggestion(request)?,
            // Nothing to edit: the step ends without a candidate and succeeds.
            4 => "[]".into(),
            _ => "measured fixture work completed before link loss".into(),
        };
        let charge = UsageCharge {
            amount_micros: 10,
            currency: "USD".into(),
            pricing_version: "price-v1".into(),
            provider_request_id: format!("fixture-provider-{}", request.request_id),
            usage_record_id: format!("fixture-usage-{}", request.request_id),
            output_digest: Some(hash(output.as_bytes())),
        };
        self.witnesses.lock().unwrap().push(Witness {
            call_id: request.request_id.clone(),
            group: request.episode_id.clone(),
            dispatch_id: dispatch_id.into(),
            charge: charge.clone(),
        });
        self.entered.notify_one();
        if self.mode == 3 {
            // Held until the test has written its rows, then answered.
            let permit = self.release.acquire().await.map_err(|_| Error::Internal)?;
            permit.forget();
        }
        if self.mode == 1 || self.mode == 2 {
            let permit = self.release.acquire().await.map_err(|_| Error::Internal)?;
            permit.forget();
            if self.mode == 2 {
                panic!("controlled fixture worker exits after actual dispatch");
            }
            return Err(Error::Internal);
        }
        Ok(TransportCompletion {
            response_id: format!("fixture-response-{}", request.request_id),
            provider_request_id: charge.provider_request_id,
            usage_record_id: charge.usage_record_id,
            actual_model_digest: request.model_digest.clone(),
            output,
            actual_cost_micros: charge.amount_micros,
            currency: charge.currency,
            pricing_version: charge.pricing_version,
        })
    }
}
fn fixture_suggestion(request: &ModelRequest) -> Result<String> {
    let source = request
        .source_closure
        .first()
        .ok_or(Error::NotFound)?
        .clone();
    let parent: SkillSnapshot = serde_json::from_str(
        &request
            .input
            .iter()
            .find(|p| p.label == "parent-skill")
            .ok_or(Error::NotFound)?
            .content,
    )
    .map_err(|_| Error::Internal)?;
    let (id, batch, field, start) = match request.stage {
        ModelStage::ReflectFailure => (
            "fix-rule",
            "reflection-failure",
            SkillTextField::Content,
            parent.content.len(),
        ),
        ModelStage::ReflectSuccess => (
            "preserve-rule",
            "reflection-success",
            SkillTextField::Applicability,
            parent.applicability.len(),
        ),
        _ => return Err(Error::Invalid("unexpected fixture stage".into())),
    };
    let suggestion = EditSuggestion {
        id: id.into(),
        hypothesis: "bounded fixture hypothesis".into(),
        batch_ids: vec![batch.into()],
        support: vec![source.clone()],
        counterexamples: if request.stage == ModelStage::ReflectSuccess {
            vec![source.clone()]
        } else {
            vec![]
        },
        dependencies: vec![source],
        edit: SkillTextEdit {
            field,
            start,
            end: start,
            expected_text_digest: hash(b""),
            exact_anchor: None,
            operation: TextEditOperation::Insert {
                text: " [fixture]".into(),
            },
        },
    };
    Ok(crate::model_answer::model_answer(request, &[suggestion]))
}
struct PaidFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    gate: Gate,
    dispatcher: ManagementDispatcher,
    request: Value,
}
struct PaidWorld {
    dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Store,
    admin: Context,
    journal: Context,
    request: Value,
}
/// Everything `optimization.step` needs but the model backend and the runner.
async fn paid_world(
    pricing_version: &str,
    per_call_cap_micros: i64,
    run_ids: &[&str],
) -> PaidWorld {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("paid.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let host = Context::new("n", "host", Role::Host).unwrap();
    let journal = Context::new("n", "optimizer", Role::Worker).unwrap();
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let skill = SkillSnapshot {
        content: "old".into(),
        applicability: "applies".into(),
        counterexample: "counter".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let originals = trusted_compiler_inputs::inputs(
        "n",
        "management-profile",
        skill,
        Strategy::default(),
        caps.clone(),
        &hash(b"environment"),
    );
    trusted_compiler_inputs::install(&store, &originals)
        .await
        .unwrap();
    let compiler = CompilerInputRequest {
        profile: originals.profile.clone(),
        search_parent: originals.root.skill.clone(),
        baseline: originals.frozen.baseline_skill.clone(),
        search_parent_strategy: originals.root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: originals.frozen.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: hash(b"environment"),
        purpose: Purpose::Development,
        revoke_watermark: 1,
    };
    for (id, family, outcome) in [
        ("run-failure", "family-a", TraceOutcome::TaskFailure),
        ("run-success", "family-b", TraceOutcome::Success),
    ] {
        let trace = OptimizationTrace {
            run_id: id.into(),
            parent_family: family.into(),
            source_digest: hash(id.as_bytes()),
            purpose: Purpose::Development,
            outcome,
            diagnosis: (outcome == TraceOutcome::TaskFailure).then(|| SkillFailureDiagnosis {
                kind: SkillFailureKind::SkillDefect,
                skill_id: "skill-a".into(),
                bundle_digest: compiler.profile.parent_digest.clone(),
                request_digest: hash(b"task-request"),
                rule_id: Some("rule-a".into()),
                support: vec![EvidenceRef {
                    id: id.into(),
                    digest: hash(id.as_bytes()),
                }],
                counterexamples: vec![],
                reason: "fixture defect".into(),
            }),
            excerpt: id.into(),
            seed: 1,
        };
        store_trace_authority(
            &store,
            &host,
            &StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: id.into(),
                    body: id.as_bytes().to_vec(),
                    parent_family: family.into(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace,
                excerpt_start: 0,
                excerpt_end: id.len(),
            },
        )
        .await
        .unwrap();
    }
    let selection = SourceSelection {
        roots: vec![],
        run_ids: run_ids.iter().map(|id| (*id).into()).collect(),
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(&store, &host, &selection)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    s.bump_watermark(&admin, &hash(b"initial-watermark"))
        .await
        .unwrap();
    let template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: "n".into(),
        profile_id: compiler.profile.id.clone(),
        skill_id: "skill-a".into(),
        skill_version: "v1".into(),
        input_digest: skill_snapshot_digest(&compiler.search_parent).unwrap(),
        approved_parent_digest: compiler.profile.parent_digest.clone(),
        safe_baseline_digest: compiler.profile.baseline_digest.clone(),
        evidence: EvidenceClosure {
            support: vec![],
            counterexamples: vec![],
            dependencies: vec![],
        },
        edits: vec![],
    };
    s.put(
        &admin,
        "artifact",
        "management-edit-template",
        admin.actor(),
        &template,
    )
    .await
    .unwrap();
    s.put(
        &admin,
        "artifact",
        "management-improver-patch",
        admin.actor(),
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "management-root".into(),
                billing_scope: "management-scope".into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: pricing_version.into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: hash(b"real-admin-software-authorization"),
                per_call_cap_micros,
                total_limit_micros: 50 * per_call_cap_micros,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let profile = RegisteredPureFunctionProfileV1::clamp_i64();
    let grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let mut control = DevelopmentControlV1 {
        schema_version: DevelopmentControlV1::SCHEMA.into(),
        id: "management-development".into(),
        namespace: "n".into(),
        billing_scope: "management-scope".into(),
        root_budget_id: "management-root".into(),
        executor_actor: "dev-executor".into(),
        grader_actor: "dev-grader".into(),
        proposer_actor: "optimizer".into(),
        manifest_id: "management-manifest".into(),
        manifest_digest: String::new(),
        tasks: vec![
            DevelopmentTaskSpecV1::registered(
                "task-a",
                "family-a",
                RegisteredTargetInputV1::ClampI64 {
                    value: 2,
                    min: -1,
                    max: 1,
                },
            )
            .unwrap(),
        ],
        environment_digest: compiler.environment_digest.clone(),
        fixed_grader: grader.clone(),
        grader_digest: fingerprint(&grader).unwrap(),
        oracle_digest: profile.oracle_digest,
        target_digest: profile.target_digest,
        runner_digest: registered_runner_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        source_ids: vec!["run-failure".into(), "run-success".into()],
        evidence_scope: DevelopmentEvidenceScope::RegisteredPureFunctionExecution,
        created_at_unix_seconds: 1,
    };
    control.manifest_digest = control.manifest().unwrap().digest;
    register_development_control(&admin, &store, control)
        .await
        .unwrap();
    let request = serde_json::to_value(OptimizationStepManagementRequest {
        schema_version: "rsia.management.optimization_step.v1".into(),
        request_key: "paid-management".into(),
        compiler,
        source_selection_ref: format!("optgrant-{}", fingerprint(&selection).unwrap()),
        edit_template_ref: "management-edit-template".into(),
        improver_patch_ref: "management-improver-patch".into(),
        development_control_id: "management-development".into(),
    })
    .unwrap();
    PaidWorld {
        dir,
        path,
        store,
        admin,
        journal,
        request,
    }
}
fn paid_runner(store: &Store) -> Arc<RegisteredDevelopmentRunner> {
    Arc::new(
        RegisteredDevelopmentRunner::new(
            store.clone(),
            Context::new("n", "dev-executor", Role::Worker).unwrap(),
            Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
            "management-development",
            180,
        )
        .unwrap(),
    )
}
async fn paid_fixture(mode: u8) -> PaidFixture {
    let PaidWorld {
        dir,
        path,
        store,
        admin,
        journal,
        request,
    } = paid_world("price-v1", 20, &["run-failure", "run-success"]).await;
    let gate = Gate::new(mode);
    let broker = Arc::new(
        PersistentModelBroker::new(
            store.clone(),
            gate.clone(),
            BrokerConfig {
                billing_scope: "management-scope".into(),
                actor: "optimizer".into(),
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                max_cost_micros: 20,
                // AG-206: a worker that exits without settling (mode 2) leaves
                // a dispatched call that Admin may reconcile only after its
                // lease; keep that real-clock wait short.
                lease_seconds: if mode == 2 { 3 } else { 180 },
            },
        )
        .unwrap(),
    );
    let runner = paid_runner(&store);
    let runtime = ManagementOptimizationRuntime::new(
        broker,
        runner,
        journal,
        ManagementOptimizationSettings {
            model_digest: hash(b"fixture-model"),
            sampling_digest: hash(b"sampling"),
            max_suggestions: 1,
            protected_ranges: vec![],
            allow_rank_call: false,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        store.clone(),
        vec![admin.clone()],
        Some(runtime),
    )
    .unwrap();
    PaidFixture {
        _dir: dir,
        path,
        store,
        admin,
        gate,
        dispatcher,
        request,
    }
}
async fn paid_start(fx: &PaidFixture) -> ManagementJobV2 {
    let record = fx
        .dispatcher
        .submit(&fx.admin, "optimization.step", fx.request.clone())
        .await
        .unwrap();
    let id = record.identity().id.to_owned();
    tokio::time::timeout(Duration::from_secs(30), fx.gate.entered.notified())
        .await
        .expect("real broker never reached the configured transport");
    let current = decode_management_job(&raw_record(&fx.store, &fx.admin, &id).await).unwrap();
    assert_eq!(current.identity().state, ManagementJobState::Running);
    let job = match current {
        VersionedManagementJob::V2(v) => v,
        _ => panic!("expected v2 claim"),
    };
    assert!(!job.optimization.as_ref().unwrap().calls.is_empty());
    let progress = job.optimization.as_ref().unwrap();
    assert_eq!(
        progress
            .stages
            .iter()
            .filter(|s| s.kind == "step_prepared")
            .count(),
        1
    );
    let prepared = progress
        .stages
        .iter()
        .find(|s| s.kind == "step_prepared")
        .unwrap();
    assert_eq!(prepared.generation, job.generation);
    let mut session = fx.store.session().await.unwrap();
    let row = session
        .object_row(&fx.admin, "artifact", &prepared.artifact_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.owner, progress.journal_actor);
    assert_eq!(prepared.record_digest, hash(row.body.as_bytes()));
    let fact: evo_engine::optimization::StageFact = serde_json::from_str(&row.body).unwrap();
    fact.validate().unwrap();
    assert_eq!(fact.schema_version, "rsia.optimization.stage_fact.v2");
    assert_eq!(
        fact.kind,
        evo_engine::optimization::StageFactKind::StepPrepared
    );
    assert_eq!(fact.artifact_id, prepared.artifact_id);
    assert_eq!(fact.input_digest, prepared.input_digest);
    session.commit().await.unwrap();
    job
}
async fn paid_state(fx: &PaidFixture, id: &str, state: ManagementJobState) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let current = current(fx.dispatcher.status(&fx.admin, id).await.unwrap());
        if current.state == state {
            return current;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "actual worker did not reach {state:?}: {current:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn call_rows(fx: &PaidFixture) -> Vec<BudgetCallRecord> {
    let group = fx
        .gate
        .witnesses
        .lock()
        .unwrap()
        .first()
        .expect("actual transport witness")
        .group
        .clone();
    let mut s = fx.store.session().await.unwrap();
    let rows = s
        .budget_calls_for_group(&fx.admin, "management-scope", &group)
        .await
        .unwrap();
    s.commit().await.unwrap();
    rows
}
async fn reconcile(fx: &PaidFixture) {
    let witnesses = fx.gate.witnesses.lock().unwrap().clone();
    for witness in witnesses {
        // AG-206: a dispatched call is reconcilable only once the worker's
        // lease has expired on the real clock.
        loop {
            let call = fx
                .store
                .budget_call(&fx.admin, "management-scope", &witness.call_id)
                .await
                .unwrap()
                .unwrap();
            if call.state != BudgetCallState::Dispatched || now().unwrap() > call.lease_until {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        fx.store
            .reconcile_budget_call_cost(
                &fx.admin,
                "management-scope",
                &witness.call_id,
                &witness.charge,
                now().unwrap(),
            )
            .await
            .unwrap();
        // AG-209: a returned transport future already closed the execution. A
        // panicking worker (mode 2) never returns it, so its execution stays open
        // as a restart would find it; this close stands in for that restart.
        if fx.gate.mode == 2 {
            fx.store
                .close_budget_call_execution(
                    &fx.admin,
                    "management-scope",
                    &witness.call_id,
                    &witness.dispatch_id,
                    "actual_fixture_worker_exited",
                    now().unwrap(),
                )
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn draining_recovery_never_claims_or_reexecutes_request() {
    tokio::task::spawn_blocking(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for fault in ["missing", "redacted", "invalid"] {
                let fx = legacy("control_committed_holdout_not_committed").await;
                let id = fx.sample["job_id"].as_str().unwrap();
                let cid = fx.sample["request"]["control"]["id"].as_str().unwrap();
                let hid = fx.sample["request"]["holdout"]["id"].as_str().unwrap();
                let progress = IndependentEvaluationControl::registration_progress(
                    &fx.ctx, &fx.store, cid, hid,
                )
                .await
                .unwrap();
                let mut damaged = decode_management_job(&raw_record(&fx.store, &fx.ctx, id).await)
                    .unwrap()
                    .into_unfinished_v2()
                    .unwrap();
                // Explicit damaged-row fixtures derived from the actual old producer.
                // Source loss cannot turn its C reference into a new ordinary claim.
                damaged.state = ManagementJobState::Queued;
                damaged.lease_token = None;
                damaged.lease_until = 0;
                if fault == "invalid" {
                    damaged.generation = 0;
                }
                if fault != "redacted" {
                    damaged.result = Some(evo_storage::ManagementResultV2::Partial(
                        evo_storage::ManagementPartialResultV2::ControlRegistered {
                            control_id: cid.into(),
                            control_digest: progress.control_digest.clone().unwrap(),
                        },
                    ));
                }
                let mut s = fx.store.session().await.unwrap();
                s.put(&fx.ctx, "job", id, fx.ctx.actor(), &damaged)
                    .await
                    .unwrap();
                s.commit().await.unwrap();
                let admin = Context::new("n", "admin", Role::Admin).unwrap();
                let fresh = unclaimed(
                    fx.store.clone(),
                    admin.clone(),
                    "meta.start",
                    json!({
                        "schema_version": "rsia.management.meta_start.v1",
                        "request_key": format!("never-started-{fault}"),
                    }),
                )
                .await;
                let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
                    .await
                    .unwrap();
                for (ctx, identity, started) in [
                    (&fx.ctx, damaged.id.clone(), true),
                    (&admin, fresh.identity().id.to_owned(), false),
                ] {
                    let record = decode_management_job(&raw_record(&fx.store, ctx, &identity).await)
                        .unwrap();
                    let input = record.identity().private_input_ref;
                    if fault == "missing" {
                        sqlx::query(
                            "DELETE FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
                        )
                        .bind(input)
                        .execute(&pool)
                        .await
                        .unwrap();
                    } else {
                        let body = if fault == "redacted" {
                            json!({
                                "id": input,
                                "schema_version": "rsia.redacted.v1",
                                "state": "source_revoked",
                            })
                            .to_string()
                        } else {
                            // One duplicate key reaches the strict reader while
                            // remaining valid JSON for SQLite object storage.
                            legacy_body(&fx, "artifact", input).await.replacen(
                                '{',
                                "{\"schema_version\":\"rsia.management_private_input.v1\",",
                                1,
                            )
                        };
                        sqlx::query(
                            "UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?",
                        )
                        .bind(body)
                        .bind(input)
                        .execute(&pool)
                        .await
                        .unwrap();
                    }
                    let mut s = fx.store.session().await.unwrap();
                    assert_eq!(
                        s.capacity_usage_v41(now().unwrap() as u64)
                            .await
                            .unwrap()
                            .concurrent_dispatches,
                        1,
                    );
                    s.commit().await.unwrap();
                    let restart =
                        ManagementDispatcher::new(fx.store.clone(), vec![ctx.clone()]).unwrap();
                    assert_eq!(restart.recover_pending().await.unwrap(), 1);
                    let expected = if started {
                        ManagementJobState::Draining
                    } else {
                        ManagementJobState::Failed
                    };
                    let recovered = tokio::time::timeout(Duration::from_secs(10), async {
                        loop {
                            let recovered = current(restart.status(ctx, &identity).await.unwrap());
                            if recovered.state == expected {
                                break recovered;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .expect("source fault did not reach its evidence-backed state");
                    if started {
                        let mut expected = damaged.clone();
                        expected.state = ManagementJobState::Draining;
                        assert_eq!(
                            serde_json::to_value(&recovered).unwrap(),
                            serde_json::to_value(expected).unwrap(),
                        );
                        let view = restart.status_view(ctx, &identity).await.unwrap();
                        assert_eq!(
                            serde_json::to_value(view.fee_knowledge).unwrap()["state"],
                            "unknown_provenance",
                        );
                        assert!(view.pending_fees.is_none());
                    } else {
                        assert_eq!(recovered.generation, 0);
                        assert!(recovered.lease_token.is_none() && recovered.result.is_none());
                        assert_eq!(
                            recovered.error_code.as_deref(),
                            Some(match fault {
                                "redacted" => "source_revoked",
                                "missing" => "not_found",
                                _ => "invalid_input",
                            }),
                        );
                    }
                    let mut s = fx.store.session().await.unwrap();
                    assert_eq!(
                        s.capacity_usage_v41(now().unwrap() as u64)
                            .await
                            .unwrap()
                            .concurrent_dispatches,
                        1,
                    );
                    s.commit().await.unwrap();
                }
                pool.close().await;
                assert_eq!(
                    IndependentEvaluationControl::registration_progress(&fx.ctx, &fx.store, cid, hid)
                        .await
                        .unwrap(),
                    progress,
                );
            }
        });
        // These explicit history/never-started fixtures own no consumer I/O;
        // stop only their waiting reconciliation supervisors before returning.
        drop(runtime);
    })
    .await
    .unwrap();
    let (fx, claimed, draining) = tokio::task::spawn_blocking(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let fx = paid_fixture(1).await;
            let claimed = paid_start(&fx).await;
            fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
            fx.gate.release.add_permits(1);
            // Cancel can mark Draining before the broker and worker return.
            // Stop this runtime only after their real terminal checkpoint.
            let pending_started = Instant::now();
            let draining = loop {
                let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
                if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some()
                {
                    break job;
                }
                assert!(
                    pending_started.elapsed() < Duration::from_secs(60),
                    "actual worker did not record its draining terminal outcome: {job:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            assert_eq!(
                draining.pending_terminal_state,
                Some(evo_storage::ManagementPendingTerminalState::Blocked)
            );
            assert_eq!(draining.step, "optimization_completed");
            assert_eq!(draining.error_code.as_deref(), Some("model_usage_unknown"));
            assert!(draining.result.is_some());
            let result = serde_json::to_value(draining.result.as_ref().unwrap()).unwrap();
            let mut session = fx.store.session().await.unwrap();
            let terminal: evo_engine::optimization::StageFact = session
                .need(
                    &fx.admin,
                    "artifact",
                    result["stage_fact_id"].as_str().unwrap(),
                )
                .await
                .unwrap();
            terminal.validate().unwrap();
            assert_eq!(terminal.schema_version, "rsia.optimization.stage_fact.v1");
            assert_eq!(
                terminal.kind,
                evo_engine::optimization::StageFactKind::StepCompleted
            );
            assert_eq!(
                terminal.input_digest,
                result["input_digest"].as_str().unwrap()
            );
            assert_eq!(terminal.artifact_id, result["stage_fact_id"]);
            assert_eq!(terminal.payload["status"], "uncertain");
            assert_eq!(terminal.payload["reason"], "model_usage_unknown");
            session.commit().await.unwrap();
            (fx, claimed, draining)
        });
        // Actual model I/O already returned; ending its dedicated runtime now
        // drops only the waiting supervisor. This is a local recovery fixture,
        // not native kill/restart acceptance.
        drop(runtime);
        result
    })
    .await
    .unwrap();
    let before = fx.gate.calls.load(Ordering::SeqCst);
    let stored = raw_record(&fx.store, &fx.admin, &claimed.id).await;
    // Recovery must not call execute_request for an already draining record.
    let pending_image = full_image(&fx.path);
    let reopened = Store::open(&fx.path).await.unwrap();
    let restart = ManagementDispatcher::new(reopened, vec![fx.admin.clone()]).unwrap();
    restart.recover_pending().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), before);
    assert_eq!(
        current(restart.status(&fx.admin, &claimed.id).await.unwrap()).generation,
        draining.generation
    );
    assert_eq!(raw_record(&fx.store, &fx.admin, &claimed.id).await, stored);
    assert_eq!(full_image(&fx.path), pending_image);
    reconcile(&fx).await;
    let final_job = paid_state(&fx, &claimed.id, ManagementJobState::Blocked).await;
    assert_eq!(final_job.step, draining.step);
    assert_eq!(final_job.error_code, draining.error_code);
    assert_eq!(
        final_job.result.map(|x| serde_json::to_value(x).unwrap()),
        draining.result.map(|x| serde_json::to_value(x).unwrap())
    );
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn partial_with_unknown_pending_stays_draining_before_blocked() {
    // Healthy counterpart: the real Clamp pair keeps the incumbent after paid work.
    {
        let healthy = paid_fixture(0).await;
        let accepted = healthy
            .dispatcher
            .submit(&healthy.admin, "optimization.step", healthy.request.clone())
            .await
            .unwrap();
        let id = accepted.identity().id.to_owned();
        let done = paid_state(&healthy, &id, ManagementJobState::Blocked).await;
        assert_eq!(done.step, "optimization_completed");
        assert_eq!(
            done.error_code.as_deref(),
            Some("keep_incumbent_not_improved")
        );
        assert!(!done.cancel_requested);
        assert!(done.pending_terminal_state.is_none());
        let result = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
        assert_eq!(result["result"], "optimization_step_completed");
        let progress = done.optimization.as_ref().unwrap();
        let mut session = healthy.store.session().await.unwrap();
        for (kind, schema) in [
            ("step_prepared", "rsia.optimization.stage_fact.v2"),
            ("step_completed", "rsia.optimization.stage_fact.v1"),
        ] {
            assert_eq!(progress.stages.iter().filter(|s| s.kind == kind).count(), 1);
            let reference = progress.stages.iter().find(|s| s.kind == kind).unwrap();
            assert_eq!(reference.generation, done.generation);
            let row = session
                .object_row(&healthy.admin, "artifact", &reference.artifact_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.owner, progress.journal_actor);
            assert_eq!(reference.record_digest, hash(row.body.as_bytes()));
            let fact: evo_engine::optimization::StageFact =
                serde_json::from_str(&row.body).unwrap();
            fact.validate().unwrap();
            assert_eq!(fact.schema_version, schema);
            assert_eq!(serde_json::to_value(fact.kind).unwrap(), kind);
            assert_eq!(fact.artifact_id, reference.artifact_id);
            assert_eq!(fact.input_digest, reference.input_digest);
            if kind == "step_completed" {
                assert_eq!(result["stage_fact_id"], fact.artifact_id);
                assert_eq!(result["input_digest"], fact.input_digest);
                assert_eq!(fact.payload["status"], "rejected");
                assert_eq!(fact.payload["reason"], "keep_incumbent_not_improved");
                assert_eq!(
                    fact.payload["class"],
                    json!({"class":"keep_incumbent_not_improved", "parent_total_micros":1_000_000, "candidate_total_micros":1_000_000})
                );
            }
        }
        session.commit().await.unwrap();
        let calls = call_rows(&healthy).await;
        assert!(!calls.is_empty());
        assert!(
            calls
                .iter()
                .all(|c| c.actual_cost_micros.is_some() && c.execution_closed)
        );
        let root = healthy
            .store
            .root_budget(&healthy.admin, "management-scope")
            .await
            .unwrap()
            .unwrap();
        let actual_model_cost: i64 = healthy
            .gate
            .witnesses
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.charge.amount_micros)
            .sum();
        assert!(actual_model_cost > 0);
        assert_eq!(root.spent_micros, actual_model_cost);
        assert_eq!(root.reserved_micros, 0);
        let count = healthy.gate.calls.load(Ordering::SeqCst);
        let original = raw_record(&healthy.store, &healthy.admin, &id).await;
        let image = full_image(&healthy.path);
        let reopened = Store::open(&healthy.path).await.unwrap();
        let restart =
            ManagementDispatcher::new(reopened.clone(), vec![healthy.admin.clone()]).unwrap();
        assert_eq!(restart.recover_pending().await.unwrap(), 0);
        let replay = current(restart.status(&healthy.admin, &id).await.unwrap());
        assert_eq!(replay.generation, done.generation);
        let repeated = restart
            .submit(&healthy.admin, "optimization.step", healthy.request.clone())
            .await
            .unwrap();
        assert_eq!(repeated.identity().id, id);
        restart.cancel(&healthy.admin, &id).await.unwrap();
        assert_eq!(raw_record(&reopened, &healthy.admin, &id).await, original);
        assert_eq!(healthy.gate.calls.load(Ordering::SeqCst), count);
        assert_eq!(full_image(&healthy.path), image);
    }
    let fx = paid_fixture(0).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE owned_compile_fault(original_body TEXT)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER lose_one_owned_call AFTER UPDATE OF body ON objects WHEN NEW.kind='job' AND NOT EXISTS(SELECT 1 FROM owned_compile_fault) AND EXISTS(SELECT 1 FROM json_each(NEW.body,'$.optimization.stages') s WHERE json_extract(s.value,'$.kind')='edit_compiled') BEGIN INSERT INTO owned_compile_fault VALUES(NEW.body); UPDATE objects SET body=json_set(NEW.body,'$.cancel_requested',json('true'),'$.optimization.calls[0].generation',0) WHERE namespace=NEW.namespace AND kind=NEW.kind AND id=NEW.id; END").execute(&pool).await.unwrap();
    // A damaged registration is unreadable, not a different ledger: a call
    // dropped from it would instead end the job as foreign (plan2:D-122).
    let accepted = fx
        .dispatcher
        .submit(&fx.admin, "optimization.step", fx.request.clone())
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let pending = paid_state(&fx, &id, ManagementJobState::Draining).await;
    assert!(
        pending
            .optimization
            .as_ref()
            .unwrap()
            .stages
            .iter()
            .any(|s| s.kind == "edit_compiled")
    );
    let status = fx.dispatcher.status_view(&fx.admin, &id).await.unwrap();
    assert_eq!(
        serde_json::to_value(status.fee_knowledge).unwrap()["state"],
        "unknown_provenance"
    );
    assert!(status.pending_fees.is_none());
    let original: String = sqlx::query_scalar("SELECT original_body FROM owned_compile_fault")
        .fetch_one(&pool)
        .await
        .unwrap();
    let original: Value = serde_json::from_str(&original).unwrap();
    let mut restored: Value =
        serde_json::from_str(&raw_record(&fx.store, &fx.admin, &id).await).unwrap();
    restored["optimization"]["calls"] = original["optimization"]["calls"].clone();
    let mut s = fx.store.session().await.unwrap();
    s.put(&fx.admin, "job", &id, fx.admin.actor(), &restored)
        .await
        .unwrap();
    s.commit().await.unwrap();
    pool.close().await;
    let final_job = paid_state(&fx, &id, ManagementJobState::Blocked).await;
    assert_eq!(
        final_job.error_code.as_deref(),
        Some("blocked_partial_commit")
    );
    assert_eq!(
        final_job.cancel_arrival,
        Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
    );
    let calls = call_rows(&fx).await;
    assert!(!calls.is_empty());
    assert!(
        calls
            .iter()
            .all(|c| c.actual_cost_micros == Some(10) && c.execution_closed)
    );
}

#[tokio::test]
async fn missing_or_foreign_fee_binding_never_becomes_known_none() {
    for (redact, fault) in [(false, "missing"), (true, "foreign"), (false, "digest")] {
        let fx = paid_fixture(1).await;
        let claimed = paid_start(&fx).await;
        let mut altered = claimed.clone();
        match fault {
            "foreign" => {
                altered.optimization.as_mut().unwrap().calls[0].producer_actor =
                    "foreign-producer".into()
            }
            "digest" => {
                altered.optimization.as_mut().unwrap().calls[0].budget_ref_digest =
                    hash(b"different-original-budget-ref")
            }
            _ => altered.optimization.as_mut().unwrap().calls.clear(),
        }
        let mut s = fx.store.session().await.unwrap();
        s.put(&fx.admin, "job", &claimed.id, fx.admin.actor(), &altered)
            .await
            .unwrap();
        s.commit().await.unwrap();
        let view = fx
            .dispatcher
            .status_view(&fx.admin, &claimed.id)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(view.fee_knowledge).unwrap()["state"],
            "unknown_provenance"
        );
        assert!(view.pending_fees.is_none());
        let mut s = fx.store.session().await.unwrap();
        s.put(&fx.admin, "job", &claimed.id, fx.admin.actor(), &claimed)
            .await
            .unwrap();
        s.commit().await.unwrap();
        fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
        fx.gate.release.add_permits(1);
        // Cancel can mark Draining before the actual worker returns. Preserve
        // the outcome only after its observed-exit checkpoint has recorded it.
        let pending_started = Instant::now();
        let pending = loop {
            let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
            if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some() {
                break job;
            }
            assert!(
                pending_started.elapsed() < Duration::from_secs(60),
                "actual worker did not record its draining terminal outcome: {job:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let calls = call_rows(&fx).await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].state, BudgetCallState::Uncertain);
        if redact {
            let mut c = LifecycleStore::begin_revoke(
                &fx.admin,
                &fx.store,
                TypedObjectRef {
                    kind: "run".into(),
                    id: "run-failure".into(),
                },
                "after real paid dispatch",
                now().unwrap(),
            )
            .await
            .unwrap();
            for _ in 0..100 {
                c = LifecycleStore::cleanup_step(
                    &fx.admin,
                    &fx.store,
                    &c.job_id,
                    8,
                    now().unwrap(),
                )
                .await
                .unwrap();
                if c.state == CleanupState::Complete {
                    break;
                }
            }
            assert_eq!(c.state, CleanupState::Complete);
        }
        reconcile(&fx).await;
        let done = paid_state(&fx, &claimed.id, ManagementJobState::Blocked).await;
        assert_eq!(done.error_code, pending.error_code);
        assert_eq!(done.step, pending.step);
        assert_eq!(fx.gate.calls.load(Ordering::SeqCst), 1);
        let calls = call_rows(&fx).await;
        assert_eq!(calls[0].actual_cost_micros, Some(10));
        assert!(calls[0].execution_closed);
        let root = fx
            .store
            .root_budget(&fx.admin, "management-scope")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(root.spent_micros, 10);
        assert_eq!(root.reserved_micros, 0);
    }
}

#[tokio::test]
async fn background_exit_closes_from_real_progress_within_bound() {
    for long_step in [true, false] {
        let fx = paid_fixture(if long_step { 1 } else { 2 }).await;
        let claimed = paid_start(&fx).await;
        if long_step {
            tokio::time::sleep(Duration::from_secs(65)).await;
            let alive = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
            assert_eq!(alive.state, ManagementJobState::Running);
            assert_eq!(alive.generation, claimed.generation);
            assert_eq!(alive.lease_token, claimed.lease_token);
            assert!(alive.lease_until > now().unwrap());
            assert!(alive.lease_until > claimed.lease_until);
        }
        let exited = Instant::now();
        fx.gate.release.add_permits(1);
        let pending = paid_state(&fx, &claimed.id, ManagementJobState::Draining).await;
        assert!(exited.elapsed() <= Duration::from_secs(60));
        assert_eq!(pending.generation, claimed.generation);
        reconcile(&fx).await;
        let expected = if long_step {
            ManagementJobState::Blocked
        } else {
            ManagementJobState::Failed
        };
        let done = paid_state(&fx, &claimed.id, expected).await;
        assert_eq!(done.generation, claimed.generation);
        assert_eq!(fx.gate.calls.load(Ordering::SeqCst), 1);
        assert!(
            call_rows(&fx)
                .await
                .iter()
                .all(|c| c.actual_cost_micros == Some(10) && c.execution_closed)
        );
    }
}

fn full_image(path: &std::path::Path) -> serde_json::Value {
    let program = r#"
import json,sqlite3,struct,sys,urllib.parse
def qi(s):return '"'+s.replace('"','""')+'"'
def cell(k,v):
 if k==b'null':return ['null']
 if k==b'integer':return ['integer',str(v)]
 if k==b'real':return ['real',struct.pack('>d',v).hex()]
 if k in (b'text',b'blob'):return [k.decode(),v.hex()]
 raise AssertionError(k)
c=sqlite3.connect('file:'+urllib.parse.quote(sys.argv[1],safe='/')+'?mode=ro',uri=True,isolation_level=None);c.text_factory=bytes
c.execute('PRAGMA query_only=ON');c.execute('BEGIN');assert c.execute('PRAGMA integrity_check').fetchall()==[(b'ok',)]
schema=c.execute('SELECT type,name,tbl_name,rootpage,sql FROM sqlite_schema ORDER BY type COLLATE BINARY,name COLLATE BINARY').fetchall();tables=[]
for typ,n,_,_,ddl in schema:
 if typ!=b'table':continue
 name=n.decode();info=c.execute('PRAGMA table_xinfo('+qi(name)+')').fetchall();cols=[x[1].decode() for x in info if x[6]!=1]
 rowid=b'WITHOUT ROWID' not in (ddl or b'').upper();fields=['_rowid_'] if rowid else []
 for col in cols:fields.extend(['typeof('+qi(col)+')',qi(col)])
 rows=[]
 for v in c.execute('SELECT '+','.join(fields)+' FROM '+qi(name)):
  off=1 if rowid else 0;rows.append([str(v[0]) if rowid else None,[cell(v[off+2*i],v[off+2*i+1]) for i in range(len(cols))]])
 rows.sort(key=lambda v:json.dumps(v,separators=(',',':')));tables.append({'name':name,'columns':cols,'rowid':rowid,'rows':rows})
calls=c.execute('SELECT state,actual_cost_micros,execution_closed FROM root_budget_calls ORDER BY billing_scope,call_id').fetchall()
c.execute('ROLLBACK');c.close();print(json.dumps({'schema':[[a.hex(),b.hex(),d.hex(),p,None if sql is None else sql.hex()] for a,b,d,p,sql in schema],'tables':tables,'calls':[[s.decode(),a,x] for s,a,x in calls]},sort_keys=True,separators=(',',':')))
"#;
    let output = std::process::Command::new("python3")
        .args(["-I", "-B", "-c", program])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "owned readonly full database image failed"
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// AG-207: a cancelled paid step stays Draining (holding the only concurrent
/// dispatch slot) until its uncertain call is reconciled and its execution
/// closed. The closure operations that make this possible -- listing open
/// calls and reconciling them -- are claimed regardless of that slot, while a
/// new non-closure job still waits Queued behind it. Every state here comes
/// from the real broker, dispatcher and store; no job row is edited.
/// AG-209: the cancellation reaches the call first, and the returned transport
/// still closes its execution, so the reconciliation alone finishes the job.
#[tokio::test]
async fn closure_operations_are_claimed_while_a_draining_job_holds_the_dispatch_slot() {
    let fx = paid_fixture(1).await;
    let claimed = paid_start(&fx).await;
    fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
    fx.gate.release.add_permits(1);
    let pending_started = Instant::now();
    let draining = loop {
        let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
        if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some() {
            break job;
        }
        assert!(
            pending_started.elapsed() < Duration::from_secs(60),
            "actual worker did not record its draining terminal outcome: {job:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        draining.pending_terminal_state,
        Some(evo_storage::ManagementPendingTerminalState::Blocked)
    );
    let slot = || async {
        let mut s = fx.store.session().await.unwrap();
        let used = s
            .capacity_usage_v41(now().unwrap() as u64)
            .await
            .unwrap()
            .concurrent_dispatches;
        s.commit().await.unwrap();
        used
    };
    assert_eq!(slot().await, 1);
    let calls = call_rows(&fx).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Uncertain);
    assert!(calls[0].execution_closed);
    assert_eq!(
        calls[0].execution_close_reason.as_deref(),
        Some("transport_returned_usage_unknown")
    );
    let witness = fx.gate.witnesses.lock().unwrap()[0].clone();

    // A new non-closure job is still refused the slot and waits Queued.
    let other = fx
        .dispatcher
        .submit(
            &fx.admin,
            "budget.root.authorize",
            json!({
                "schema_version": "rsia.management.budget_root_authorize.v1",
                "request_key": "closure-slot-other-root",
                "root_budget_id": "closure-other-root",
                "billing_scope": "closure-other-scope",
                "allowed_namespaces": ["n"],
                "currency": "USD",
                "pricing_version": "price-v1",
                "payment_subject": "fixture-only",
                "authorization_receipt_digest": hash(b"closure-other-receipt"),
                "per_call_cap_micros": 20,
                "total_limit_micros": 1000,
            }),
        )
        .await
        .unwrap();
    let other_id = other.identity().id.to_owned();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        current(fx.dispatcher.status(&fx.admin, &other_id).await.unwrap()).state,
        ManagementJobState::Queued
    );
    assert_eq!(
        current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap()).state,
        ManagementJobState::Draining
    );

    let terminal = |id: String| {
        let fx = &fx;
        async move {
            let started = Instant::now();
            loop {
                let job = current(fx.dispatcher.status(&fx.admin, &id).await.unwrap());
                if matches!(
                    job.state,
                    ManagementJobState::Succeeded
                        | ManagementJobState::Failed
                        | ManagementJobState::Cancelled
                        | ManagementJobState::Blocked
                ) {
                    break job;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "closure job never reached a terminal state: {job:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };

    // The Admin lists the open call, then reconciles it from the bill.
    let listed = fx
        .dispatcher
        .submit(
            &fx.admin,
            "budget.calls.list_open",
            json!({
                "schema_version": "rsia.management.budget_calls_list_open.v1",
                "request_key": "closure-slot-list",
                "billing_scope": "management-scope",
            }),
        )
        .await
        .unwrap();
    let listed = terminal(listed.identity().id.to_owned()).await;
    assert_eq!(listed.state, ManagementJobState::Succeeded, "{listed:?}");
    let Some(evo_storage::ManagementResultV2::Budget(
        evo_storage::ManagementBudgetResultV2::OpenCallsListed { page },
    )) = &listed.result
    else {
        panic!("expected the open-call listing: {listed:?}");
    };
    assert!(
        page.entries
            .iter()
            .any(|entry| entry.call_id == witness.call_id)
    );
    let reconciled = fx
        .dispatcher
        .submit(
            &fx.admin,
            "budget.call.reconcile",
            json!({
                "schema_version": "rsia.management.budget_call_reconcile.v1",
                "request_key": "closure-slot-reconcile",
                "billing_scope": "management-scope",
                "call_id": witness.call_id,
                "provider_request_id": witness.charge.provider_request_id,
                "usage_record_id": witness.charge.usage_record_id,
                "output_digest": witness.charge.output_digest,
                "amount_micros": witness.charge.amount_micros,
                "currency": witness.charge.currency,
                "pricing_version": witness.charge.pricing_version,
            }),
        )
        .await
        .unwrap();
    let reconciled = terminal(reconciled.identity().id.to_owned()).await;
    assert_eq!(
        reconciled.state,
        ManagementJobState::Succeeded,
        "{reconciled:?}"
    );
    assert_eq!(reconciled.step, "call_reconciled");

    // Reconciled with its execution closed, nothing is pending: the Draining job
    // lands on its recorded terminal state and frees the slot.
    let done = paid_state(&fx, &claimed.id, ManagementJobState::Blocked).await;
    assert_eq!(done.step, draining.step);
    let calls = call_rows(&fx).await;
    assert_eq!(calls[0].state, BudgetCallState::Finalized);
    assert_eq!(calls[0].actual_cost_micros, Some(10));
    let other = terminal(other_id).await;
    assert_eq!(other.state, ManagementJobState::Succeeded, "{other:?}");
}

/// AG-184: a cancelled paid step drains with its call uncertain and its execution
/// open, and then the process crashes. The restart's startup, run in `rsia serve`
/// order on a reopened store, closes that execution as `process_restarted` (the
/// lock proves the executor ended), so once an Admin lists the open call and
/// reconciles it from the bill, the job lands on its recorded pending terminal
/// state. No execution is closed by hand and nothing is redispatched.
/// AG-209: its worker panics (mode 2), as a returned transport would close the
/// execution itself.
#[tokio::test]
async fn startup_recovery_lets_a_crashed_draining_job_reach_its_pending_terminal_state() {
    let (fx, claimed, draining) = tokio::task::spawn_blocking(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let fx = paid_fixture(2).await;
            let claimed = paid_start(&fx).await;
            fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
            fx.gate.release.add_permits(1);
            let started = Instant::now();
            let draining = loop {
                let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
                if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some()
                {
                    break job;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "actual worker did not record its draining terminal outcome: {job:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            (fx, claimed, draining)
        });
        // Ending the runtime ends this process's supervisor without any further
        // write: the crash.
        drop(runtime);
        result
    })
    .await
    .unwrap();
    assert_eq!(
        draining.pending_terminal_state,
        Some(evo_storage::ManagementPendingTerminalState::Cancelled)
    );
    let witness = fx.gate.witnesses.lock().unwrap()[0].clone();
    let reopened = Store::open(&fx.path).await.unwrap();
    let call = reopened
        .budget_call(&fx.admin, "management-scope", &witness.call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Uncertain);
    assert!(!call.execution_closed);

    // The restart, in `rsia serve` startup order.
    let restart = ManagementDispatcher::new(reopened.clone(), vec![fx.admin.clone()]).unwrap();
    // BEGIN AG-184 startup step
    assert_eq!(
        reopened
            .recover_interrupted_dispatches(now().unwrap())
            .await
            .unwrap(),
        [evo_storage::budget::BudgetCallKey {
            billing_scope: "management-scope".into(),
            call_id: witness.call_id.clone(),
        }]
    );
    // END AG-184 startup step
    restart.recover_pending().await.unwrap();
    reopened
        .recover_settled_open_executions(&fx.admin, now().unwrap())
        .await
        .unwrap();

    let terminal = |id: String| {
        let restart = &restart;
        let admin = &fx.admin;
        async move {
            let started = Instant::now();
            loop {
                let job = current(restart.status(admin, &id).await.unwrap());
                if matches!(
                    job.state,
                    ManagementJobState::Succeeded
                        | ManagementJobState::Failed
                        | ManagementJobState::Cancelled
                        | ManagementJobState::Blocked
                ) {
                    break job;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(90),
                    "{id} never reached a terminal state: {job:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let listed = restart
        .submit(
            &fx.admin,
            "budget.calls.list_open",
            json!({
                "schema_version": "rsia.management.budget_calls_list_open.v1",
                "request_key": "restart-list",
                "billing_scope": "management-scope",
            }),
        )
        .await
        .unwrap();
    let listed = terminal(listed.identity().id.to_owned()).await;
    assert_eq!(listed.state, ManagementJobState::Succeeded, "{listed:?}");
    let Some(evo_storage::ManagementResultV2::Budget(
        evo_storage::ManagementBudgetResultV2::OpenCallsListed { page },
    )) = &listed.result
    else {
        panic!("expected the open-call listing: {listed:?}");
    };
    assert!(
        page.entries
            .iter()
            .any(|entry| entry.call_id == witness.call_id)
    );
    let reconciled = restart
        .submit(
            &fx.admin,
            "budget.call.reconcile",
            json!({
                "schema_version": "rsia.management.budget_call_reconcile.v1",
                "request_key": "restart-reconcile",
                "billing_scope": "management-scope",
                "call_id": witness.call_id,
                "provider_request_id": witness.charge.provider_request_id,
                "usage_record_id": witness.charge.usage_record_id,
                "output_digest": witness.charge.output_digest,
                "amount_micros": witness.charge.amount_micros,
                "currency": witness.charge.currency,
                "pricing_version": witness.charge.pricing_version,
            }),
        )
        .await
        .unwrap();
    let reconciled = terminal(reconciled.identity().id.to_owned()).await;
    assert_eq!(
        reconciled.state,
        ManagementJobState::Succeeded,
        "{reconciled:?}"
    );
    assert_eq!(reconciled.step, "call_reconciled");

    // The supervisor of the restart re-reads the job's calls on its own period.
    let started = Instant::now();
    let done = loop {
        let job = current(restart.status(&fx.admin, &claimed.id).await.unwrap());
        if job.state != ManagementJobState::Draining {
            break job;
        }
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "PARENT-EXPECTED-FAILURE: the reconciled job still drains: {job:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(done.state, ManagementJobState::Cancelled, "{done:?}");
    assert_eq!(done.generation, draining.generation);
    assert_eq!(done.step, draining.step);
    assert_eq!(done.error_code, draining.error_code);
    let call = reopened
        .budget_call(&fx.admin, "management-scope", &witness.call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(10));
    assert_eq!(
        call.execution_close_reason.as_deref(),
        Some("process_restarted")
    );
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), 1);
}

/// AG-209: an uncancelled paid step whose transport returns an error drains with
/// its call uncertain. The returned future is the evidence that the execution
/// ended, so the broker closes it there, and an Admin's reconciliation from the
/// bill alone lets the job land on its recorded pending terminal state: nothing
/// closes an execution by hand and nothing is redispatched.
#[tokio::test]
async fn transport_failure_then_reconcile_alone_finishes_the_job() {
    let fx = paid_fixture(1).await;
    let claimed = paid_start(&fx).await;
    fx.gate.release.add_permits(1);
    let started = Instant::now();
    let draining = loop {
        let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
        if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some() {
            break job;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "actual worker did not record its draining terminal outcome: {job:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(!draining.cancel_requested);
    let witness = fx.gate.witnesses.lock().unwrap()[0].clone();
    let calls = call_rows(&fx).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Uncertain);
    assert_eq!(
        calls[0].terminal_reason.as_deref(),
        Some("transport_failed_after_dispatch")
    );
    assert_eq!(calls[0].actual_cost_micros, None);
    let closed_before_reconcile = calls[0].execution_closed;

    fx.store
        .reconcile_budget_call_cost(
            &fx.admin,
            "management-scope",
            &witness.call_id,
            &witness.charge,
            now().unwrap(),
        )
        .await
        .unwrap();
    // The supervisor re-reads the job's calls on its own period.
    let started = Instant::now();
    let done = loop {
        let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
        if job.state != ManagementJobState::Draining || started.elapsed() > Duration::from_secs(60)
        {
            break job;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        closed_before_reconcile && done.state != ManagementJobState::Draining,
        "AG-209 PARENT-EXPECTED-FAILURE: execution closed before reconciliation = \
         {closed_before_reconcile}; the job after reconciliation: {done:?}"
    );
    assert_eq!(
        draining.pending_terminal_state,
        Some(evo_storage::ManagementPendingTerminalState::Blocked)
    );
    assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
    assert_eq!(done.generation, draining.generation);
    assert_eq!(done.step, draining.step);
    assert_eq!(done.error_code, draining.error_code);

    let call = fx
        .store
        .budget_call(&fx.admin, "management-scope", &witness.call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(10));
    assert!(call.execution_closed);
    assert_eq!(
        call.execution_close_reason.as_deref(),
        Some("transport_returned_usage_unknown")
    );
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    let closes: Vec<String> = sqlx::query_scalar(
        "SELECT details FROM root_budget_events WHERE call_id=? AND event_kind='execution_closed'",
    )
    .bind(&witness.call_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(closes.len(), 1, "{closes:?}");
    assert_eq!(
        serde_json::from_str::<Value>(&closes[0]).unwrap(),
        json!({
            "dispatch_id": witness.dispatch_id,
            "reason": "transport_returned_usage_unknown",
        })
    );
    let root = fx
        .store
        .root_budget(&fx.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, 10));
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), 1);
}

/// AG-209: the way out registered for a worker that never returns its transport
/// future. An uncancelled paid step whose worker panics (mode 2) drains with its
/// call dispatched and its execution open. Once the call's lease has expired an
/// Admin reconciles it, which finalizes it but leaves the execution open, so the
/// job still drains. The restart's startup step then closes the execution as
/// `process_restarted`, and the job lands on its recorded pending terminal state.
#[tokio::test]
async fn lease_expiry_reconcile_then_restart_finishes_a_panicked_job() {
    let fx = paid_fixture(2).await;
    let claimed = paid_start(&fx).await;
    fx.gate.release.add_permits(1);
    let started = Instant::now();
    let draining = loop {
        let job = current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap());
        if job.state == ManagementJobState::Draining && job.pending_terminal_state.is_some() {
            break job;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "actual worker did not record its draining terminal outcome: {job:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(!draining.cancel_requested);
    assert_eq!(
        draining.pending_terminal_state,
        Some(evo_storage::ManagementPendingTerminalState::Failed)
    );
    let witness = fx.gate.witnesses.lock().unwrap()[0].clone();
    let call = fx
        .store
        .budget_call(&fx.admin, "management-scope", &witness.call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Dispatched);
    assert!(!call.execution_closed);

    // A dispatched call is reconcilable only once its lease has expired.
    while now().unwrap() <= call.lease_until {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let reconciled = fx
        .store
        .reconcile_budget_call_cost(
            &fx.admin,
            "management-scope",
            &witness.call_id,
            &witness.charge,
            now().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.state, BudgetCallState::Finalized);
    assert_eq!(reconciled.actual_cost_micros, Some(10));
    assert!(!reconciled.execution_closed);
    assert_eq!(
        current(fx.dispatcher.status(&fx.admin, &claimed.id).await.unwrap()).state,
        ManagementJobState::Draining
    );

    // The restart's startup step. The worker has exited and nothing dispatches.
    assert_eq!(
        fx.store
            .recover_interrupted_dispatches(now().unwrap())
            .await
            .unwrap(),
        [evo_storage::budget::BudgetCallKey {
            billing_scope: "management-scope".into(),
            call_id: witness.call_id.clone(),
        }]
    );
    let done = paid_state(&fx, &claimed.id, ManagementJobState::Failed).await;
    assert_eq!(done.generation, draining.generation);
    assert_eq!(done.step, draining.step);
    assert_eq!(done.error_code, draining.error_code);
    let call = fx
        .store
        .budget_call(&fx.admin, "management-scope", &witness.call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(10));
    assert_eq!(
        call.execution_close_reason.as_deref(),
        Some("process_restarted")
    );
    let root = fx
        .store
        .root_budget(&fx.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, 10));
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), 1);
}

/// Runs `status_view` so that `rows` commit between its first and its second
/// session: the store hands out its one connection in the order it was asked for.
async fn status_across_a_move(
    fx: &PaidFixture,
    id: &str,
    rows: Vec<(&'static str, String, Value)>,
) -> Result<Value> {
    let held = fx.store.session().await.unwrap();
    let read = tokio::spawn({
        let (d, admin, id) = (fx.dispatcher.clone(), fx.admin.clone(), id.to_owned());
        async move { d.status_view(&admin, &id).await }
    });
    tokio::task::yield_now().await;
    let step = tokio::spawn({
        let (store, admin) = (fx.store.clone(), fx.admin.clone());
        async move {
            let mut s = store.session().await.unwrap();
            for (kind, id, body) in &rows {
                s.put(&admin, kind, id, admin.actor(), body).await.unwrap();
            }
            s.commit().await.unwrap();
        }
    });
    tokio::task::yield_now().await;
    assert!(!read.is_finished() && !step.is_finished());
    held.commit().await.unwrap();
    let view = read.await.unwrap();
    step.await.unwrap();
    view.map(|view| serde_json::to_value(view).unwrap())
}

#[tokio::test]
async fn an_optimization_status_answers_from_the_job_it_moved_to_while_it_was_read() {
    let fx = paid_fixture(0).await;
    let accepted = fx
        .dispatcher
        .submit(&fx.admin, "optimization.step", fx.request.clone())
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let done = paid_state(&fx, &id, ManagementJobState::Blocked).await;
    let finished = serde_json::to_value(&done).unwrap();
    let settled =
        serde_json::to_value(fx.dispatcher.status_view(&fx.admin, &id).await.unwrap()).unwrap();
    let queued: Value = {
        let mut queued = finished.clone();
        let accepted = serde_json::to_value(&accepted).unwrap();
        for (key, value) in accepted.as_object().unwrap() {
            queued[key] = value.clone();
        }
        for key in ["result", "optimization", "pending_terminal_state"] {
            if accepted.get(key).is_none() {
                queued.as_object_mut().unwrap().remove(key);
            }
        }
        queued
    };
    let put = |rows: Vec<(&'static str, String, Value)>| {
        let (store, admin) = (fx.store.clone(), fx.admin.clone());
        async move {
            let mut s = store.session().await.unwrap();
            for (kind, id, body) in &rows {
                s.put(&admin, kind, id, admin.actor(), body).await.unwrap();
            }
            s.commit().await.unwrap();
        }
    };
    // Queued when first read, finished when the accounting is read: the answer is the
    // finished job with its own effects and calls, nothing of the queued one.
    put(vec![("job", id.clone(), queued.clone())]).await;
    let view = status_across_a_move(&fx, &id, vec![("job", id.clone(), finished.clone())])
        .await
        .expect("a job that moved is not a refusal");
    assert_eq!(view, settled);
    assert_eq!(view["state"], "blocked");
    assert_eq!(view["fee_knowledge"]["state"], "trusted_calls");
    // A job that moved to `succeeded` while the cleanup redacted its private input is
    // refused, as it is when it is first read in that state.
    let mut succeeded = finished;
    succeeded["state"] = json!("succeeded");
    put(vec![("job", id.clone(), queued)]).await;
    let refused = status_across_a_move(
        &fx,
        &id,
        vec![
            ("job", id.clone(), succeeded),
            (
                "artifact",
                done.private_input_ref.clone(),
                json!({"schema_version": "rsia.redacted.v1"}),
            ),
        ],
    )
    .await;
    assert!(
        matches!(&refused, Err(Error::Conflict(reason)) if reason.contains("was redacted because its source was revoked")),
        "{refused:?}"
    );
}

// ---- Closing a step whose ledger is not its own (plan2:D-122, plan2:H2-11 (10)) ----

const FOREIGN_SCOPE: &str = "foreign-scope";
const FOREIGN_CHARGE: i64 = 1;

fn foreign_charge(call_id: &str) -> UsageCharge {
    UsageCharge {
        amount_micros: FOREIGN_CHARGE,
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        provider_request_id: format!("foreign-provider-{call_id}"),
        usage_record_id: format!("foreign-usage-{call_id}"),
        output_digest: Some(hash(b"foreign")),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Foreign {
    Reserved { lease_seconds: i64 },
    ExpiredReserved,
    Uncertain,
    Finalized,
}

/// A row under the job's group that no claim wrote, on a root of its own so that
/// it takes none of the job root's concurrency.
async fn foreign_row(fx: &PaidFixture, group: &str, call_id: &str, kind: Foreign) {
    foreign_row_in(&fx.store, &fx.admin, group, call_id, kind).await;
}

async fn foreign_row_in(store: &Store, admin: &Context, group: &str, call_id: &str, kind: Foreign) {
    store
        .authorize_root_budget(
            admin,
            &RootBudgetAuthorization {
                root_budget_id: "foreign-root".into(),
                billing_scope: FOREIGN_SCOPE.into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "software-fixture".into(),
                authorization_receipt_digest: hash(b"foreign-budget"),
                per_call_cap_micros: 2,
                total_limit_micros: 100,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let at = now().unwrap();
    let (reserved_at, lease_until) = match kind {
        Foreign::ExpiredReserved => (1000, 1001),
        Foreign::Reserved { lease_seconds } => (at, at + lease_seconds),
        _ => (at, at + 600),
    };
    let reservation = BudgetCallReservation {
        billing_scope: FOREIGN_SCOPE.into(),
        call_id: call_id.into(),
        dispatch_group_id: group.into(),
        stage: BudgetStage::Reflection,
        actual_input_digest: hash(call_id.as_bytes()),
        request_artifact: None,
        max_cost_micros: 2,
        lease_token: "foreign-lease".into(),
        lease_until,
        now: reserved_at,
    };
    store
        .reserve_budget_call(admin, &reservation)
        .await
        .unwrap();
    if !matches!(kind, Foreign::Uncertain | Foreign::Finalized) {
        return;
    }
    let fence = BudgetCallFence {
        billing_scope: FOREIGN_SCOPE.into(),
        call_id: call_id.into(),
        actual_input_digest: reservation.actual_input_digest.clone(),
        lease_token: reservation.lease_token.clone(),
        lease_epoch: 1,
        now: now().unwrap(),
    };
    let dispatch_id = store
        .begin_budget_dispatch(admin, &fence)
        .await
        .unwrap()
        .call
        .dispatch_id
        .unwrap();
    if kind == Foreign::Uncertain {
        store
            .mark_budget_call_uncertain(admin, &fence, "foreign_link_lost")
            .await
            .unwrap();
    } else {
        store
            .finalize_budget_call(admin, &fence, &foreign_charge(call_id))
            .await
            .unwrap();
    }
    store
        .close_budget_call_execution(
            admin,
            FOREIGN_SCOPE,
            call_id,
            &dispatch_id,
            "foreign_worker_exited",
            now().unwrap(),
        )
        .await
        .unwrap();
}

fn group_of(fx: &PaidFixture) -> String {
    fx.gate.witnesses.lock().unwrap()[0].group.clone()
}

async fn sql(fx: &PaidFixture) -> sqlx::SqlitePool {
    sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap()
}

async fn count(fx: &PaidFixture, query: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
        .fetch_one(&sql(fx).await)
        .await
        .unwrap()
}

async fn audits(fx: &PaidFixture, operation: &str) -> i64 {
    count(
        fx,
        &format!(
            "SELECT COUNT(*) FROM audit WHERE json_extract(payload,'$.operation')='{operation}'"
        ),
    )
    .await
}

async fn root_stop(fx: &PaidFixture, scope: &str) -> Option<String> {
    let root = fx
        .store
        .root_budget(&fx.admin, scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(root.stopped, root.stop_reason.is_some());
    root.stop_reason
}

async fn dispatch_slots(fx: &PaidFixture) -> usize {
    let mut session = fx.store.session().await.unwrap();
    let usage = session
        .capacity_usage_v41(now().unwrap() as u64)
        .await
        .unwrap();
    session.commit().await.unwrap();
    usage.concurrent_dispatches as usize
}

async fn raw_job(fx: &PaidFixture, id: &str) -> ManagementJobV2 {
    current(decode_management_job(&raw_record(&fx.store, &fx.admin, id).await).unwrap())
}

/// The terminal of an unbalanced step, with every claim that does not depend on
/// which rows differ.
async fn ledger_terminal(
    fx: &PaidFixture,
    id: &str,
    code: &str,
) -> (
    Vec<ManagementForeignLedgerCall>,
    Vec<ManagementMissingLedgerCall>,
) {
    let done = paid_state(fx, id, ManagementJobState::Blocked).await;
    assert_eq!(done.error_code.as_deref(), Some(code), "{done:?}");
    assert_eq!(done.step, "optimization_ledger_unbalanced");
    assert_eq!(done.pending_terminal_state, None);
    assert_eq!(done.lease_token, None);
    assert!(
        done.finished_at.is_some_and(|ts| ts >= done.created_at),
        "ledger-imbalance terminal job must record finished_at: {done:?}"
    );
    let Some(ManagementResultV2::Optimization(
        ManagementOptimizationResultV2::OptimizationLedgerUnbalanced {
            foreign_calls,
            missing_calls,
        },
    )) = done.result
    else {
        panic!("expected the two call lists: {done:?}");
    };
    assert_eq!(
        audits(fx, &format!("management.optimization.{code}")).await,
        1
    );
    assert_eq!(dispatch_slots(fx).await, 0);
    assert_eq!(
        count(fx, "SELECT COUNT(*) FROM view_candidate_index").await,
        0
    );
    // The status read serves the new result and claims no closed account.
    let view = fx.dispatcher.status_view(&fx.admin, id).await.unwrap();
    assert_eq!(
        serde_json::to_value(&view.fee_knowledge).unwrap()["state"],
        "unknown_provenance"
    );
    assert!(view.pending_fees.is_none());
    assert_eq!(
        serde_json::to_value(&view).unwrap()["result"]["result"],
        "optimization_ledger_unbalanced"
    );
    (foreign_calls, missing_calls)
}

#[tokio::test]
async fn a_step_without_edits_still_succeeds_on_its_own_ledger() {
    let fx = paid_fixture(4).await;
    let claimed = paid_start(&fx).await;
    let done = paid_state(&fx, &claimed.id, ManagementJobState::Succeeded).await;
    assert_eq!(done.error_code, None);
    assert_eq!(root_stop(&fx, "management-scope").await, None);
    assert_eq!(
        audits(&fx, "management.optimization.candidate_ledger_unequal").await,
        0
    );
}

#[tokio::test]
async fn a_broker_without_a_claim_refuses_a_job_group() {
    let fx = paid_fixture(4).await;
    let claimed = paid_start(&fx).await;
    let done = paid_state(&fx, &claimed.id, ManagementJobState::Succeeded).await;
    let prepared = done
        .optimization
        .as_ref()
        .unwrap()
        .stages
        .iter()
        .find(|stage| stage.kind == "dispatch_prepared")
        .unwrap();
    let mut session = fx.store.session().await.unwrap();
    let fact: evo_engine::optimization::StageFact = session
        .need(&fx.admin, "artifact", &prepared.artifact_id)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let bound: evo_engine::model::ReadBoundModelRequest =
        serde_json::from_value(fact.payload).unwrap();
    let mut request = bound.request.clone();
    request.request_id = "claimless-request".into();
    let broker = PersistentModelBroker::new(
        fx.store.clone(),
        fx.gate.clone(),
        BrokerConfig {
            billing_scope: "management-scope".into(),
            actor: "optimizer".into(),
            currency: "USD".into(),
            pricing_version: "price-v1".into(),
            max_cost_micros: 20,
            lease_seconds: 180,
        },
    )
    .unwrap();
    let before = call_rows(&fx).await.len();
    let calls = fx.gate.calls.load(Ordering::SeqCst);
    let refused = |result: Result<evo_engine::model::ModelResponse>| {
        matches!(result, Err(Error::Conflict(code))
            if code == "management_job_group_requires_claim")
    };
    assert!(refused(broker.dispatch(request.clone()).await));
    assert!(refused(broker.dispatch_compiler_bound(bound.clone()).await));
    // The job's own settled request is refused before its row is looked at.
    assert!(refused(broker.dispatch(bound.request.clone()).await));
    assert_eq!(call_rows(&fx).await.len(), before);
    assert_eq!(fx.gate.calls.load(Ordering::SeqCst), calls);
    // Same prefix, not a job identity: the guard lets it through.
    request.episode_id = "management-episode-of-another-kind".into();
    assert!(!refused(broker.dispatch(request).await));
}

#[tokio::test]
async fn foreign_rows_that_are_closed_or_releasable_end_the_step() {
    for (kind, state, actual) in [
        (Foreign::ExpiredReserved, BudgetCallState::Released, None),
        (
            Foreign::Finalized,
            BudgetCallState::Finalized,
            Some(FOREIGN_CHARGE),
        ),
    ] {
        let fx = paid_fixture(3).await;
        let claimed = paid_start(&fx).await;
        foreign_row(&fx, &group_of(&fx), "foreign-call", kind).await;
        fx.gate.release.add_permits(100);
        let (foreign, missing) = ledger_terminal(&fx, &claimed.id, "foreign_ledger_call").await;
        assert_eq!(missing, []);
        assert_eq!(
            foreign,
            [ManagementForeignLedgerCall {
                billing_scope: FOREIGN_SCOPE.into(),
                call_id: "foreign-call".into(),
                state,
                reserved_micros: 2,
                actual_cost_micros: actual,
                mismatch: None,
            }]
        );
        assert_eq!(root_stop(&fx, "management-scope").await, None);
        assert_eq!(root_stop(&fx, FOREIGN_SCOPE).await, None);
        let root = fx
            .store
            .root_budget(&fx.admin, FOREIGN_SCOPE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(root.reserved_micros, 0);
        assert_eq!(root.spent_micros, actual.unwrap_or(0));
    }
}

#[tokio::test]
async fn a_live_foreign_reservation_is_waited_for_and_an_uncertain_row_is_reconciled() {
    for uncertain in [false, true] {
        let fx = paid_fixture(3).await;
        let claimed = paid_start(&fx).await;
        let kind = if uncertain {
            Foreign::Uncertain
        } else {
            Foreign::Reserved { lease_seconds: 25 }
        };
        foreign_row(&fx, &group_of(&fx), "foreign-call", kind).await;
        fx.gate.release.add_permits(100);
        let waiting = paid_state(&fx, &claimed.id, ManagementJobState::Draining).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let row = fx
            .store
            .budget_call(&fx.admin, FOREIGN_SCOPE, "foreign-call")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.state,
            if uncertain {
                BudgetCallState::Uncertain
            } else {
                BudgetCallState::Reserved
            }
        );
        assert_eq!(
            raw_job(&fx, &waiting.id).await.state,
            ManagementJobState::Draining
        );
        if !uncertain {
            // A cancelled job ends with the same code.
            fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
        }
        if uncertain {
            let charge = foreign_charge("foreign-call");
            let reconcile = fx
                .dispatcher
                .submit(
                    &fx.admin,
                    "budget.call.reconcile",
                    json!({
                        "schema_version": "rsia.management.budget_call_reconcile.v1",
                        "request_key": "reconcile-foreign",
                        "billing_scope": FOREIGN_SCOPE,
                        "call_id": "foreign-call",
                        "provider_request_id": charge.provider_request_id,
                        "usage_record_id": charge.usage_record_id,
                        "output_digest": charge.output_digest,
                        "amount_micros": charge.amount_micros,
                        "currency": charge.currency,
                        "pricing_version": charge.pricing_version,
                    }),
                )
                .await
                .unwrap();
            paid_state(&fx, reconcile.identity().id, ManagementJobState::Succeeded).await;
        }
        let (foreign, missing) = ledger_terminal(&fx, &claimed.id, "foreign_ledger_call").await;
        assert_eq!(missing, []);
        assert_eq!(foreign.len(), 1);
        let done = raw_job(&fx, &claimed.id).await;
        if uncertain {
            assert_eq!(foreign[0].state, BudgetCallState::Finalized);
        } else {
            assert_eq!(foreign[0].state, BudgetCallState::Released);
            assert_eq!(
                done.cancel_arrival,
                Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
            );
        }
    }
}

/// A step drained behind its one uncertain call.
async fn drained(fx: &PaidFixture) -> (ManagementJobV2, BudgetCallRecord) {
    let claimed = paid_start(fx).await;
    fx.gate.release.add_permits(1);
    let waiting = loop {
        let job = paid_state(fx, &claimed.id, ManagementJobState::Draining).await;
        if job.pending_terminal_state.is_some() {
            break job;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let mut rows = call_rows(fx).await;
    assert_eq!(rows.len(), 1);
    (waiting, rows.remove(0))
}

async fn delete_row(fx: &PaidFixture, call_id: &str) {
    let done = sqlx::query("DELETE FROM root_budget_calls WHERE billing_scope=? AND call_id=?")
        .bind("management-scope")
        .bind(call_id)
        .execute(&sql(fx).await)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// Gives the row another request, with a digest that fits its new body.
async fn rewrite_request(fx: &PaidFixture, call_id: &str) {
    let body = r#"{"rewritten":true}"#;
    let done = sqlx::query(
        "UPDATE root_budget_calls SET request_artifact_body=?,request_artifact_digest=?
         WHERE billing_scope=? AND call_id=?",
    )
    .bind(body)
    .bind(hash(body.as_bytes()))
    .bind("management-scope")
    .bind(call_id)
    .execute(&sql(fx).await)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

async fn last_event(fx: &PaidFixture, call_id: &str) -> String {
    sqlx::query_scalar(
        "SELECT event_kind FROM root_budget_events WHERE billing_scope='management-scope'
         AND call_id=? ORDER BY seq DESC LIMIT 1",
    )
    .bind(call_id)
    .fetch_one(&sql(fx).await)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_missing_call_stops_the_root_with_and_without_a_foreign_row() {
    for with_foreign in [false, true] {
        let fx = paid_fixture(1).await;
        let (waiting, call) = drained(&fx).await;
        let registered = waiting.optimization.as_ref().unwrap().calls[0].clone();
        if with_foreign {
            foreign_row(
                &fx,
                &group_of(&fx),
                "foreign-call",
                Foreign::ExpiredReserved,
            )
            .await;
        }
        let kind = last_event(&fx, &call.call_id).await;
        let before = fx
            .store
            .root_budget(&fx.admin, "management-scope")
            .await
            .unwrap()
            .unwrap();
        delete_row(&fx, &call.call_id).await;
        let (foreign, missing) = ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
        assert_eq!(foreign.len(), usize::from(with_foreign));
        assert_eq!(
            missing,
            [ManagementMissingLedgerCall {
                billing_scope: "management-scope".into(),
                call_id: call.call_id.clone(),
                root_budget_id: registered.root_budget_id.clone(),
                request_digest: registered.request_digest.clone(),
                producer: registered.producer,
                amount: ManagementLedgerAmount::Unknown,
                last_event: Some(ManagementLedgerCallEvent {
                    kind,
                    amount_micros: None,
                }),
                mismatch: None,
            }]
        );
        assert_eq!(
            root_stop(&fx, "management-scope").await.as_deref(),
            Some("ledger_call_missing")
        );
        let after = fx
            .store
            .root_budget(&fx.admin, "management-scope")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.spent_micros, before.spent_micros);
        assert_eq!(after.reserved_micros, before.reserved_micros);
    }
}

#[tokio::test]
async fn a_changed_request_is_listed_twice_and_waits_for_its_row() {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    rewrite_request(&fx, &call.call_id).await;
    // Still uncertain: the rewritten row is waited for like a foreign one.
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(
        raw_job(&fx, &waiting.id).await.state,
        ManagementJobState::Draining
    );
    assert_eq!(root_stop(&fx, "management-scope").await, None);
    reconcile(&fx).await;
    let (foreign, missing) = ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
    assert_eq!(foreign.len(), 1);
    assert_eq!(missing.len(), 1);
    assert_eq!(foreign[0].call_id, call.call_id);
    assert_eq!(missing[0].call_id, call.call_id);
    assert_eq!(foreign[0].actual_cost_micros, Some(10));
    assert_eq!(foreign[0].mismatch, Some(vec!["request_digest".into()]));
    assert_eq!(missing[0].mismatch, foreign[0].mismatch);
    assert_eq!(
        root_stop(&fx, "management-scope").await.as_deref(),
        Some("ledger_call_missing")
    );
}

#[tokio::test]
async fn a_renewed_lease_is_not_a_difference_after_redaction() {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    sqlx::query(
        "UPDATE root_budget_calls SET lease_token='renewed-lease',lease_epoch=lease_epoch+1
         WHERE billing_scope='management-scope' AND call_id=?",
    )
    .bind(&call.call_id)
    .execute(&sql(&fx).await)
    .await
    .unwrap();
    let mut cleanup = LifecycleStore::begin_revoke(
        &fx.admin,
        &fx.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-failure".into(),
        },
        "after real paid dispatch",
        now().unwrap(),
    )
    .await
    .unwrap();
    while cleanup.state != CleanupState::Complete {
        cleanup =
            LifecycleStore::cleanup_step(&fx.admin, &fx.store, &cleanup.job_id, 8, now().unwrap())
                .await
                .unwrap();
    }
    reconcile(&fx).await;
    let done = paid_state(&fx, &waiting.id, ManagementJobState::Blocked).await;
    assert_eq!(done.error_code, waiting.error_code);
    assert_eq!(done.step, waiting.step);
}

#[tokio::test]
async fn a_failure_in_any_closing_write_leaves_nothing_and_can_be_redone() {
    let triggers = [
        "CREATE TRIGGER fault BEFORE UPDATE ON root_budgets WHEN NEW.stopped=1
         BEGIN SELECT RAISE(ABORT,'injected'); END",
        "CREATE TRIGGER fault BEFORE INSERT ON audit
         WHEN json_extract(NEW.payload,'$.operation')='management.optimization.ledger_call_missing'
         BEGIN SELECT RAISE(ABORT,'injected'); END",
        "CREATE TRIGGER fault BEFORE UPDATE ON objects
         WHEN NEW.kind='job' AND json_extract(NEW.body,'$.state')='blocked'
         BEGIN SELECT RAISE(ABORT,'injected'); END",
    ];
    let runs = triggers.map(|trigger| async move {
        let fx = paid_fixture(1).await;
        let (waiting, call) = drained(&fx).await;
        sqlx::query(trigger).execute(&sql(&fx).await).await.unwrap();
        delete_row(&fx, &call.call_id).await;
        // Longer than the supervisor's period: the closing has been tried.
        tokio::time::sleep(Duration::from_secs(25)).await;
        assert_eq!(
            raw_job(&fx, &waiting.id).await.state,
            ManagementJobState::Draining
        );
        assert_eq!(root_stop(&fx, "management-scope").await, None);
        assert_eq!(
            audits(&fx, "management.optimization.ledger_call_missing").await,
            0
        );
        sqlx::query("DROP TRIGGER fault")
            .execute(&sql(&fx).await)
            .await
            .unwrap();
        ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
    });
    let [a, b, c] = runs;
    tokio::join!(a, b, c);
}

#[tokio::test]
async fn an_oversized_terminal_keeps_the_job_draining_with_the_root_stopped() {
    for missing in [false, true] {
        let mut fx = paid_fixture(1).await;
        fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
        let (waiting, call) = drained(&fx).await;
        if missing {
            delete_row(&fx, &call.call_id).await;
        } else {
            foreign_row(&fx, &group_of(&fx), "foreign-call", Foreign::Finalized).await;
            reconcile(&fx).await;
        }
        let diagnosed = |job: &ManagementJobV2| {
            job.diagnostics
                .iter()
                .filter(|d| d.code == "management_record_too_large")
                .count()
        };
        let started = Instant::now();
        let held = loop {
            let job = raw_job(&fx, &waiting.id).await;
            if diagnosed(&job) > 0 {
                break job;
            }
            assert!(started.elapsed() < Duration::from_secs(60), "{job:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(held.state, ManagementJobState::Draining);
        assert_eq!(held.result.is_none(), waiting.result.is_none());
        let stop = missing.then(|| "ledger_call_missing".to_owned());
        let expected = i64::from(missing);
        for round in 0..2 {
            assert_eq!(root_stop(&fx, "management-scope").await, stop);
            assert_eq!(
                audits(&fx, "management.optimization.ledger_call_missing").await,
                expected
            );
            if round == 0 {
                // The supervisor closes again on its period.
                tokio::time::sleep(Duration::from_secs(25)).await;
                let again = raw_job(&fx, &waiting.id).await;
                assert_eq!(
                    serde_json::to_value(&again).unwrap(),
                    serde_json::to_value(&held).unwrap()
                );
            }
        }
    }
}

/// An overflow raised by a foreign row must not count as the record of a call
/// that goes missing afterwards.
#[tokio::test]
async fn a_call_missing_after_an_oversized_foreign_terminal_is_still_audited() {
    let mut fx = paid_fixture(1).await;
    fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
    let (waiting, call) = drained(&fx).await;
    foreign_row(&fx, &group_of(&fx), "foreign-call", Foreign::Finalized).await;
    reconcile(&fx).await;
    let diagnosed = async |code: &str| {
        let started = Instant::now();
        loop {
            let job = raw_job(&fx, &waiting.id).await;
            if job.diagnostics.iter().any(|d| d.code == code) {
                break job;
            }
            assert!(started.elapsed() < Duration::from_secs(60), "{job:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    diagnosed("management_record_too_large").await;
    let audit = "management.optimization.ledger_call_missing";
    assert_eq!(audits(&fx, audit).await, 0);
    delete_row(&fx, &call.call_id).await;
    let held = diagnosed("ledger_call_missing").await;
    assert_eq!(held.state, ManagementJobState::Draining);
    for code in ["management_record_too_large", "ledger_call_missing"] {
        assert_eq!(
            held.diagnostics.iter().filter(|d| d.code == code).count(),
            1
        );
    }
    let stop = Some("ledger_call_missing".to_owned());
    assert_eq!(root_stop(&fx, "management-scope").await, stop);
    assert_eq!(audits(&fx, audit).await, 1);
    // The supervisor closes again on its period.
    tokio::time::sleep(Duration::from_secs(25)).await;
    let again = raw_job(&fx, &waiting.id).await;
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&held).unwrap()
    );
    assert_eq!(audits(&fx, audit).await, 1);
}

/// How a step that no worker ran to its own end comes to be closed.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ending {
    Cancel,
    InvalidInput,
    RevokedInput,
    BackgroundFailure,
    Unconfigured,
}

async fn accepted(fx: &PaidFixture) -> ManagementJobV2 {
    current(
        unclaimed(
            fx.store.clone(),
            fx.admin.clone(),
            "optimization.step",
            fx.request.clone(),
        )
        .await,
    )
}

fn job_group(ctx: &Context, id: &str) -> String {
    let identity = fingerprint(&(ctx.namespace(), ctx.actor(), id)).unwrap();
    format!("management-episode-{identity}")
}

/// The audit operations written after `watermark`.
async fn audits_after(fx: &PaidFixture, watermark: i64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT json_extract(payload,'$.operation') FROM audit
         WHERE namespace='n' AND seq>? ORDER BY seq",
    )
    .bind(watermark)
    .fetch_all(&sql(fx).await)
    .await
    .unwrap()
}

/// Drives an accepted job into `ending`; returns the audit watermark before it.
async fn end(fx: &PaidFixture, id: &str, ending: Ending) -> i64 {
    match ending {
        Ending::InvalidInput => {
            let done = sqlx::query(
                "UPDATE objects SET body=json_set(body,'$.payload_digest','other')
                 WHERE kind='artifact' AND id=(SELECT json_extract(body,'$.private_input_ref')
                 FROM objects WHERE kind='job' AND id=?)",
            )
            .bind(id)
            .execute(&sql(fx).await)
            .await
            .unwrap();
            assert_eq!(done.rows_affected(), 1);
        }
        // Revoked but not yet cleaned up: the input is readable, its sources are not.
        Ending::RevokedInput => {
            LifecycleStore::begin_revoke(
                &fx.admin,
                &fx.store,
                TypedObjectRef {
                    kind: "run".into(),
                    id: "run-failure".into(),
                },
                "before the claim",
                now().unwrap(),
            )
            .await
            .unwrap();
        }
        // A job row the capacity count refuses fails the claim itself.
        Ending::BackgroundFailure => {
            sqlx::query(
                "INSERT INTO objects(namespace,kind,id,owner,body)
                 SELECT 'other',kind,'management-job-broken','someone-else',
                        json_set(body,'$.id','management-job-broken')
                 FROM objects WHERE kind='job' AND id=?",
            )
            .bind(id)
            .execute(&sql(fx).await)
            .await
            .unwrap();
        }
        Ending::Cancel | Ending::Unconfigured => {}
    }
    let watermark = count(fx, "SELECT MAX(seq) FROM audit").await;
    match ending {
        // No restart and no recovery: the cancel itself has to see it through.
        Ending::Cancel => {
            fx.dispatcher.cancel(&fx.admin, id).await.unwrap();
        }
        Ending::Unconfigured => {
            let none = ManagementDispatcher::new(fx.store.clone(), vec![fx.admin.clone()]).unwrap();
            none.recover_pending().await.unwrap();
        }
        _ => {
            fx.dispatcher.recover_pending().await.unwrap();
        }
    }
    watermark
}

const ENDINGS: [Ending; 5] = [
    Ending::Cancel,
    Ending::InvalidInput,
    Ending::RevokedInput,
    Ending::BackgroundFailure,
    Ending::Unconfigured,
];

#[tokio::test]
async fn an_ending_without_ledger_rows_writes_what_it_always_wrote() {
    for ending in ENDINGS {
        let fx = paid_fixture(4).await;
        let queued = accepted(&fx).await;
        let watermark = end(&fx, &queued.id, ending).await;
        let start = Instant::now();
        let done = loop {
            let job = raw_job(&fx, &queued.id).await;
            if !matches!(
                job.state,
                ManagementJobState::Queued | ManagementJobState::Running
            ) {
                break job;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "{ending:?} {job:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let mut expected = queued.clone();
        let (state, step, code, operations): (_, _, _, &[&str]) = match ending {
            Ending::Cancel => (
                ManagementJobState::Cancelled,
                "cancelled_before_claim",
                "cancelled",
                &["management.job.cancel"],
            ),
            Ending::InvalidInput => (
                ManagementJobState::Failed,
                "private_input_invalid",
                "conflict",
                &["management.job.private_input_failed"],
            ),
            Ending::RevokedInput => (
                ManagementJobState::Failed,
                "failed",
                "conflict",
                &["management.job.admission_failed"],
            ),
            Ending::BackgroundFailure => (
                ManagementJobState::Failed,
                "background_failed",
                "conflict",
                &["management.job.background_failed"],
            ),
            Ending::Unconfigured => (
                ManagementJobState::Blocked,
                "optimization_backend_unconfigured",
                "optimization_backend_unconfigured",
                &[
                    "management.job.claim",
                    "management.job.checkpoint",
                    "management.job.finish",
                ],
            ),
        };
        expected.state = state;
        expected.step = step.into();
        expected.error_code = Some(code.into());
        assert!(
            done.finished_at.is_some_and(|at| at >= queued.created_at),
            "{ending:?}: terminal job must record finished_at >= created_at"
        );
        expected.finished_at = done.finished_at;
        match ending {
            Ending::Cancel => {
                expected.cancel_requested = true;
                expected.cancel_arrival =
                    Some(evo_storage::ManagementCancelArrival::BeforeSideEffect);
            }
            Ending::BackgroundFailure => expected.diagnostics = done.diagnostics.clone(),
            Ending::Unconfigured => expected.generation = 1,
            _ => {}
        }
        assert_eq!(
            raw_record(&fx.store, &fx.admin, &queued.id).await,
            serde_json::to_string(&expected).unwrap(),
            "{ending:?}"
        );
        assert_eq!(audits_after(&fx, watermark).await, operations, "{ending:?}");
    }
}

/// The diagnostic codes the status read serves for a job.
async fn shown_codes(fx: &PaidFixture, id: &str) -> Vec<String> {
    let view = fx.dispatcher.status_view(&fx.admin, id).await.unwrap();
    serde_json::to_value(&view).unwrap()["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["code"].as_str().unwrap().to_owned())
        .collect()
}

/// The code each ending would have written had the ledger balanced.
fn own_code(ending: Ending) -> &'static str {
    match ending {
        Ending::Cancel => "cancelled",
        Ending::InvalidInput | Ending::RevokedInput | Ending::BackgroundFailure => "conflict",
        Ending::Unconfigured => "optimization_backend_unconfigured",
    }
}

async fn ends_on_its_foreign_row(ending: Ending) {
    let fx = paid_fixture(4).await;
    let queued = accepted(&fx).await;
    let group = job_group(&fx.admin, &queued.id);
    foreign_row(
        &fx,
        &group,
        "foreign-call",
        Foreign::Reserved { lease_seconds: 4 },
    )
    .await;
    let watermark = end(&fx, &queued.id, ending).await;
    let waiting = paid_state(&fx, &queued.id, ManagementJobState::Draining).await;
    assert!(waiting.result.is_none(), "{ending:?}");
    // The write that drained it kept the reason.
    assert_eq!(
        shown_codes(&fx, &queued.id).await,
        [own_code(ending)],
        "{ending:?}"
    );
    // The row that broke the claim would break the capacity read below too.
    sqlx::query("DELETE FROM objects WHERE id='management-job-broken'")
        .execute(&sql(&fx).await)
        .await
        .unwrap();
    let (foreign, missing) = ledger_terminal(&fx, &queued.id, "foreign_ledger_call").await;
    assert_eq!(missing, [], "{ending:?}");
    assert_eq!(foreign.len(), 1, "{ending:?}");
    assert_eq!(foreign[0].state, BudgetCallState::Released, "{ending:?}");
    assert_eq!(root_stop(&fx, "management-scope").await, None);
    let done = raw_job(&fx, &queued.id).await;
    assert_eq!(done.cancel_requested, ending == Ending::Cancel);
    assert_eq!(
        shown_codes(&fx, &queued.id).await,
        [own_code(ending)],
        "{ending:?}"
    );
    let operations = audits_after(&fx, watermark).await;
    for operation in [
        "management.optimization.foreign_ledger_call",
        "management.job.finish",
    ] {
        assert_eq!(
            operations.iter().filter(|one| *one == operation).count(),
            1,
            "{ending:?} {operations:?}"
        );
    }
}

#[tokio::test]
async fn an_ending_with_a_foreign_reservation_drains_until_it_is_closed() {
    let [a, b, c, d, e] = ENDINGS.map(|ending| Box::pin(ends_on_its_foreign_row(ending)));
    tokio::join!(a, b, c, d, e);
}

async fn keeps_its_reason_through_a_cancel_and_a_restart(ending: Ending) {
    let fx = paid_fixture(4).await;
    let queued = accepted(&fx).await;
    let group = job_group(&fx.admin, &queued.id);
    foreign_row(
        &fx,
        &group,
        "foreign-call",
        Foreign::Reserved { lease_seconds: 4 },
    )
    .await;
    end(&fx, &queued.id, ending).await;
    paid_state(&fx, &queued.id, ManagementJobState::Draining).await;
    sqlx::query("DELETE FROM objects WHERE id='management-job-broken'")
        .execute(&sql(&fx).await)
        .await
        .unwrap();
    fx.dispatcher.cancel(&fx.admin, &queued.id).await.unwrap();
    let restarted = ManagementDispatcher::new(fx.store.clone(), vec![fx.admin.clone()]).unwrap();
    restarted.recover_pending().await.unwrap();
    ledger_terminal(&fx, &queued.id, "foreign_ledger_call").await;
    fx.dispatcher.cancel(&fx.admin, &queued.id).await.unwrap();
    assert_eq!(
        shown_codes(&fx, &queued.id).await,
        [own_code(ending)],
        "{ending:?}"
    );
}

#[tokio::test]
async fn an_ending_reason_is_recorded_once_over_cancels_and_restarts() {
    let [a, b, c, d, e] =
        ENDINGS.map(|ending| Box::pin(keeps_its_reason_through_a_cancel_and_a_restart(ending)));
    tokio::join!(a, b, c, d, e);
}

#[tokio::test]
async fn a_full_diagnostic_list_keeps_the_reason_and_the_ledger_entry() {
    let mut fx = paid_fixture(4).await;
    fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
    let queued = accepted(&fx).await;
    let noise: Vec<Value> = (0..32)
        .map(|at| json!({"code": "noise", "observed_generation": 0, "recorded_at": at}))
        .collect();
    sqlx::query(
        "UPDATE objects SET body=json_set(body,'$.diagnostics',json(?)) WHERE kind='job' AND id=?",
    )
    .bind(serde_json::to_string(&noise).unwrap())
    .bind(&queued.id)
    .execute(&sql(&fx).await)
    .await
    .unwrap();
    let group = job_group(&fx.admin, &queued.id);
    foreign_row(&fx, &group, "foreign-call", Foreign::ExpiredReserved).await;
    end(&fx, &queued.id, Ending::InvalidInput).await;
    let held = held_when(&fx, &queued.id, |job| !overflow(job).is_empty()).await;
    assert_eq!(held.diagnostics.len(), 32);
    let codes = shown_codes(&fx, &queued.id).await;
    assert_eq!(
        codes[30..],
        ["conflict", "management_record_too_large"],
        "{codes:?}"
    );
}

async fn restart(fx: &PaidFixture) {
    let restarted = ManagementDispatcher::new(fx.store.clone(), vec![fx.admin.clone()]).unwrap();
    restarted.recover_pending().await.unwrap();
}

/// What the process held before its worker could be heard from: the call is
/// dispatched, no terminal fact exists.
async fn dies_in_the_call(cancelled: bool, recorded: Option<&str>) -> Vec<String> {
    let fx = paid_fixture(3).await;
    let claimed = paid_start(&fx).await;
    foreign_row(&fx, &group_of(&fx), "foreign-call", Foreign::Uncertain).await;
    if let Some(code) = recorded {
        let entry = json!([{"code": code, "observed_generation": 1, "recorded_at": 1}]);
        sqlx::query("UPDATE objects SET body=json_set(body,'$.diagnostics',json(?)) WHERE id=?")
            .bind(entry.to_string())
            .bind(&claimed.id)
            .execute(&sql(&fx).await)
            .await
            .unwrap();
    }
    if cancelled {
        fx.dispatcher.cancel(&fx.admin, &claimed.id).await.unwrap();
    }
    restart(&fx).await;
    held_when(&fx, &claimed.id, |job| {
        job.state == ManagementJobState::Draining
    })
    .await;
    // The recovery's own write, not the cancel's, is what is read.
    tokio::time::sleep(Duration::from_secs(2)).await;
    shown_codes(&fx, &claimed.id).await
}

#[tokio::test]
async fn a_restart_without_a_terminal_fact_records_how_the_worker_was_lost() {
    let (plain, cancelled, recorded) = tokio::join!(
        Box::pin(dies_in_the_call(false, None)),
        Box::pin(dies_in_the_call(true, None)),
        Box::pin(dies_in_the_call(false, Some("not_found"))),
    );
    assert_eq!(plain, ["management_worker_exited"]);
    assert_eq!(cancelled, ["cancelled"]);
    assert_eq!(recorded, ["not_found"]);
}

/// The step commits its terminal fact, the job row is left as if the process
/// had died before taking its outcome, and the group also holds a row the job did not register.
async fn dies_after_its_terminal_fact(mode: u8) -> Vec<String> {
    let fx = paid_fixture(mode).await;
    let pool = sql(&fx).await;
    sqlx::query(
        "CREATE TRIGGER lost BEFORE UPDATE ON objects
         WHEN NEW.kind='job' AND json_extract(NEW.body,'$.state')
         IN ('succeeded','failed','blocked','cancelled')
         BEGIN SELECT RAISE(ABORT,'injected'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let claimed = paid_start(&fx).await;
    let started = Instant::now();
    while count(
        &fx,
        "SELECT COUNT(*) FROM objects WHERE kind='artifact'
         AND json_extract(body,'$.kind')='step_completed'",
    )
    .await
        == 0
    {
        assert!(started.elapsed() < Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The worker has returned and its own closing has been refused.
    tokio::time::sleep(Duration::from_secs(2)).await;
    // The row as it was before it took the outcome.
    let done = sqlx::query(
        "UPDATE objects SET body=json_set(json_remove(body,'$.pending_terminal_state'),
         '$.state','running','$.error_code',NULL,'$.result',NULL) WHERE kind='job' AND id=?",
    )
    .bind(&claimed.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
    foreign_row(&fx, &group_of(&fx), "foreign-call", Foreign::Uncertain).await;
    sqlx::query("DROP TRIGGER lost")
        .execute(&pool)
        .await
        .unwrap();
    restart(&fx).await;
    held_when(&fx, &claimed.id, |job| {
        job.state == ManagementJobState::Draining
    })
    .await;
    let first = shown_codes(&fx, &claimed.id).await;
    restart(&fx).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(shown_codes(&fx, &claimed.id).await, first);
    first
}

#[tokio::test]
async fn a_restart_after_a_terminal_fact_records_what_the_fact_ends_with() {
    let (rejected, succeeded) = tokio::join!(
        Box::pin(dies_after_its_terminal_fact(5)),
        Box::pin(dies_after_its_terminal_fact(4)),
    );
    assert_eq!(rejected, ["suggestion_shape_invalid"]);
    assert!(succeeded.is_empty(), "{succeeded:?}");
}

/// One change to a drained step's row, reference or root, and the names both
/// entries of the call are then listed with.
async fn differs_in(name: &'static str) {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    let pool = sql(&fx).await;
    let other = hash(b"something else");
    let row = async |assignment: &str, value: &str| {
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE root_budget_calls SET {assignment}=? WHERE call_id=?"
        )))
        .bind(value)
        .bind(&call.call_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1, "{name}");
    };
    let registered = async |field: &str, value: &str| {
        let done = sqlx::query(
            "UPDATE objects SET body=json_set(body,'$.optimization.calls[0].'||?,?)
             WHERE kind='job' AND id=?",
        )
        .bind(field)
        .bind(value)
        .bind(&waiting.id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1, "{name}");
    };
    // The row a change hides from the group, so that the group stays listed.
    let mut beside = 0;
    match name {
        "root_budget_id" => registered("root_budget_id", "another-root").await,
        "namespace" => {
            foreign_row_in(
                &fx.store,
                &fx.admin,
                &group_of(&fx),
                "foreign-call",
                Foreign::Finalized,
            )
            .await;
            sqlx::query(
                "UPDATE root_budget_calls SET billing_scope='management-scope'
                 WHERE call_id='foreign-call'",
            )
            .execute(&pool)
            .await
            .unwrap();
            row("namespace", "other").await;
            beside = 1;
        }
        "actual_input_digest" => row("actual_input_digest", &other).await,
        "request_schema" => row("request_artifact_schema", "rsia.another_schema.v1").await,
        "request_digest" => rewrite_request(&fx, &call.call_id).await,
        // Row and registration agree; the prepared stage says otherwise.
        "prepared_stage" => {
            row("actual_input_digest", &other).await;
            registered("actual_input_digest", &other).await;
        }
        "budget_ref_owner" => registered("producer_actor", "another-producer").await,
        "budget_ref_digest" => registered("budget_ref_digest", &other).await,
        "dispatch_group_id" => {
            add_group(&fx, "another-group").await;
            row("dispatch_group_id", "another-group").await;
        }
        _ => unreachable!(),
    }
    // Only now can the step close: until here its own row was open.
    reconcile(&fx).await;
    let (foreign, missing) = ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
    let listed = Some(vec![name.to_owned()]);
    assert_eq!(missing.len(), 1, "{name}");
    assert_eq!(missing[0].mismatch, listed, "{name}");
    assert_eq!(foreign.len(), 1 + beside, "{name} {foreign:?}");
    for entry in &foreign {
        let expected = (entry.call_id == call.call_id).then(|| listed.clone());
        assert_eq!(entry.mismatch, expected.flatten(), "{name}");
    }
}

#[tokio::test]
async fn each_difference_of_a_registered_call_is_listed_under_its_own_name() {
    tokio::join!(
        Box::pin(differs_in("root_budget_id")),
        Box::pin(differs_in("namespace")),
        Box::pin(differs_in("actual_input_digest")),
        Box::pin(differs_in("request_schema")),
        Box::pin(differs_in("request_digest")),
        Box::pin(differs_in("prepared_stage")),
        Box::pin(differs_in("budget_ref_owner")),
        Box::pin(differs_in("budget_ref_digest")),
        Box::pin(differs_in("dispatch_group_id")),
    );
}

async fn add_group(fx: &PaidFixture, group: &str) {
    sqlx::query(
        "INSERT INTO root_budget_dispatch_groups(billing_scope,dispatch_group_id,
         owner_namespace,created_at) VALUES('management-scope',?,'n',1)",
    )
    .bind(group)
    .execute(&sql(fx).await)
    .await
    .unwrap();
}

/// The job's only row under its root is changed so that reading the group no
/// longer finds it. It is still the registered call, so it is waited for and
/// listed as one that differs, not as one that is gone.
async fn leaves_the_group_listing(column: &'static str, value: &'static str, name: &'static str) {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    // The groups a row can be moved to must exist.
    for group in ["a-different-group", "another-group"] {
        add_group(&fx, group).await;
    }
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE root_budget_calls SET {column}=? WHERE billing_scope='management-scope'
         AND call_id=?"
    )))
    .bind(value)
    .bind(&call.call_id)
    .execute(&sql(&fx).await)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
    // Past the closing's period, with the row still uncertain.
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(
        raw_job(&fx, &waiting.id).await.state,
        ManagementJobState::Draining,
        "{name}"
    );
    assert_eq!(root_stop(&fx, "management-scope").await, None, "{name}");
    reconcile(&fx).await;
    listed_twice_under(&fx, &waiting.id, &call.call_id, name).await;
}

async fn listed_twice_under(fx: &PaidFixture, id: &str, call_id: &str, name: &str) {
    let (foreign, missing) = ledger_terminal(fx, id, "ledger_call_missing").await;
    assert_eq!(foreign.len(), 1, "{name} {foreign:?}");
    assert_eq!(missing.len(), 1, "{name} {missing:?}");
    assert_eq!(foreign[0].call_id, call_id);
    assert_eq!(missing[0].call_id, call_id);
    assert_eq!(foreign[0].mismatch, Some(vec![name.to_owned()]));
    assert_eq!(missing[0].mismatch, foreign[0].mismatch);
    assert_eq!(
        root_stop(fx, "management-scope").await.as_deref(),
        Some("ledger_call_missing")
    );
}

#[tokio::test]
async fn a_registered_row_that_left_its_namespace_or_group_is_found_by_its_key() {
    tokio::join!(
        Box::pin(leaves_the_group_listing(
            "namespace",
            "elsewhere",
            "namespace"
        )),
        Box::pin(leaves_the_group_listing(
            "dispatch_group_id",
            "a-different-group",
            "dispatch_group_id"
        )),
    );
}

/// What is left of a row or its reference cannot be read at all.
async fn cannot_be_read(statement: &'static str, name: &'static str) {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    let done = sqlx::query(statement)
        .execute(&sql(&fx).await)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1, "{name}");
    reconcile(&fx).await;
    listed_twice_under(&fx, &waiting.id, &call.call_id, name).await;
}

#[tokio::test]
async fn ledger_content_that_cannot_be_read_counts_as_different() {
    tokio::join!(
        Box::pin(cannot_be_read(
            "UPDATE root_budget_calls SET request_artifact_schema=NULL,
             request_artifact_digest=NULL,request_artifact_body=NULL
             WHERE billing_scope='management-scope'",
            "request_digest"
        )),
        Box::pin(cannot_be_read(
            "DELETE FROM objects WHERE kind='artifact' AND id LIKE 'budget-ref-%'",
            "budget_ref_digest"
        )),
    );
}

fn list_summary(
    foreign: &[ManagementForeignLedgerCall],
    missing: usize,
) -> ManagementDiagnosticLedger {
    assert_eq!(missing, 0);
    let bytes =
        serde_json::to_vec(&json!({"foreign_calls": foreign, "missing_calls": []})).unwrap();
    ManagementDiagnosticLedger {
        foreign_calls: foreign.len() as u64,
        missing_calls: 0,
        list_bytes: bytes.len() as u64,
        list_sha256: hash(&bytes),
        limit_bytes: 1,
        terminal_list: false,
    }
}

fn overflow(job: &ManagementJobV2) -> Vec<&ManagementDiagnosticLedger> {
    job.diagnostics
        .iter()
        .filter(|one| one.code == "management_record_too_large")
        .map(|one| one.ledger.as_ref().expect("a ledger summary"))
        .collect()
}

async fn held_when(
    fx: &PaidFixture,
    id: &str,
    wanted: impl Fn(&ManagementJobV2) -> bool,
) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let job = raw_job(fx, id).await;
        if wanted(&job) {
            return job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn an_oversized_list_is_summarised_in_one_diagnostic_that_follows_it() {
    let mut fx = paid_fixture(1).await;
    fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
    let (waiting, _call) = drained(&fx).await;
    let group = group_of(&fx);
    // The expired reservation is released although its list cannot be written.
    foreign_row(&fx, &group, "foreign-a", Foreign::ExpiredReserved).await;
    reconcile(&fx).await;
    let entry = |call_id: &str| ManagementForeignLedgerCall {
        billing_scope: FOREIGN_SCOPE.into(),
        call_id: call_id.into(),
        state: BudgetCallState::Released,
        reserved_micros: 2,
        actual_cost_micros: None,
        mismatch: None,
    };
    let held = held_when(&fx, &waiting.id, |job| !overflow(job).is_empty()).await;
    assert_eq!(held.state, ManagementJobState::Draining);
    assert_eq!(overflow(&held), [&list_summary(&[entry("foreign-a")], 0)]);
    let row = fx
        .store
        .budget_call(&fx.admin, FOREIGN_SCOPE, "foreign-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state, BudgetCallState::Released);

    foreign_row(&fx, &group, "foreign-b", Foreign::ExpiredReserved).await;
    let grown = list_summary(&[entry("foreign-a"), entry("foreign-b")], 0);
    let held = held_when(&fx, &waiting.id, |job| overflow(job) == [&grown]).await;
    assert_eq!(overflow(&held), [&grown]);
    assert_eq!(root_stop(&fx, "management-scope").await, None);

    // The status view hands the diagnostic on whole.
    let view = fx
        .dispatcher
        .status_view(&fx.admin, &waiting.id)
        .await
        .unwrap();
    let view = serde_json::to_value(&view).unwrap();
    let shown: Vec<&Value> = view["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|one| one.get("ledger"))
        .collect();
    assert_eq!(shown, [&serde_json::to_value(&grown).unwrap()]);
}

#[tokio::test]
async fn an_oversized_missing_call_is_stopped_and_audited_once_over_two_recoveries() {
    let mut fx = paid_fixture(1).await;
    fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
    let (waiting, call) = drained(&fx).await;
    delete_row(&fx, &call.call_id).await;
    held_when(&fx, &waiting.id, |job| !overflow(job).is_empty()).await;
    let held = raw_record(&fx.store, &fx.admin, &waiting.id).await;
    for _ in 0..2 {
        let restarted = ManagementDispatcher::new(fx.store.clone(), vec![fx.admin.clone()])
            .unwrap()
            .with_management_record_limit(1);
        assert_eq!(restarted.recover_pending().await.unwrap(), 1);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(raw_record(&fx.store, &fx.admin, &waiting.id).await, held);
    assert_eq!(
        audits(&fx, "management.optimization.ledger_call_missing").await,
        1
    );
    assert_eq!(
        count(
            &fx,
            "SELECT COUNT(*) FROM root_budget_events
             WHERE billing_scope='management-scope' AND event_kind='root_stopped'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_missing_call_stops_its_root_only_once_every_other_row_is_closed() {
    let run = async |limit: Option<usize>| {
        let mut fx = paid_fixture(1).await;
        if let Some(limit) = limit {
            fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(limit);
        }
        let (waiting, call) = drained(&fx).await;
        foreign_row(
            &fx,
            &group_of(&fx),
            "foreign-call",
            Foreign::Reserved { lease_seconds: 25 },
        )
        .await;
        delete_row(&fx, &call.call_id).await;
        tokio::time::sleep(Duration::from_secs(21)).await;
        let open = raw_job(&fx, &waiting.id).await;
        assert_eq!(open.state, ManagementJobState::Draining);
        assert_eq!(root_stop(&fx, "management-scope").await, None);
        let stopped = Some("ledger_call_missing".to_owned());
        if limit.is_some() {
            held_when(&fx, &waiting.id, |job| !overflow(job).is_empty()).await;
        } else {
            ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
        }
        assert_eq!(root_stop(&fx, "management-scope").await, stopped);
    };
    tokio::join!(Box::pin(run(None)), Box::pin(run(Some(1))));
}

/// Revokes a source and finishes the cleanup, so that the step's private input
/// is redacted and its account can only be read historically.
async fn redact_private_input(fx: &PaidFixture, job: &ManagementJobV2) {
    let mut cleanup = LifecycleStore::begin_revoke(
        &fx.admin,
        &fx.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-failure".into(),
        },
        "after real paid dispatch",
        now().unwrap(),
    )
    .await
    .unwrap();
    while cleanup.state != CleanupState::Complete {
        cleanup =
            LifecycleStore::cleanup_step(&fx.admin, &fx.store, &cleanup.job_id, 8, now().unwrap())
                .await
                .unwrap();
    }
    let body: String =
        sqlx::query_scalar("SELECT body FROM objects WHERE kind='artifact' AND id=?")
            .bind(&job.private_input_ref)
            .fetch_one(&sql(fx).await)
            .await
            .unwrap();
    assert!(!body.contains("paid-management"), "{body}");
}

async fn differs_after_redaction(name: &'static str) {
    let fx = paid_fixture(1).await;
    let (waiting, call) = drained(&fx).await;
    redact_private_input(&fx, &waiting).await;
    let pool = sql(&fx).await;
    let done =
        match name {
            "root_budget_id" => sqlx::query(
                "UPDATE objects SET body=json_set(body,'$.optimization.calls[0].root_budget_id',
                 'another-root') WHERE kind='job' AND id=?",
            )
            .bind(&waiting.id)
            .execute(&pool)
            .await,
            // Either change also takes the row out of its group's listing, so it
            // is found by its key.
            "namespace" => {
                sqlx::query("UPDATE root_budget_calls SET namespace='elsewhere' WHERE call_id=?")
                    .bind(&call.call_id)
                    .execute(&pool)
                    .await
            }
            "dispatch_group_id" => {
                add_group(&fx, "another-group").await;
                sqlx::query(
                "UPDATE root_budget_calls SET dispatch_group_id='another-group' WHERE call_id=?",
            )
            .bind(&call.call_id)
            .execute(&pool)
            .await
            }
            // The row stays, but no longer says what it was asked.
            "request_digest" => {
                sqlx::query(
                    "UPDATE root_budget_calls SET request_artifact_schema=NULL,
                 request_artifact_digest=NULL,request_artifact_body=NULL WHERE call_id=?",
                )
                .bind(&call.call_id)
                .execute(&pool)
                .await
            }
            _ => unreachable!(),
        }
        .unwrap();
    assert_eq!(done.rows_affected(), 1, "{name}");
    reconcile(&fx).await;
    listed_twice_under(&fx, &waiting.id, &call.call_id, name).await;
}

#[tokio::test]
async fn a_redacted_step_still_lists_how_its_registered_call_differs() {
    tokio::join!(
        Box::pin(differs_after_redaction("root_budget_id")),
        Box::pin(differs_after_redaction("namespace")),
        Box::pin(differs_after_redaction("dispatch_group_id")),
        Box::pin(differs_after_redaction("request_digest")),
    );
}

/// The same closing is redone from the same draining row, once with a bound of
/// exactly the terminal record's size and once with one byte less.
#[tokio::test]
async fn a_terminal_of_exactly_the_record_limit_is_written_and_one_byte_less_is_not() {
    let fx = paid_fixture(4).await;
    let queued = accepted(&fx).await;
    let group = job_group(&fx.admin, &queued.id);
    foreign_row(
        &fx,
        &group,
        "foreign-call",
        Foreign::Reserved { lease_seconds: 4 },
    )
    .await;
    end(&fx, &queued.id, Ending::Cancel).await;
    paid_state(&fx, &queued.id, ManagementJobState::Draining).await;
    let draining = raw_record(&fx.store, &fx.admin, &queued.id).await;
    ledger_terminal(&fx, &queued.id, "foreign_ledger_call").await;
    let exact_body = raw_record(&fx.store, &fx.admin, &queued.id).await;
    let exact = exact_body.len();
    let mut without_finished: Value = serde_json::from_str(&exact_body).unwrap();
    assert!(
        without_finished
            .as_object_mut()
            .unwrap()
            .remove("finished_at")
            .is_some(),
        "ledger-imbalance terminal JSON must include finished_at"
    );
    let without_finished_len = serde_json::to_string(&without_finished).unwrap().len();
    assert!(
        without_finished_len < exact - 1,
        "limit exact - 1 ({}) must fit without finished_at ({}) and overflow only with finished_at ({})",
        exact - 1,
        without_finished_len,
        exact
    );
    for limit in [exact, exact - 1] {
        let done = sqlx::query("UPDATE objects SET body=? WHERE kind='job' AND id=?")
            .bind(&draining)
            .bind(&queued.id)
            .execute(&sql(&fx).await)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        let restarted = ManagementDispatcher::new(fx.store.clone(), vec![fx.admin.clone()])
            .unwrap()
            .with_management_record_limit(limit);
        assert_eq!(restarted.recover_pending().await.unwrap(), 1);
        let closed = held_when(&fx, &queued.id, |job| {
            job.state == ManagementJobState::Blocked || !overflow(job).is_empty()
        })
        .await;
        if limit == exact {
            assert_eq!(closed.state, ManagementJobState::Blocked);
            assert!(
                closed.finished_at.is_some_and(|ts| ts >= closed.created_at),
                "terminal record at exact limit must carry finished_at"
            );
            assert_eq!(
                raw_record(&fx.store, &fx.admin, &queued.id).await.len(),
                exact
            );
        } else {
            assert_eq!(closed.state, ManagementJobState::Draining);
            assert_eq!(closed.finished_at, None);
            assert!(closed.result.is_none());
            assert_eq!(overflow(&closed)[0].limit_bytes, limit as u64);
        }
    }
}

/// The audit of a missing call is written when it is first seen, also when the
/// lists only fit later.
#[tokio::test]
async fn a_missing_call_audited_while_oversized_is_not_audited_again_when_it_fits() {
    let mut fx = paid_fixture(1).await;
    fx.dispatcher = fx.dispatcher.clone().with_management_record_limit(1);
    let (waiting, call) = drained(&fx).await;
    delete_row(&fx, &call.call_id).await;
    held_when(&fx, &waiting.id, |job| !overflow(job).is_empty()).await;
    let audit = "management.optimization.ledger_call_missing";
    assert_eq!(audits(&fx, audit).await, 1);
    restart(&fx).await;
    let (_, missing) = ledger_terminal(&fx, &waiting.id, "ledger_call_missing").await;
    assert_eq!(missing.len(), 1);
    assert_eq!(audits(&fx, audit).await, 1);
}

/// The terminal fact is committed but the job row never took its outcome, and
/// the registered rows no longer keep their requests. The historical account
/// cannot read such a step, so the live one has to list the rows and end it.
#[tokio::test]
async fn an_unreadable_request_still_ends_a_step_that_lost_its_outcome() {
    let fx = paid_fixture(4).await;
    let pool = sql(&fx).await;
    sqlx::query(
        "CREATE TRIGGER lost BEFORE UPDATE ON objects
         WHEN NEW.kind='job' AND json_extract(NEW.body,'$.state')
         IN ('succeeded','failed','blocked','cancelled')
         BEGIN SELECT RAISE(ABORT,'injected'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let claimed = paid_start(&fx).await;
    let started = Instant::now();
    while count(
        &fx,
        "SELECT COUNT(*) FROM objects WHERE kind='artifact'
         AND json_extract(body,'$.kind')='step_completed'",
    )
    .await
        == 0
    {
        assert!(started.elapsed() < Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The worker has returned and its own closing has been refused.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let done = sqlx::query(
        "UPDATE objects SET body=json_set(json_remove(body,'$.pending_terminal_state'),
         '$.state','running','$.error_code',NULL,'$.result',NULL) WHERE kind='job' AND id=?",
    )
    .bind(&claimed.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
    let emptied = sqlx::query(
        "UPDATE root_budget_calls SET request_artifact_schema=NULL,
         request_artifact_digest=NULL,request_artifact_body=NULL
         WHERE billing_scope='management-scope'",
    )
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert!(emptied > 0);
    sqlx::query("DROP TRIGGER lost")
        .execute(&pool)
        .await
        .unwrap();
    restart(&fx).await;
    let (foreign, missing) = ledger_terminal(&fx, &claimed.id, "ledger_call_missing").await;
    assert_eq!(foreign.len() as u64, emptied);
    assert_eq!(missing.len() as u64, emptied);
    let listed = Some(vec!["request_digest".to_owned()]);
    assert!(missing.iter().all(|call| call.mismatch == listed));
    // Listed by the recovery's first closing: nothing had to drain first.
    assert_eq!(audits(&fx, "management.job.draining").await, 0);
}

// ---------------------------------------------------------------------------
// The routed runtime: one registered service per stage, over loopback HTTP
// ---------------------------------------------------------------------------

/// A loopback endpoint that answers reflection requests as one model, or refuses
/// with `status`, and records every request body.
struct LoopbackService {
    endpoint: String,
    bodies: Arc<Mutex<Vec<Value>>>,
    hold: Arc<Mutex<Option<Hold>>>,
}

/// Holds the answer of the next request between the two signals.
struct Hold {
    received: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl LoopbackService {
    fn new(model: &str, status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let seen = bodies.clone();
        let hold = Arc::new(Mutex::new(None::<Hold>));
        let paused = hold.clone();
        let model = model.to_owned();
        std::thread::spawn(move || {
            // Status 0: the request is taken and never answered.
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                let request = loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    bytes.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&bytes);
                    let body = text.split_once("\r\n\r\n").and_then(|(head, body)| {
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())?;
                        (body.len() >= length).then(|| serde_json::from_str(body).unwrap())
                    });
                    if let Some(body) = body {
                        break body;
                    }
                    assert!(n > 0, "request ended early");
                };
                let request: Value = request;
                let count = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(request.clone());
                    seen.len()
                };
                if status == 0 {
                    held.push(stream);
                    continue;
                }
                let body = if status == 200 {
                    json!({
                        "id": format!("chatcmpl-{model}-{count}"),
                        "model": model,
                        "choices": [{"message": {"content": loopback_answer(&request)},
                                     "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                    })
                    .to_string()
                } else {
                    String::new()
                };
                if let Some(hold) = paused.lock().unwrap().take() {
                    hold.received.send(()).unwrap();
                    hold.release.recv().unwrap();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            endpoint,
            bodies,
            hold,
        }
    }

    fn hold_next(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (received, arrived) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *self.hold.lock().unwrap() = Some(Hold {
            received,
            release: released,
        });
        (arrived, release)
    }

    fn count(&self) -> usize {
        self.bodies.lock().unwrap().len()
    }
}

/// The edit `fixture_suggestion` makes, in the words of the output contract.
/// A model named `wide-…` answers every batch with three edits, so that two
/// batches leave more than the final selection and the step asks for a ranking.
fn loopback_answer(request: &Value) -> String {
    let batch: Value =
        serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
    // A ranking request has the parent Skill there; the pool follows it.
    if batch.get("source_closure").is_none() {
        let pool: Value =
            serde_json::from_str(request["messages"][2]["content"].as_str().unwrap()).unwrap();
        return json!([pool[0]["id"]]).to_string();
    }
    let count = match request["model"].as_str() {
        Some(model) if model.starts_with("wide-") => 3,
        _ => 1,
    };
    let source = batch["source_closure"][0].clone();
    let (id, field, counterexamples) = match batch["id"].as_str().unwrap() {
        "reflection-failure" => ("fix-rule", "content", json!([])),
        "reflection-success" => ("preserve-rule", "applicability", json!([source])),
        other => panic!("unexpected batch {other}"),
    };
    let edits: Vec<_> = (0..count)
        .map(|n| {
            json!({
                "id": if n == 0 { id.to_owned() } else { format!("{id}-{n}") },
                "hypothesis": "bounded fixture hypothesis",
                "batch_ids": [batch["id"]],
                "support": [source],
                "counterexamples": counterexamples,
                "dependencies": [source],
                "edit": {"field": field,
                         "operation": {"op": "insert", "at": "end", "text": " [fixture]"}},
            })
        })
        .collect();
    json!(edits).to_string()
}

const ROUTED_SLOTS: [&str; 4] = ["reflection", "merge", "ranking", "consolidation"];
const ROUTED_CAP: i64 = 1_000;

/// Service ids take no underscore.
fn service_id(slot: &str) -> String {
    format!("svc-{}", slot.replace('_', "-"))
}

/// A routing policy over `slots`; `model` names the models behind them.
struct RoutingTable {
    services: BTreeMap<&'static str, LoopbackService>,
    registrations: BTreeMap<String, ServiceRegistration>,
    prices: BTreeMap<String, ServicePrice>,
    policy: RoutingPolicy,
}

impl RoutingTable {
    fn new(model: &str, slots: &[&'static str], status: u16) -> Self {
        let development = slots.contains(&"development_execution");
        let services: BTreeMap<_, _> = ROUTED_SLOTS
            .into_iter()
            .chain(development.then_some("development_execution"))
            .map(|slot| {
                (
                    slot,
                    LoopbackService::new(&format!("{model}-{slot}"), status),
                )
            })
            .collect();
        let mut registrations = BTreeMap::new();
        let mut prices = BTreeMap::new();
        for (slot, service) in &services {
            let id = service_id(slot);
            let ServiceRegisterRequest::Register(description) =
                parse_service_register_request(&json!({
                    "request_key": format!("register-{id}"),
                    "service_id": id,
                    "protocol": "chat_completions_nonstream_v1",
                    "endpoint": service.endpoint,
                    "model": format!("{model}-{slot}"),
                    "credential_kind": "local_loopback",
                    "credential_environment_key": null,
                    "credential_principal": "fixture-account",
                    "max_output_tokens": 64,
                    "timeout_ms": 5_000,
                    "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                              "output_micros_per_mtok": 2_000_000},
                    "sampling_support": ["temperature_zero_v1"],
                    "declared_default_effort": null,
                }))
                .unwrap()
            else {
                panic!("registration expected")
            };
            let record = registration_record("n", &description, &transport_code_digest()).unwrap();
            registrations.insert(
                id.clone(),
                ServiceRegistration {
                    registration_json: record.registration_json,
                    registration_digest: record.registration_digest,
                    model_digest: record.model_digest,
                    retired: false,
                },
            );
            prices.insert(
                id,
                ServicePrice {
                    input_micros_per_mtok: 1_500_000,
                    output_micros_per_mtok: 2_000_000,
                },
            );
        }
        let stages: BTreeMap<&str, Value> = [
            "history_collection",
            "reflection",
            "merge",
            "ranking",
            "development_execution",
            "development_scoring",
            "practice",
            "consolidation",
            "guidance",
            "curriculum",
            "candidate_generation",
        ]
        .into_iter()
        .map(|stage| {
            let route = if slots.contains(&stage) {
                json!({"mode": "service", "service_id": service_id(stage)})
            } else {
                json!({"mode": "none"})
            };
            (stage, route)
        })
        .collect();
        let policy = RoutingPolicy::parse(
            &json!({
                "schema": "rsia.model_routing_policy.v1",
                "namespace": "n",
                "sampling_profile": "temperature_zero_v1",
                "stages": stages,
            }),
            "n",
        )
        .unwrap();
        Self {
            services,
            registrations,
            prices,
            policy,
        }
    }

    fn price_version(&self) -> String {
        price_set_version(&self.policy, &self.prices).unwrap()
    }

    fn router(&self, store: &Store) -> Arc<StageBrokerRouter> {
        Arc::new(
            StageBrokerRouter::new(
                store.clone(),
                "n",
                &self.policy,
                &self.registrations,
                StageBrokerAccount {
                    billing_scope: "management-scope".into(),
                    actor: "optimizer".into(),
                    max_cost_micros: ROUTED_CAP,
                    lease_seconds: 180,
                },
            )
            .unwrap(),
        )
    }
}

struct Routed {
    _dir: tempfile::TempDir,
    path: PathBuf,
    journal: Context,
    store: Store,
    admin: Context,
    request: Value,
    services: BTreeMap<&'static str, LoopbackService>,
    router: Arc<StageBrokerRouter>,
    runtime: Result<ManagementOptimizationRuntime>,
}

impl Routed {
    /// A router over `slots`, each a service of its own behind its own fixture.
    async fn new(
        slots: &[&'static str],
        run_ids: &[&str],
        status: u16,
        max_suggestions: usize,
    ) -> Self {
        let table = RoutingTable::new("model", slots, status);
        Self::of(table, run_ids, max_suggestions, &[], true).await
    }

    /// `table` with every service registered and those of `retired` retired
    /// before the router is built.
    async fn of(
        mut table: RoutingTable,
        run_ids: &[&str],
        max_suggestions: usize,
        retired: &[&str],
        allow_rank_call: bool,
    ) -> Self {
        let world = paid_world(&table.price_version(), ROUTED_CAP, run_ids).await;
        let mut session = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            let key = format!("register-{id}");
            session
                .insert_service_registration(
                    &world.admin,
                    id,
                    &registration.registration_json,
                    &registration.registration_digest,
                    &key,
                    &hash(key.as_bytes()),
                    1,
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
        for slot in retired {
            retire(&world.store, &world.admin, slot).await;
            table
                .registrations
                .get_mut(&service_id(slot))
                .unwrap()
                .retired = true;
        }
        let router = table.router(&world.store);
        let runtime = ManagementOptimizationRuntime::routed(
            router.clone(),
            paid_runner(&world.store),
            world.journal.clone(),
            RoutedOptimizationSettings {
                max_suggestions,
                protected_ranges: vec![],
                allow_rank_call,
            },
        );
        Self {
            _dir: world.dir,
            path: world.path,
            journal: world.journal,
            store: world.store,
            admin: world.admin,
            request: world.request,
            services: table.services,
            router,
            runtime,
        }
    }

    fn counts(&self) -> [usize; 4] {
        ROUTED_SLOTS.map(|slot| self.services[slot].count())
    }

    fn dispatcher(&self) -> ManagementDispatcher {
        ManagementDispatcher::with_optimization_runtime(
            self.store.clone(),
            vec![self.admin.clone()],
            Some(self.runtime.as_ref().unwrap().clone()),
        )
        .unwrap()
    }

    /// Submits the step and waits until its job reaches `state`.
    async fn run(
        &self,
        dispatcher: &ManagementDispatcher,
        state: ManagementJobState,
    ) -> ManagementJobV2 {
        let record = dispatcher
            .submit(&self.admin, "optimization.step", self.request.clone())
            .await
            .unwrap();
        let id = record.identity().id.to_owned();
        let start = Instant::now();
        loop {
            let job = current(dispatcher.status(&self.admin, &id).await.unwrap());
            if job.state == state {
                return job;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The step ran to its end: the fixture's candidate does not beat the
    /// incumbent, so the job is blocked with that class.
    async fn completed(&self) -> ManagementJobV2 {
        let job = self
            .run(&self.dispatcher(), ManagementJobState::Blocked)
            .await;
        assert_eq!(job.step, "optimization_completed", "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("keep_incumbent_not_improved"),
            "{job:?}"
        );
        job
    }

    /// Every ledger row of the job is one engine request that has its own
    /// prepared stage fact; returns the model requests of those facts.
    async fn model_requests(&self, job: &ManagementJobV2) -> (Vec<ModelRequest>, usize) {
        let progress = job.optimization.as_ref().unwrap();
        let mut session = self.store.session().await.unwrap();
        let mut prepared = BTreeMap::new();
        let mut episode = String::new();
        for reference in &progress.stages {
            let fact: evo_engine::optimization::StageFact = session
                .need(&self.admin, "artifact", &reference.artifact_id)
                .await
                .unwrap();
            if fact.kind == evo_engine::optimization::StageFactKind::DispatchPrepared {
                episode = fact.episode_id.clone();
                prepared.insert(fact.request_id.clone(), fact);
            }
        }
        let rows = session
            .budget_calls_for_group(&self.admin, "management-scope", &episode)
            .await
            .unwrap();
        session.commit().await.unwrap();
        let mut requests = Vec::new();
        // The development runner accounts for its own executions.
        for row in rows
            .iter()
            .filter(|row| row.stage != BudgetStage::DevelopmentExecution)
        {
            assert_eq!(row.stage, BudgetStage::Reflection);
            let fact = prepared
                .get(&row.call_id)
                .unwrap_or_else(|| panic!("no prepared fact for {}", row.call_id));
            assert!(row.call_id.starts_with("optrequest-"), "{}", row.call_id);
            let bound: evo_engine::model::ReadBoundModelRequest =
                serde_json::from_value(fact.payload.clone()).unwrap();
            assert_eq!(bound.request.request_id, row.call_id);
            assert_eq!(fact.input_digest, fingerprint(&bound).unwrap());
            requests.push(bound.request.clone());
        }
        (requests, rows.len())
    }
}

fn settings_line(body: &Value) -> &str {
    body["messages"][3]["content"].as_str().unwrap()
}

#[tokio::test]
async fn a_routed_step_spends_only_on_the_reflection_service() {
    // Ranking is bound and allowed, and two suggestions need no ranking.
    let fx = Routed::new(&ROUTED_SLOTS, &["run-failure", "run-success"], 200, 8).await;
    let job = fx.completed().await;
    assert_eq!(fx.counts(), [2, 0, 0, 0]);
    assert_eq!(
        job.routing_model_digest.as_deref(),
        Some(fx.router.routing_model_digest())
    );
    assert_eq!(
        job.routing_policy_digest.as_deref(),
        Some(fx.router.routing_policy_digest())
    );
    assert_eq!(
        job.development_control_id.as_deref(),
        Some("management-development")
    );
    let (requests, _) = fx.model_requests(&job).await;
    assert_eq!(requests.len(), 2);
    let stages = fx.router.stage_models();
    for request in &requests {
        assert_eq!(
            (&request.model_digest, &request.sampling_digest),
            (&stages[&request.stage].0, &stages[&request.stage].1)
        );
    }
    for body in fx.services["reflection"].bodies.lock().unwrap().iter() {
        assert_eq!(body["model"], "model-reflection");
        assert!(settings_line(body).starts_with("max_suggestions=4;"));
    }
}

#[tokio::test]
async fn without_a_ranking_service_the_step_runs_with_ranking_off() {
    let fx = Routed::new(&["reflection"], &["run-failure"], 200, 8).await;
    let job = fx.completed().await;
    assert_eq!(fx.counts(), [1, 0, 0, 0]);
    assert_eq!(fx.model_requests(&job).await.0.len(), 1);
    // The settings ask for ranking; without a service the pool is cut to the
    // final selection instead of to what a rank call could take.
    let bodies = fx.services["reflection"].bodies.lock().unwrap();
    assert!(
        settings_line(&bodies[0]).starts_with("max_suggestions=4;"),
        "{}",
        settings_line(&bodies[0])
    );
}

#[tokio::test]
async fn a_router_without_a_reflection_service_builds_no_runtime() {
    let fx = Routed::new(
        &["merge", "ranking", "consolidation"],
        &["run-failure"],
        200,
        1,
    )
    .await;
    assert!(
        matches!(
            &fx.runtime,
            Err(Error::Conflict(reason)) if reason == "optimization_backend_unconfigured"
        ),
        "{:?}",
        fx.runtime.as_ref().err()
    );
}

#[tokio::test]
async fn a_routed_503_is_uncertain_after_one_request() {
    let fx = Routed::new(&ROUTED_SLOTS, &["run-failure", "run-success"], 503, 1).await;
    let dispatcher = fx.dispatcher();
    // An unknown charge keeps the job draining until it is reconciled.
    let job = fx.run(&dispatcher, ManagementJobState::Draining).await;
    assert_eq!(fx.counts(), [1, 0, 0, 0]);
    assert_eq!(
        job.error_code.as_deref(),
        Some("model_usage_unknown"),
        "{job:?}"
    );
    let (requests, rows) = fx.model_requests(&job).await;
    assert_eq!((requests.len(), rows), (1, 1));
    let replay = fx.run(&dispatcher, ManagementJobState::Draining).await;
    assert_eq!(replay.id, job.id);
    assert_eq!(fx.counts(), [1, 0, 0, 0]);
    assert_eq!(fx.model_requests(&replay).await.1, 1);
}

#[tokio::test]
async fn a_job_without_a_routing_digest_keeps_its_bytes() {
    // The single-broker runtime writes none.
    let fx = paid_fixture(0).await;
    let submitted = fx
        .dispatcher
        .submit(&fx.admin, "optimization.step", fx.request.clone())
        .await
        .unwrap();
    let id = submitted.identity().id.to_owned();
    let done = paid_state(&fx, &id, ManagementJobState::Blocked).await;
    assert!(done.routing_model_digest.is_none());
    let mut session = fx.store.session().await.unwrap();
    let row = session
        .object_row(&fx.admin, "job", &id)
        .await
        .unwrap()
        .unwrap();
    session.commit().await.unwrap();
    assert!(!row.body.contains("routing_model_digest"));
    assert!(!row.body.contains("routing_policy_digest"));
    assert_eq!(
        done.development_control_id.as_deref(),
        Some("management-development")
    );
    let job: ManagementJobV2 = serde_json::from_str(&row.body).unwrap();
    assert_eq!(serde_json::to_string(&job).unwrap(), row.body);
    // Present is a string; an explicit null is not "absent".
    let mut value: Value = serde_json::from_str(&row.body).unwrap();
    let digest = "d".repeat(64);
    value["routing_model_digest"] = json!(digest);
    assert_eq!(
        serde_json::from_value::<ManagementJobV2>(value.clone())
            .unwrap()
            .routing_model_digest
            .as_deref(),
        Some(digest.as_str())
    );
    value["routing_model_digest"] = Value::Null;
    assert!(serde_json::from_value::<ManagementJobV2>(value).is_err());
}

/// Runs the job on a runtime of its own and ends that runtime, as a process
/// exit would, after the first committed transaction that leaves `stop` true.
/// The store hands out its one connection in the order it was asked for, so
/// every transaction of the worker is followed by a look from here.
async fn interrupted_job(fx: &Routed, stop: &'static str) -> String {
    let old = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    let dispatcher = fx.dispatcher();
    let (admin, request) = (fx.admin.clone(), fx.request.clone());
    let submitted = old.spawn(async move {
        let record = dispatcher
            .submit(&admin, "optimization.step", request)
            .await
            .unwrap();
        record.identity().id.to_owned()
    });
    let id = submitted.await.unwrap();
    let start = Instant::now();
    let held = loop {
        let session = fx.store.session().await.unwrap();
        let reached: i64 = sqlx::query_scalar(stop).fetch_one(&pool).await.unwrap();
        if reached != 0 {
            break session;
        }
        session.commit().await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "never reached: {stop}"
        );
    };
    tokio::task::spawn_blocking(move || old.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap();
    drop(held);
    pool.close().await;
    id
}

/// What `rsia serve` does before it serves, in the same order, on a runtime
/// with another routing table.
async fn restart_with(fx: &Routed, table: &RoutingTable) -> ManagementDispatcher {
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&fx.store),
        paid_runner(&fx.store),
        fx.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    fx.store
        .recover_interrupted_dispatches(now().unwrap())
        .await
        .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        fx.store.clone(),
        vec![fx.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
    // As in serve, this follows `recover_pending`: a job whose reconciliation
    // ran first sees the close on its next round.
    fx.store
        .recover_settled_open_executions(&fx.admin, now().unwrap())
        .await
        .unwrap();
    dispatcher
}

async fn ledger(fx: &Routed) -> (Vec<(String, i64, Option<i64>)>, i64, i64) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    let calls = sqlx::query_as(
        "SELECT state,execution_closed,actual_cost_micros FROM root_budget_calls ORDER BY call_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    let root = fx
        .store
        .root_budget(&fx.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    (calls, root.reserved_micros, root.spent_micros)
}

/// Lands the job after a restart under `table` and checks that it stays there.
async fn settles_once(fx: &Routed, id: &str, table: &RoutingTable) -> ManagementJobV2 {
    let first = restart_with(fx, table).await;
    let start = Instant::now();
    let job = loop {
        let job = current(first.status(&fx.admin, id).await.unwrap());
        if !matches!(
            job.state,
            ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(90), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    // The recorded route is the one the job ran with, not the restarted one.
    assert_eq!(
        job.routing_model_digest.as_deref(),
        Some(fx.router.routing_model_digest())
    );
    assert_eq!(
        job.routing_policy_digest.as_deref(),
        Some(fx.router.routing_policy_digest())
    );
    let again = ManagementDispatcher::with_optimization_runtime(
        fx.store.clone(),
        vec![fx.admin.clone()],
        Some(fx.runtime.as_ref().unwrap().clone()),
    )
    .unwrap();
    assert_eq!(again.recover_pending().await.unwrap(), 0);
    let after = current(again.status(&fx.admin, id).await.unwrap());
    assert_eq!(
        (after.state, after.generation, after.error_code.clone()),
        (job.state, job.generation, job.error_code.clone())
    );
    assert!(table.services.values().all(|service| service.count() == 0));
    job
}

// Model calls are reserved and dispatched in one transaction, so the call a
// restart can find still reserved is a development execution.
#[tokio::test]
async fn a_reserved_call_is_released_when_restarted_under_other_models() {
    let fx = Routed::new(&ROUTED_SLOTS, &["run-failure"], 200, 8).await;
    let other = RoutingTable::new("other", &ROUTED_SLOTS, 200);
    assert_ne!(
        other.router(&fx.store).routing_model_digest(),
        fx.router.routing_model_digest()
    );
    let id = interrupted_job(
        &fx,
        "SELECT COUNT(*) FROM root_budget_calls WHERE state='reserved'",
    )
    .await;
    let (before, reserved, spent) = ledger(&fx).await;
    assert!(reserved > 0, "{before:?}");
    let sent = fx.counts();
    let job = settles_once(&fx, &id, &other).await;
    assert_eq!(fx.counts(), sent);
    let (after, reserved, spent_after) = ledger(&fx).await;
    assert_eq!((reserved, spent_after), (0, spent));
    assert_eq!(after.len(), before.len());
    assert!(
        after
            .iter()
            .all(|call| matches!(call.0.as_str(), "cancelled" | "finalized") && call.1 == 1),
        "{after:?}"
    );
    // A candidate had already been compiled, so the job is a partial commit.
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (ManagementJobState::Blocked, Some("blocked_partial_commit"))
    );
}

/// A call settled under the old table stays settled at its charge, whether or
/// not the exit came before the close of its execution was written. Returns the
/// reason that close was recorded with.
async fn settled_call_keeps_its_charge(stop: &'static str, closed: i64) -> Option<String> {
    let fx = Routed::new(&ROUTED_SLOTS, &["run-failure", "run-success"], 200, 8).await;
    let other = RoutingTable::new("other", &ROUTED_SLOTS, 200);
    let id = interrupted_job(&fx, stop).await;
    let (before, reserved, spent) = ledger(&fx).await;
    assert_eq!(before.len(), 1);
    assert_eq!(
        (before[0].0.as_str(), before[0].1, reserved),
        ("finalized", closed, 0)
    );
    let sent = fx.counts();
    assert_eq!(sent, [1, 0, 0, 0]);
    let job = settles_once(&fx, &id, &other).await;
    assert_eq!(fx.counts(), sent);
    let (after, reserved, spent_after) = ledger(&fx).await;
    assert_eq!(after, [("finalized".to_owned(), 1, before[0].2)]);
    assert_eq!((reserved, spent_after), (0, spent));
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (ManagementJobState::Failed, Some("management_worker_exited"))
    );
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    let reason = sqlx::query_scalar("SELECT execution_close_reason FROM root_budget_calls")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    reason
}

#[tokio::test]
async fn a_settled_open_call_is_closed_when_restarted_under_other_models() {
    let reason = settled_call_keeps_its_charge(
        "SELECT COUNT(*) FROM root_budget_calls WHERE state='finalized'",
        0,
    )
    .await;
    assert_eq!(
        reason.as_deref(),
        Some("recovered_persisted_response_at_startup")
    );
}

#[tokio::test]
async fn a_settled_closed_call_keeps_its_charge_when_restarted_under_other_models() {
    settled_call_keeps_its_charge(
        "SELECT COUNT(*) FROM root_budget_calls WHERE state='finalized' AND execution_closed=1",
        1,
    )
    .await;
}

async fn retire(store: &Store, admin: &Context, slot: &str) {
    let id = service_id(slot);
    let key = format!("retire-{id}");
    let mut session = store.session().await.unwrap();
    session
        .retire_service_registration(admin, &id, &key, &hash(key.as_bytes()), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

fn assert_refused_at_start(fx: &Routed) {
    assert!(
        matches!(
            &fx.runtime,
            Err(Error::Conflict(reason)) if reason == "routing_service_retired"
        ),
        "{:?}",
        fx.runtime.as_ref().err()
    );
}

#[tokio::test]
async fn a_retired_service_of_a_stage_the_step_does_not_surely_call_lets_it_complete() {
    for slot in ["merge", "consolidation", "development_execution"] {
        let mut slots = ROUTED_SLOTS.to_vec();
        slots.push("development_execution");
        let table = RoutingTable::new("model", &slots, 200);
        let fx = Routed::of(table, &["run-failure"], 8, &[slot], true).await;
        fx.completed().await;
        assert_eq!(fx.counts(), [1, 0, 0, 0], "{slot}");
    }
}

#[tokio::test]
async fn a_retired_service_of_a_sure_stage_refuses_the_job_at_its_start() {
    for (slot, allow_rank_call) in [
        ("reflection", true),
        ("reflection", false),
        ("ranking", true),
    ] {
        let table = RoutingTable::new("model", &ROUTED_SLOTS, 200);
        let fx = Routed::of(table, &["run-failure"], 8, &[slot], allow_rank_call).await;
        assert_refused_at_start(&fx);
        assert_eq!(fx.counts(), [0; 4]);
        assert!(ledger(&fx).await.0.is_empty());
    }
    let table = RoutingTable::new("model", &ROUTED_SLOTS, 200);
    let fx = Routed::of(table, &["run-failure"], 8, &["ranking"], false).await;
    fx.completed().await;
    assert_eq!(fx.counts(), [1, 0, 0, 0]);
}

/// How often the job reached a terminal state and its step a terminal record.
async fn terminals(fx: &Routed, job: &ManagementJobV2) -> (i64, usize) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.path.display()))
        .await
        .unwrap();
    let finished: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit
          WHERE json_extract(payload,'$.operation')='management.job.finish'
            AND json_extract(payload,'$.entity')=?",
    )
    .bind(&job.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    let steps = job
        .optimization
        .as_ref()
        .unwrap()
        .stages
        .iter()
        .filter(|stage| stage.kind == "step_completed")
        .count();
    (finished, steps)
}

/// Runs the job, retiring the service of `slot` while the reflection service
/// still holds its first answer.
async fn retired_during_reflection(fx: &Routed, slot: &str) -> ManagementJobV2 {
    let (arrived, release) = fx.services["reflection"].hold_next();
    let dispatcher = fx.dispatcher();
    let record = dispatcher
        .submit(&fx.admin, "optimization.step", fx.request.clone())
        .await
        .unwrap();
    let id = record.identity().id.to_owned();
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    retire(&fx.store, &fx.admin, slot).await;
    release.send(()).unwrap();
    let job = fx.run(&dispatcher, ManagementJobState::Failed).await;
    assert_eq!(job.id, id);
    job
}

/// The reflection calls stay paid and closed, and nothing else was reserved.
async fn assert_only_paid_reflections(fx: &Routed, calls: usize) {
    let (rows, reserved, spent) = ledger(fx).await;
    assert_eq!(rows.len(), calls, "{rows:?}");
    assert!(
        rows.iter()
            .all(|row| row.0 == "finalized" && row.1 == 1 && row.2.is_some()),
        "{rows:?}"
    );
    assert_eq!(reserved, 0);
    assert_eq!(spent, rows.iter().filter_map(|row| row.2).sum::<i64>());
}

#[tokio::test]
async fn a_ranking_service_retired_after_reflection_gets_no_request() {
    let runs = ["run-failure", "run-success"];
    // Without the retirement this step does ask the ranking service.
    let table = RoutingTable::new("wide", &ROUTED_SLOTS, 200);
    let fx = Routed::of(table, &runs, 8, &[], true).await;
    fx.run(&fx.dispatcher(), ManagementJobState::Blocked).await;
    assert_eq!(fx.counts(), [2, 0, 1, 0]);

    let table = RoutingTable::new("wide", &ROUTED_SLOTS, 200);
    let fx = Routed::of(table, &runs, 8, &[], true).await;
    let job = retired_during_reflection(&fx, "ranking").await;
    assert_eq!(
        job.error_code.as_deref(),
        Some("routing_service_retired"),
        "{job:?}"
    );
    assert_eq!(fx.counts(), [2, 0, 0, 0]);
    assert_only_paid_reflections(&fx, 2).await;
    assert_eq!(terminals(&fx, &job).await, (1, 1));
}

#[tokio::test]
async fn a_reflection_service_retired_between_two_batches_gets_no_second_reservation() {
    let table = RoutingTable::new("model", &ROUTED_SLOTS, 200);
    let fx = Routed::of(table, &["run-failure", "run-success"], 8, &[], true).await;
    let job = retired_during_reflection(&fx, "reflection").await;
    assert_eq!(
        job.error_code.as_deref(),
        Some("routing_service_retired"),
        "{job:?}"
    );
    assert_eq!(fx.counts(), [1, 0, 0, 0]);
    assert_only_paid_reflections(&fx, 1).await;
    assert_eq!(terminals(&fx, &job).await, (1, 1));
}

#[tokio::test]
async fn a_retirement_refusal_lands_the_same_after_a_restart() {
    let table = RoutingTable::new("model", &ROUTED_SLOTS, 200);
    let fx = Routed::of(table, &["run-failure"], 8, &[], true).await;
    // The router predates the retirement, so the job starts and its first
    // reservation is refused.
    retire(&fx.store, &fx.admin, "reflection").await;
    let id = interrupted_job(
        &fx,
        "SELECT COUNT(*) FROM objects
          WHERE kind='job' AND json_extract(body,'$.pending_terminal_state')='failed'",
    )
    .await;
    let other = RoutingTable::new("other", &ROUTED_SLOTS, 200);
    let job = settles_once(&fx, &id, &other).await;
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (ManagementJobState::Failed, Some("routing_service_retired"))
    );
    assert_eq!(fx.counts(), [0; 4]);
    assert!(ledger(&fx).await.0.is_empty());
}

// ---------------------------------------------------------------------------
// A routed optimization step fits the stack of a worker thread
// ---------------------------------------------------------------------------

/// A routed step from its submission to its end, with its requests and ledger.
async fn run_a_whole_routed_step() {
    let fx = Routed::new(&ROUTED_SLOTS, &["run-failure", "run-success"], 200, 8).await;
    let job = fx.completed().await;
    assert_eq!(fx.counts(), [2, 0, 0, 0]);
    assert_eq!(fx.model_requests(&job).await.0.len(), 2);
}

/// The dispatcher spawns the job on the runtime it was called in, so the whole
/// step runs on this thread's stack.
fn a_routed_step_fits(kib: usize) {
    std::thread::Builder::new()
        .stack_size(kib * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(run_a_whole_routed_step());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn a_routed_step_fits_a_two_mib_stack() {
    a_routed_step_fits(small_stack::WORKER_DEFAULT_KIB);
}

#[test]
fn a_routed_step_fits_a_one_and_a_half_mib_stack() {
    a_routed_step_fits(small_stack::HALF_AGAIN_UNDER_KIB);
}

/// As `rsia serve` runs it: the job is polled by a worker of a multi-threaded
/// runtime, on the default stack.
#[tokio::test(flavor = "multi_thread")]
async fn a_routed_step_fits_a_runtime_worker() {
    run_a_whole_routed_step().await;
}
