//! Controlled improvement and independent evaluation.
pub const DEFAULT_WORKER_CONCURRENCY: usize = 1;

mod bounded_chat;
pub mod broker;
pub mod candidate_id;
pub mod capacity;
pub mod closed_loop;
pub mod compiler;
pub mod compiler_derivation;
mod config_precedence_target;
pub mod curriculum;
pub mod curriculum_profiles;
pub mod data_directory_lock;
pub mod delivery_surface;
pub mod dependency_integrity;
pub mod development;
pub mod development_evaluator;
pub mod dispatch;
pub mod evaluator;
pub mod evidence;
pub mod executor;
pub mod exploration;
pub mod formal_authority;
pub mod groups;
pub mod host_certification;
pub mod hosts;
pub mod import;
pub mod instance_kind;
pub mod lifecycle;
pub mod memory_extract;
pub mod memory_host;
pub mod memory_ingest;
#[cfg(test)]
#[path = "../tests/support/memory_record.rs"]
mod memory_record_fixture;
pub mod meta;
pub mod meta_experiment;
pub mod model;
pub mod monitoring;
pub mod optimization;
pub mod packages;
pub mod practice;
pub mod probe_compose;
pub mod release_store;
pub mod releases;
pub mod replay;
pub mod replay_experiment;
pub mod review;
mod revocation_gate;
pub mod routed_transport;
pub mod seeds;
pub mod service;
pub mod service_registration;
pub mod stage_router;
pub mod startup_gate;
pub mod step_control;
pub mod streaming_evaluator;
pub mod trace_export;
pub mod zip_reader;

/// Builds a future straight into its box. An unoptimized poll frame keeps room
/// for every future the function constructs itself, even one it boxes at once;
/// one built here costs that frame a pointer.
#[inline(never)]
pub(crate) fn boxed<F: std::future::Future>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}
