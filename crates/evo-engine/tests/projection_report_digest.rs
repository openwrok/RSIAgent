//! The backfilled digest of external-host reports is the engine's: complete
//! batch (also recomputed), early stopped and invalid. Program fixture reports are compared in
//! `formal_report_versions_v43.rs`.
#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "support/projection_rows.rs"]
mod projection_rows;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::{Context, Role};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, IndependentEvaluationControl, VerifiedReportVariant,
};
use evo_storage::Store;
use std::path::PathBuf;

fn admin() -> Context {
    Context::new("n", "fixture-admin", Role::Admin).unwrap()
}

async fn compare(store: &Store, path: &std::path::Path, variant: VerifiedReportVariant) {
    let seen = projection_rows::rows_match_views(store, path, &admin()).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, variant);
    assert_eq!(seen[0].2, EvaluationEvidenceScope::RegisteredExternalHost);
}

/// A saved external-host history of the earlier record versions.
async fn legacy(phase: &str, variant: VerifiedReportVariant) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.sqlite3");
    Store::open(&path).await.unwrap().close().await;
    trusted_compiler_inputs::restore_legacy_external_history(&path, phase)
        .await
        .unwrap();
    let store = Store::open(&path).await.unwrap();
    compare(&store, &path, variant).await;
    store.close().await;
}

/// A private copy of a saved stage of the current record versions.
fn current(stage: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build")
            .join(format!("{stage}.sqlite3")),
        &path,
    )
    .unwrap();
    (directory, path)
}

#[tokio::test]
async fn external_complete_batch_rows_match_the_view_with_both_authority_versions() {
    legacy("F", VerifiedReportVariant::CompleteBatch).await;
    let (_directory, path) = current("activated");
    let store = Store::open(&path).await.unwrap();
    compare(&store, &path, VerifiedReportVariant::CompleteBatch).await;
    store.close().await;
}

#[tokio::test]
async fn external_early_stopped_row_matches_the_view() {
    legacy("E", VerifiedReportVariant::EarlyStopped).await;
}

#[tokio::test]
async fn external_invalid_row_matches_the_view() {
    let meta: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let (_directory, path) = current("ticket");
    let store = Store::open(&path).await.unwrap();
    IndependentEvaluationControl::invalidate(
        &Context::new("n", "grader", Role::Evaluator).unwrap(),
        &store,
        meta["ticket_id"].as_str().unwrap(),
        "environment_mismatch",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();
    compare(&store, &path, VerifiedReportVariant::Invalid).await;
    store.close().await;
}

#[tokio::test]
async fn external_derived_judgment_row_matches_the_view() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.sqlite3");
    Store::open(&path).await.unwrap().close().await;
    trusted_compiler_inputs::restore_legacy_external_history(&path, "F")
        .await
        .unwrap();
    let store = Store::open(&path).await.unwrap();
    let derived = IndependentEvaluationControl::recompute_judgment(
        &Context::new("n", "grader", Role::Evaluator).unwrap(),
        &store,
        "ticket-ag095",
    )
    .await
    .unwrap();
    let seen = projection_rows::rows_match_views(&store, &path, &admin()).await;
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().any(|row| row.0 == derived));
    assert!(seen.iter().all(|row| {
        row.1 == VerifiedReportVariant::CompleteBatch
            && row.2 == EvaluationEvidenceScope::RegisteredExternalHost
    }));
    store.close().await;
}
