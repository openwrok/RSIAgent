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
    use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
    let meta: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let (_directory, path) = current("ticket");
    let store = Store::open(&path).await.unwrap();
    let ticket_id = meta["ticket_id"].as_str().unwrap();
    IndependentEvaluationControl::invalidate(
        &Context::new("n", "grader", Role::Evaluator).unwrap(),
        &store,
        ticket_id,
        "environment_mismatch",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();
    // Live invalidation writes view_report_index immediately with the exact digest.
    let live_view = IndependentEvaluationControl::verified_report_view(&admin(), &store, ticket_id)
        .await
        .unwrap();
    {
        let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        let live_digest: String = sqlx::query_scalar(
            "SELECT report_digest FROM view_report_index WHERE namespace='n' AND report_id=?",
        )
        .bind(ticket_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(live_digest, live_view.report_digest);
        // Clear view_report_index to also verify legacy backfill + untimed reporting.
        sqlx::query("DELETE FROM view_report_index")
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    }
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
