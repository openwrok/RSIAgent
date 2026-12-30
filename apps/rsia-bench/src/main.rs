//! Benchmark runner. One subcommand per file.

mod capacity;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("capacity") => capacity::run().await,
        _ => {
            eprintln!("usage: rsia-bench capacity");
            std::process::ExitCode::FAILURE
        }
    }
}
