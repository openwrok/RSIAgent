//! Benchmark runner. One subcommand per file.

mod capacity;
mod cas;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("capacity") => capacity::run().await,
        Some("cas") => cas::run(&args[1..]).await,
        _ => {
            eprintln!("usage: rsia-bench <capacity|cas> [flags]");
            std::process::ExitCode::FAILURE
        }
    }
}
