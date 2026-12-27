use std::process::ExitCode;

fn main() -> ExitCode {
    match rsia_checkpoint::run(std::env::args_os().skip(1).collect()) {
        Ok(report) => {
            println!("{}", report.json);
            ExitCode::from(report.code)
        }
        Err(failure) => {
            eprintln!("rsia-checkpoint: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}
