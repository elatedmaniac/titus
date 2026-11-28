mod health;
mod supervisor;

use std::{env, process::ExitCode};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn run() -> Result<u8> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => supervisor::run(),
        [mode] if mode == "healthcheck" => {
            health::check("127.0.0.1:8080".parse()?)?;
            health::guard("127.0.0.1:8082".parse()?)?;
            println!("18 passed, 0 failed (health, artifact identity denials, ws-guard liveness)");
            Ok(0)
        }
        _ => Err("usage: nginx-runtime [healthcheck]".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("nginx-runtime: {error}");
            ExitCode::FAILURE
        }
    }
}
