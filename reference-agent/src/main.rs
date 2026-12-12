//! layr0 reference agent binary. Thin CLI wrapper around
//! [`reference_agent::run`]. All behaviour — including argument parsing and
//! oversight-config resolution — lives in the library half so the e2e test
//! (and the `--lib` unit tests) exercise the same code path in-process.

use std::process::ExitCode;

use clap::Parser;

use reference_agent::{exit_codes, run, Cli};

#[tokio::main]
async fn main() -> ExitCode {
    // `RUST_LOG=info` by default — quiet enough for CI, loud enough for a
    // human running the quickstart.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    let config = match Cli::parse().try_into_run_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("reference-agent: {err}");
            return ExitCode::from(exit_codes::REGISTER as u8);
        }
    };

    match run(config).await {
        Ok(result) => {
            println!("{}", result.to_json_line());
            ExitCode::from(exit_codes::OK as u8)
        }
        Err((result, err)) => {
            println!("{}", result.to_json_line());
            ExitCode::from(err.exit_code() as u8)
        }
    }
}
