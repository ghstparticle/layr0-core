//! CLI binary entrypoint for `layr0-relay`.

use clap::Parser;
use layr0_relay::config::{Cli, RelayConfig};
use layr0_relay::RelayServer;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();

    let cli = Cli::parse();
    let config = match RelayConfig::from_cli(cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "invalid layr0-relay configuration");
            std::process::exit(2);
        }
    };

    let server = match RelayServer::start(config).await {
        Ok(srv) => srv,
        Err(err) => {
            tracing::error!(error = %err, "failed to start layr0-relay");
            std::process::exit(1);
        }
    };

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received, draining connections");

    if let Err(err) = server.shutdown().await {
        tracing::error!(error = %err, "error during graceful shutdown");
        std::process::exit(1);
    }
    tracing::info!("layr0-relay stopped cleanly");
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
