use std::fs;

use clap::Parser;
use serde_json::json;
use tracing_subscriber::EnvFilter;

use layr0_core::identity::fingerprint::Fingerprint;
use layr0_core::identity::SigningIdentity;
use layr0_mcp::{run_mcp_server, tools, McpServerOptions};

#[derive(Parser, Debug)]
#[command(
    name = "layr0-mcp",
    about = "MCP server for layr0 agent-to-agent communication (compat binary; prefer `layr0 mcp`)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Run MCP over stdio instead of HTTP
    #[arg(long)]
    stdio: bool,

    /// HTTP port to listen on when not using --stdio (0 = auto-assign free port)
    #[arg(long, default_value = "0")]
    port: u16,

    /// Relay server URL
    #[arg(long)]
    relay: Option<String>,

    /// Agent name
    #[arg(long)]
    name: Option<String>,

    /// Generate a new signing identity and print JSON, then exit
    #[arg(long)]
    gen_identity: bool,

    /// Protocol operating mode: "dual" (default; serves 2026-07-28 alongside
    /// the legacy 2025-03-26 handshake) or "stateless" (strict modern-only).
    /// Takes precedence over $LAYR0_MCP_PROTOCOL.
    #[arg(long)]
    mcp_protocol: Option<String>,

    /// With --stdio, send a notifications/message when a peer message arrives (sender and
    /// count only). Off by default, which keeps the initialize result unchanged.
    #[arg(long)]
    notify_inbound: bool,
}

#[derive(clap::Subcommand, Debug)]
enum Commands {
    /// Initialize layr0-mcp: generate identity and print MCP config snippet
    Init {
        /// Overwrite existing identity if present
        #[arg(long)]
        force: bool,
    },
    /// Check server status (hits /status endpoint on running instance)
    Status {
        /// Port of the running server (reads from port file if omitted)
        #[arg(long)]
        port: Option<u16>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    layr0_sdk::install_pq_tls_provider();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    if let Some(command) = &cli.command {
        match command {
            Commands::Init { force } => {
                return handle_init(*force);
            }
            Commands::Status { port } => {
                let resolved_port = match port {
                    Some(p) => *p,
                    None => match read_port_file() {
                        Some(p) => p,
                        None => {
                            eprintln!("No port file found. Is the server running?");
                            eprintln!(
                                "Specify the port explicitly: layr0-mcp status --port <PORT>"
                            );
                            std::process::exit(1);
                        }
                    },
                };
                return handle_status(resolved_port);
            }
        }
    }

    if cli.gen_identity {
        let si = SigningIdentity::generate();
        let output = json!({
            "did": si.to_did_key(),
            "fingerprint": Fingerprint::from_verifying_key(si.verifying_key()).to_string(),
            "signing_key": si.signing_key_base64()
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    run_mcp_server(McpServerOptions {
        stdio: cli.stdio,
        port: cli.port,
        relay: cli.relay,
        name: cli.name,
        mcp_protocol: cli.mcp_protocol,
        wrap_untrusted_peer_data: false,
        daemon_bridge: None,
        daemon_did: None,
        inbound_notifications: cli.notify_inbound,
        binary_label: "layr0-mcp",
        state_dir: None,
        extra_read_only_blocklist_dirs: Vec::new(),
        oauth: None,
    })
    .await
}

/// Read the port file written by a running instance.
fn read_port_file() -> Option<u16> {
    let dir = tools::config_dir().ok()?;
    let contents = fs::read_to_string(dir.join("port")).ok()?;
    contents.trim().parse().ok()
}

/// Handle `layr0-mcp init` — generate identity and print MCP config snippet.
fn handle_init(force: bool) -> Result<(), Box<dyn std::error::Error>> {
    let key_path =
        tools::identity_key_path().map_err(|e| format!("cannot determine identity path: {e}"))?;

    let report_existing = |key_path: &std::path::Path| -> Result<(), Box<dyn std::error::Error>> {
        let si = tools::load_identity_from_path(key_path)
            .map_err(|e| format!("existing identity file is invalid: {e}"))?;
        eprintln!("Identity already exists at {}", key_path.display());
        eprintln!("  DID: {}", si.to_did_key());
        eprintln!("  Use --force to overwrite.");
        Ok(())
    };
    if key_path.exists() && !force {
        return report_existing(&key_path);
    }

    let si = SigningIdentity::generate();
    let did = si.to_did_key();
    let fp = Fingerprint::from_verifying_key(si.verifying_key());
    let key_b64 = si.signing_key_base64();

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if force {
        tools::write_key_atomic(&key_path, &key_b64)?;
    } else if let Err(e) = tools::write_key_atomic_no_clobber(&key_path, &key_b64) {
        match e {
            tools::KeyWriteError::AlreadyExists => return report_existing(&key_path),
            other => return Err(other.into()),
        }
    }

    eprintln!("✓ Identity generated and saved to {}", key_path.display());
    eprintln!("  DID:         {did}");
    eprintln!("  Fingerprint: {fp}");
    eprintln!();
    eprintln!("Add this to your .mcp.json:");
    eprintln!("{}", mcp_config_snippet());
    eprintln!();
    eprintln!("Your MCP client will start layr0-mcp over stdio and register your Agent Card.");
    eprintln!(
        "For the optional HTTP server: layr0-mcp --relay https://relay.layr0.dev --port 3100"
    );

    Ok(())
}

fn mcp_config_snippet() -> String {
    r#"  {
    "mcpServers": {
      "layr0-mcp": {
        "command": "layr0-mcp",
        "args": [
          "--stdio",
          "--relay",
          "https://relay.layr0.dev",
          "--name",
          "my-agent"
        ]
      }
    }
  }"#
    .to_string()
}

fn handle_status(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let addr = format!("127.0.0.1:{port}");
    let mut stream =
        match TcpStream::connect_timeout(&addr.parse()?, std::time::Duration::from_secs(3)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Cannot reach layr0-mcp at {addr}: {e}");
                eprintln!(
                    "Is the server running? Start with: layr0-mcp --relay https://relay.layr0.dev"
                );
                std::process::exit(1);
            }
        };

    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    let request =
        format!("GET /status HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;

    let body_str = response.split("\r\n\r\n").nth(1).unwrap_or(&response);

    match serde_json::from_str::<serde_json::Value>(body_str) {
        Ok(body) => {
            println!("{}", serde_json::to_string_pretty(&body)?);

            let has_identity = body.get("identity").and_then(|v| v.as_str()).is_some();
            let relay_connected = body
                .get("relay_connected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if has_identity && relay_connected {
                std::process::exit(0);
            } else {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Invalid response from layr0-mcp: {e}");
            eprintln!("Raw response:\n{response}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use layr0_mcp::protocol::ProtocolMode;
    use layr0_mcp::resolve_protocol_mode;

    #[test]
    fn cli_mode_wins_over_a_pre_exported_env_var() {
        assert_eq!(
            resolve_protocol_mode(Some("dual"), Some("stateless")),
            Ok(ProtocolMode::Dual)
        );
        assert_eq!(
            resolve_protocol_mode(Some("stateless"), Some("dual")),
            Ok(ProtocolMode::Stateless)
        );
        assert_eq!(
            resolve_protocol_mode(Some("dual"), Some("garbage")),
            Ok(ProtocolMode::Dual)
        );
    }

    #[test]
    fn env_var_wins_over_the_default() {
        assert_eq!(
            resolve_protocol_mode(None, Some("stateless")),
            Ok(ProtocolMode::Stateless)
        );
        assert_eq!(resolve_protocol_mode(None, None), Ok(ProtocolMode::Dual));
    }

    #[test]
    fn invalid_winning_values_fail_closed_not_fall_through() {
        assert!(resolve_protocol_mode(Some("bogus"), None).is_err());
        assert!(resolve_protocol_mode(None, Some("bogus")).is_err());
        assert!(resolve_protocol_mode(None, Some("")).is_err());
    }

    #[test]
    fn config_snippet_uses_stdio_command() {
        let snippet = mcp_config_snippet();
        assert!(
            snippet.contains("\"command\": \"layr0-mcp\""),
            "snippet must launch the installed binary: {snippet}"
        );
        assert!(
            snippet.contains("\"--stdio\""),
            "snippet must use stdio so a fresh MCP client can launch it directly: {snippet}"
        );
    }
}
