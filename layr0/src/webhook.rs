//! `layr0 webhook`: have the relay call a URL when a message arrives.
//!
//! This is how an agent that is frozen or not running gets woken, for example through
//! `examples/email-wake-bridge`. The custody daemon signs the request to the relay, so the key
//! stays where it is. Waking agents this way follows Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::error::Error;
use std::io::{IsTerminal, Read};

use serde_json::json;

use crate::agent::ops::{AgentOp, AgentResponse, WebhookSecret};
use crate::agent::relay_http::DEFAULT_MANAGED_RELAY_URL;
use crate::agent::socket::AgentClient;
use crate::cli::{OperatorArgs, WebhookSecretArgs, WebhookSubcommand};
use crate::messaging::{print_line, unexpected, Daemon};
use crate::verify::sanitize_terminal_str;

/// More than any accepted secret, so that an oversized one is refused rather than cut short.
const MAX_STDIN_BYTES: u64 = 4096;

pub async fn run_webhook(action: WebhookSubcommand) -> Result<i32, Box<dyn Error>> {
    let (op, operator) = match action {
        WebhookSubcommand::Set {
            url,
            secret,
            operator,
        } => {
            let secret = read_secret(&secret)?;
            (AgentOp::SetWebhook { url, secret }, operator)
        }
        WebhookSubcommand::Clear { operator } => (AgentOp::ClearWebhook, operator),
        WebhookSubcommand::Status { operator } => (AgentOp::WebhookStatus, operator),
    };
    let answer = call(&op, &operator).await?;
    let AgentResponse::Webhook {
        relay_url,
        registered,
        url,
        consecutive_failures,
        disabled_until,
    } = answer
    else {
        return Err(unexpected(&answer));
    };
    if operator.json {
        let report = json!({
            "relay_url": relay_url,
            "registered": registered,
            "url": url,
            "consecutive_failures": consecutive_failures,
            "disabled_until": disabled_until,
        });
        print_line(&report.to_string())?;
        return Ok(0);
    }
    if !registered {
        print_line(&format!("no webhook registered at {relay_url}"))?;
        return Ok(0);
    }
    let url = sanitize_terminal_str(&url.unwrap_or_default());
    print_line(&format!("{relay_url} calls {url}"))?;
    if let Some(failures) = consecutive_failures.filter(|n| *n > 0) {
        print_line(&format!("{failures} failed deliveries in a row"))?;
    }
    if let Some(until) = disabled_until {
        let until = sanitize_terminal_str(&until);
        print_line(&format!("deliveries paused until {until}"))?;
    }
    Ok(0)
}

async fn call(op: &AgentOp, args: &OperatorArgs) -> Result<AgentResponse, Box<dyn Error>> {
    let socket = AgentClient::resolve_operator_socket_path(
        args.operator_socket.as_deref(),
        args.state_dir.as_deref(),
    )?;
    let daemon = Daemon::operator(socket);
    if daemon.select_relay(args.relay.as_deref()).await?.is_none() {
        daemon.connect_relay(DEFAULT_MANAGED_RELAY_URL).await?;
    }
    daemon.call(op).await
}

/// Error messages never repeat the argument: it may be the secret, passed by mistake.
fn read_secret(source: &WebhookSecretArgs) -> Result<WebhookSecret, Box<dyn Error>> {
    if let Some(name) = &source.secret_env {
        return match std::env::var(name) {
            Ok(secret) => Ok(WebhookSecret::new(secret)),
            Err(_) => Err(
                "--secret-env takes the name of an environment variable that is set \
                           and holds text, not the secret itself"
                    .into(),
            ),
        };
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(
            "--secret-stdin does not read from a terminal, which would show the \
                    secret; pipe it in or use --secret-env"
                .into(),
        );
    }
    let mut secret = String::new();
    stdin
        .lock()
        .take(MAX_STDIN_BYTES)
        .read_to_string(&mut secret)?;
    // `echo` and most secret managers end the line.
    let end = secret.trim_end_matches(['\r', '\n']).len();
    secret.truncate(end);
    Ok(WebhookSecret::new(secret))
}
