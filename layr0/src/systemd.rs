//! `layr0 agent print-systemd`: render a Linux system unit for the custody daemon.
//!
//! systemd gives meaning to newlines, `%`, `$`, quotes, backslashes and spaces. Values that hold
//! any of them are refused, not escaped, so no argument can add a directive or change `ExecStart`.
//! With default arguments the output equals `examples/systemd/layr0-agent.service`.

use std::error::Error;
use std::path::Path;

use crate::agent::relay_http::normalize_relay_origin;
use crate::cli::PrintSystemdArgs;
use crate::messaging::print_line;

/// Hidden from the service, or emptied, by `ProtectHome`, `PrivateTmp` or a reboot.
const UNUSABLE_ROOTS: [&str; 6] = ["/home", "/root", "/run", "/var/run", "/tmp", "/var/tmp"];

pub fn run_print_systemd(args: &PrintSystemdArgs) -> Result<i32, Box<dyn Error>> {
    print_line(render_unit(args)?.trim_end())?;
    Ok(0)
}

fn render_unit(args: &PrintSystemdArgs) -> Result<String, String> {
    let state_dir = checked_path("--state-dir", &args.state_dir)?;
    let binary = checked_path("--binary", &args.binary)?;
    let relay_url = checked_relay_url(&args.relay_url)?;
    let user = checked_user(&args.user)?;
    // Prefixed, so that no account name can claim another service's directory in /run.
    let service_dir = match user {
        "layr0" => user.to_string(),
        other => format!("layr0-{other}"),
    };
    let require_pq = if args.require_pq { " --require-pq" } else { "" };

    Ok(format!(
        "\
# layr0 custody daemon under its own Linux user, started at boot.
# Install as /etc/systemd/system/layr0-agent.service.
# Setup: https://github.com/ghstparticle/layr0-core/blob/main/examples/systemd/README.md

[Unit]
Description=layr0 custody daemon
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
User={user}
Group={user}
EnvironmentFile=-/etc/{service_dir}/agent.env
# The daemon keeps its state directory at 0700, so clients get a socket outside it.
RuntimeDirectory={service_dir}
RuntimeDirectoryMode=0750
ExecStart={binary} agent --state-dir {state_dir} --socket /run/{service_dir}/agent.sock --relay-url {relay_url}{require_pq}
Restart=always
RestartSec=3
KillSignal=SIGTERM
TimeoutStopSec=15

UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
ReadWritePaths={state_dir}

[Install]
WantedBy=multi-user.target
"
    ))
}

fn checked_path<'a>(flag: &str, path: &'a Path) -> Result<&'a str, String> {
    let shown = path.display().to_string();
    let err = |why: &str| Err(format!("{flag} {shown:?} {why}"));
    let Some(text) = path.to_str().map(|t| t.trim_end_matches('/')) else {
        return err("is not valid UTF-8");
    };
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b))
    {
        return err("may only contain letters, digits and / . _ - + @");
    }
    let Some(relative) = text.strip_prefix('/') else {
        return err("must be an absolute path below /");
    };
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return err("must not contain empty, . or .. components");
    }
    if let Some(root) = UNUSABLE_ROOTS
        .iter()
        .find(|root| Path::new(text).starts_with(root))
    {
        return err(&format!(
            "is under {root}, which this service cannot use; use /var/lib for state and /usr/local/bin for the binary"
        ));
    }
    Ok(text)
}

fn checked_relay_url(raw: &str) -> Result<String, String> {
    // Before parsing: the URL parser silently drops newlines and tabs.
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
    {
        return Err(format!(
            "--relay-url {raw:?} contains a character that is not allowed in a unit file"
        ));
    }
    let origin = normalize_relay_origin(raw)?;
    if !origin.starts_with("https://") {
        return Err(format!("--relay-url {raw:?} must use https"));
    }
    Ok(origin)
}

fn checked_user(user: &str) -> Result<&str, String> {
    let valid = user.len() <= 31
        && user.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !valid {
        return Err(format!(
            "--user {user:?} must be a Linux account name: lowercase letters, digits, _ and -, at most 31"
        ));
    }
    if user == "root" {
        return Err("--user must be a dedicated account, not root".to_string());
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::Parser;

    use crate::cli::{AgentSubcommand, Cli, Command};

    fn render(extra: &[&str]) -> Result<String, String> {
        let argv = ["layr0", "agent", "print-systemd"].iter().chain(extra);
        match Cli::try_parse_from(argv)
            .map_err(|e| e.kind().to_string())?
            .command
        {
            Command::Agent {
                action: Some(AgentSubcommand::PrintSystemd(args)),
                ..
            } => render_unit(&args),
            other => panic!("parsed as {other:?}"),
        }
    }

    fn example(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../examples/systemd")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The unit without comments and blank lines.
    fn directives(unit: &str) -> Vec<&str> {
        unit.lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    /// The daemon arguments of the unit's only `ExecStart`, parsed by the real CLI.
    fn daemon_command(unit: &str) -> Command {
        let lines: Vec<_> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("ExecStart="))
            .collect();
        assert_eq!(lines.len(), 1, "{unit}");
        Cli::try_parse_from(lines[0].split(' '))
            .expect("ExecStart parses")
            .command
    }

    #[test]
    fn default_output_is_the_shipped_unit() {
        assert_eq!(render(&[]).unwrap(), example("layr0-agent.service"));
    }

    #[test]
    fn instance_unit_differs_only_in_the_instance_name() {
        let single = example("layr0-agent.service")
            .replace("custody daemon\n", "custody daemon (%i)\n")
            .replace("/etc/layr0/agent.env", "/etc/layr0/%i.env")
            .replace("RuntimeDirectory=layr0", "RuntimeDirectory=layr0-%i")
            .replace("/run/layr0/", "/run/layr0-%i/")
            .replace("/var/lib/layr0", "/var/lib/layr0/%i");
        assert_eq!(
            directives(&example("layr0-agent@.service")),
            directives(&single)
        );
    }

    #[test]
    fn user_unit_uses_only_options_a_user_manager_can_apply() {
        let system = example("layr0-agent.service");
        let user = example("layr0-agent.user.service");
        for line in directives(&user) {
            let own = [
                "Description=",
                "EnvironmentFile=",
                "ExecStart=",
                "WantedBy=default.target",
            ];
            assert!(
                own.iter().any(|p| line.starts_with(p)) || system.lines().any(|l| l == line),
                "{line}"
            );
        }
        for privileged in ["\nUser=", "\nGroup=", "\nProtect", "\nPrivate"] {
            assert!(!user.contains(privileged), "{privileged}");
        }
        assert!(matches!(
            daemon_command(&user),
            Command::Agent {
                action: None,
                accept_weak_custody: true,
                ..
            }
        ));
    }

    #[test]
    fn renders_every_argument() {
        let unit = render(&[
            "--state-dir=/srv/keys/bot-1/",
            "--relay-url=https://Relay.Example.com:8443/",
            "--user=bot-keys",
            "--binary=/opt/layr0/bin/layr0",
            "--require-pq",
        ])
        .unwrap();
        for line in [
            "User=bot-keys",
            "Group=bot-keys",
            "EnvironmentFile=-/etc/layr0-bot-keys/agent.env",
            "RuntimeDirectory=layr0-bot-keys",
            "ReadWritePaths=/srv/keys/bot-1",
            "ExecStart=/opt/layr0/bin/layr0 agent --state-dir /srv/keys/bot-1 --socket /run/layr0-bot-keys/agent.sock --relay-url https://relay.example.com:8443 --require-pq",
        ] {
            assert!(unit.lines().any(|l| l == line), "{line}\n{unit}");
        }
        assert!(matches!(
            daemon_command(&unit),
            Command::Agent {
                action: None,
                require_pq: true,
                accept_weak_custody: false,
                ..
            }
        ));
    }

    #[test]
    fn refuses_characters_systemd_interprets() {
        let valid = [
            ("--state-dir", "/var/lib/layr0"),
            ("--binary", "/usr/local/bin/layr0"),
            ("--user", "layr0"),
            ("--relay-url", "https://relay.layr0.dev"),
        ];
        let hostile = [
            "\nExecStart=/bin/sh",
            "\n",
            "\r",
            "\0",
            "\t",
            "\x1b",
            "\x7f",
            "\u{85}",
            "\u{2028}",
            "%",
            "%h",
            "%%",
            "$HOME",
            "${HOME}",
            "\"",
            "'",
            "\\",
            " ",
            ";",
            "#",
            "é",
        ];
        for (flag, value) in valid {
            assert!(render(&[flag, value]).is_ok(), "{flag} {value}");
            for bad in hostile {
                for injected in [
                    format!("{value}{bad}"),
                    format!("{bad}{value}"),
                    format!(
                        "{}{bad}{}",
                        &value[..6.min(value.len() - 1)],
                        &value[6.min(value.len() - 1)..]
                    ),
                ] {
                    let err = render(&[&format!("{flag}={injected}")])
                        .expect_err(&format!("{flag} accepted {injected:?}"));
                    assert!(!err.contains(['\n', '\r', '\0', '\x1b']), "{err:?}");
                }
            }
        }
    }

    #[test]
    fn refuses_values_that_cannot_work_or_weaken_the_unit() {
        for bad in [
            "",
            "/",
            "//",
            "var/lib/layr0",
            "-/var/lib/layr0",
            "/var//lib",
            "/var/./lib",
            "/var/lib/../../etc",
            "/home/bot/.config/layr0",
            "/home",
            "/root/layr0",
            "/run/layr0",
            "/tmp/layr0",
            "/var/tmp/layr0",
        ] {
            assert!(render(&[&format!("--state-dir={bad}")]).is_err(), "{bad}");
            assert!(render(&[&format!("--binary={bad}")]).is_err(), "{bad}");
        }
        for bad in [
            "",
            "root",
            "1001",
            "-layr0",
            "Layr0",
            "a:b",
            &"a".repeat(32),
        ] {
            assert!(render(&[&format!("--user={bad}")]).is_err(), "{bad}");
        }
        for bad in [
            "",
            "relay.layr0.dev",
            "http://relay.layr0.dev",
            "http://127.0.0.1:8787",
            "ftp://relay.layr0.dev",
            "https://relay.layr0.dev/path",
            "https://u@relay.layr0.dev",
        ] {
            assert!(render(&[&format!("--relay-url={bad}")]).is_err(), "{bad}");
        }
        assert!(render(&["--state-dir=/homes/layr0"]).is_ok());
    }

    #[test]
    fn daemon_flags_before_the_subcommand_are_refused() {
        let argv = ["layr0", "agent", "--state-dir", "/srv/x", "print-systemd"];
        assert!(Cli::try_parse_from(argv).is_err());
    }
}
