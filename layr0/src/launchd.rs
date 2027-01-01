//! `layr0 agent print-launchd`: render a macOS `launchd` LaunchAgent XML `.plist`
//! for the custody daemon.
//!
//! All interpolated values are validated against control characters and path traversal,
//! and strictly XML-escaped before emission so no argument can inject XML elements or
//! corrupt the property list. Runs cleanly on every platform so cross-platform CI can
//! test generation and escaping, with live `plutil -lint` verification on macOS.

use std::error::Error;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::agent::relay_http::normalize_relay_origin;
use crate::cli::PrintLaunchdArgs;
use crate::messaging::print_line;

const DEFAULT_BINARY_FALLBACK: &str = "/usr/local/bin/layr0";
const DEFAULT_LAUNCHD_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const THROTTLE_INTERVAL_SECS: u32 = 5;

pub fn run_print_launchd(args: &PrintLaunchdArgs) -> Result<i32, Box<dyn Error>> {
    print_line(render_plist(args)?.trim_end())?;
    Ok(0)
}

pub fn render_plist(args: &PrintLaunchdArgs) -> Result<String, String> {
    let label = checked_label(&args.label)?;
    let binary_buf = match &args.binary {
        Some(p) => p.clone(),
        None => default_binary_path(),
    };
    let binary = checked_path("--binary", &binary_buf)?;
    let state_dir = match &args.state_dir {
        Some(p) => Some(checked_path("--state-dir", p)?),
        None => None,
    };
    let relay_url = checked_relay_url(&args.relay_url)?;
    let log_dir_buf = match &args.log_dir {
        Some(p) => p.clone(),
        None => default_log_dir()?,
    };
    let log_dir = checked_path("--log-dir", &log_dir_buf)?;

    let stdout_log = format!("{log_dir}/{label}.out.log");
    let stderr_log = format!("{log_dir}/{label}.err.log");

    let mut program_args = vec![
        binary.to_string(),
        "agent".to_string(),
        "--non-interactive".to_string(),
    ];
    if let Some(dir) = state_dir {
        program_args.push("--state-dir".to_string());
        program_args.push(dir.to_string());
    }
    program_args.push("--relay-url".to_string());
    program_args.push(relay_url);
    if args.require_pq {
        program_args.push("--require-pq".to_string());
    }

    let args_xml = program_args
        .iter()
        .map(|arg| format!("        <string>{}</string>", xml_escape(arg)))
        .collect::<Vec<_>>()
        .join("\n");

    let escaped_label = xml_escape(label);
    let escaped_stdout = xml_escape(&stdout_log);
    let escaped_stderr = xml_escape(&stderr_log);
    let escaped_path = xml_escape(DEFAULT_LAUNCHD_PATH);

    // Note: XML 1.0 forbids `--` inside `<!-- ... -->` comments. `checked_label`
    // rejects `--`, and the usage lines below intentionally avoid double-hyphen flags.
    Ok(format!(
        "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<!--
  layr0 custody daemon LaunchAgent for macOS.
  Install:
    mkdir -p ~/Library/LaunchAgents ~/Library/Logs/layr0
    layr0 agent print-launchd > ~/Library/LaunchAgents/{label}.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{label}.plist
  Unload:
    launchctl bootout gui/$(id -u)/{label}
  First-time Keychain access: if startup fails waiting for Keychain approval,
  run `layr0 agent` once interactively on the desktop and click Always Allow.
-->
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>{escaped_label}</string>

    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>ThrottleInterval</key>
    <integer>{THROTTLE_INTERVAL_SECS}</integer>

    <key>ProcessType</key>
    <string>Background</string>

    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>{escaped_path}</string>
    </dict>

    <key>StandardOutPath</key>
    <string>{escaped_stdout}</string>

    <key>StandardErrorPath</key>
    <string>{escaped_stderr}</string>
</dict>
</plist>
"
    ))
}

fn default_binary_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .filter(|p| checked_path("--binary", p).is_ok())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BINARY_FALLBACK))
}

fn default_log_dir() -> Result<PathBuf, String> {
    default_log_dir_from(std::env::var_os("HOME"))
}

fn default_log_dir_from(home: Option<OsString>) -> Result<PathBuf, String> {
    let Some(home) = home.filter(|h| !h.is_empty()) else {
        return Err(
            "--log-dir is required when HOME is unset (refusing to place daemon logs in world-writable /tmp)"
                .to_string(),
        );
    };
    let path = PathBuf::from(home).join("Library/Logs/layr0");
    checked_path("--log-dir", &path)?;
    Ok(path)
}

/// Strictly escape all five XML 1.0 predefined entities so interpolated text can
/// never break out of `<string>...</string>` or inject plist markup.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn checked_label(label: &str) -> Result<&str, String> {
    let valid_chars = !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let valid_edges = label
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && label
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    if !valid_chars || !valid_edges || label.contains("..") || label.contains("--") {
        return Err(format!(
            "--label {label:?} must be a reverse-DNS identifier of 1..=128 ASCII letters, digits, '.', '_' or '-', starting and ending with a letter or digit, with no '..' or '--'"
        ));
    }
    Ok(label)
}

fn checked_path<'a>(flag: &str, path: &'a Path) -> Result<&'a str, String> {
    let shown = path.display().to_string();
    let err = |why: &str| Err(format!("{flag} {shown:?} {why}"));
    let Some(text) = path.to_str().map(|t| t.trim_end_matches('/')) else {
        return err("is not valid UTF-8");
    };
    if text.is_empty() {
        return err("must be a non-root absolute path");
    }
    if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{FFFE}' | '\u{FFFF}'
            )
    }) {
        return err("must not contain control, line-break, or XML 1.0 non-character code points");
    }
    let Some(relative) = text.strip_prefix('/') else {
        return err("must be an absolute path starting with /");
    };
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return err("must not contain empty, '.' or '..' path components");
    }
    Ok(text)
}

fn checked_relay_url(raw: &str) -> Result<String, String> {
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
    {
        return Err(format!(
            "--relay-url {raw:?} contains a character that is not allowed in a plist"
        ));
    }
    let origin = normalize_relay_origin(raw)?;
    if !origin.starts_with("https://") {
        return Err(format!("--relay-url {raw:?} must use https"));
    }
    Ok(origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::Parser;

    use crate::cli::{AgentSubcommand, Cli, Command};

    fn render(extra: &[&str]) -> Result<String, String> {
        let argv = ["layr0", "agent", "print-launchd"].iter().chain(extra);
        match Cli::try_parse_from(argv)
            .map_err(|e| e.kind().to_string())?
            .command
        {
            Command::Agent {
                action: Some(AgentSubcommand::PrintLaunchd(args)),
                ..
            } => render_plist(&args),
            other => panic!("parsed as {other:?}"),
        }
    }

    fn xml_unescape(s: &str) -> String {
        s.replace("&apos;", "'")
            .replace("&quot;", "\"")
            .replace("&gt;", ">")
            .replace("&lt;", "<")
            .replace("&amp;", "&")
    }

    /// Extract `<array>` string entries under `<key>ProgramArguments</key>` and
    /// parse them through the real `Cli` parser.
    fn extract_program_arguments(plist: &str) -> Vec<String> {
        let (_, tail) = plist
            .split_once("<key>ProgramArguments</key>")
            .expect("missing ProgramArguments");
        let (_, after_open) = tail.split_once("<array>").expect("missing <array>");
        let (inside, _) = after_open.split_once("</array>").expect("missing </array>");
        inside
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                let inner = trimmed
                    .strip_prefix("<string>")?
                    .strip_suffix("</string>")?;
                Some(xml_unescape(inner))
            })
            .collect()
    }

    #[test]
    fn renders_valid_default_plist_and_parses_program_arguments() {
        let plist = render(&[
            "--binary=/usr/local/bin/layr0",
            "--log-dir=/Users/bot/Library/Logs/layr0",
        ])
        .unwrap();
        assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(plist.contains("<!DOCTYPE plist PUBLIC"));
        assert!(plist.contains("<string>dev.layr0.agent</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>ThrottleInterval</key>\n    <integer>5</integer>"));
        assert!(plist.contains("<key>ProcessType</key>\n    <string>Background</string>"));
        assert!(plist
            .contains("<string>/Users/bot/Library/Logs/layr0/dev.layr0.agent.out.log</string>"));
        assert!(plist
            .contains("<string>/Users/bot/Library/Logs/layr0/dev.layr0.agent.err.log</string>"));
        assert!(plist.contains("launchctl bootstrap gui/$(id -u)"));

        let args = extract_program_arguments(&plist);
        assert_eq!(
            args,
            vec![
                "/usr/local/bin/layr0",
                "agent",
                "--non-interactive",
                "--relay-url",
                "https://relay.layr0.dev",
            ]
        );
        assert!(matches!(
            Cli::try_parse_from(&args)
                .expect("ProgramArguments must parse")
                .command,
            Command::Agent {
                action: None,
                non_interactive: true,
                require_pq: false,
                state_dir: None,
                ..
            }
        ));
    }

    #[test]
    fn renders_custom_label_state_dir_log_dir_and_require_pq() {
        let plist = render(&[
            "--label=com.example.layr0_work",
            "--binary=/opt/layr0/bin/layr0",
            "--state-dir=/Users/bot/.config/layr0-work/",
            "--relay-url=https://Relay.Example.com:8443/",
            "--log-dir=/Users/bot/Library/Logs/layr0-work/",
            "--require-pq",
        ])
        .unwrap();

        assert!(plist.contains("<string>com.example.layr0_work</string>"));
        assert!(plist.contains(
            "<string>/Users/bot/Library/Logs/layr0-work/com.example.layr0_work.out.log</string>"
        ));
        assert!(plist.contains(
            "<string>/Users/bot/Library/Logs/layr0-work/com.example.layr0_work.err.log</string>"
        ));

        let args = extract_program_arguments(&plist);
        assert_eq!(
            args,
            vec![
                "/opt/layr0/bin/layr0",
                "agent",
                "--non-interactive",
                "--state-dir",
                "/Users/bot/.config/layr0-work",
                "--relay-url",
                "https://relay.example.com:8443",
                "--require-pq",
            ]
        );
        assert!(matches!(
            Cli::try_parse_from(&args)
                .expect("ProgramArguments must parse")
                .command,
            Command::Agent {
                action: None,
                non_interactive: true,
                require_pq: true,
                state_dir: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn xml_escapes_special_characters_in_paths() {
        let state = "/Users/Jane's <Mac> & \"Lab\"/state";
        let binary = "/Applications/Layr0 & Co's <App> \"v1\"/layr0";
        let logs = "/Users/Jane's <Mac> & \"Lab\"/Logs";
        let plist = render(&[
            &format!("--state-dir={state}"),
            &format!("--binary={binary}"),
            &format!("--log-dir={logs}"),
        ])
        .unwrap();

        // Escaped forms must appear; raw unescaped injection strings must never appear.
        assert!(plist.contains(
            "<string>/Users/Jane&apos;s &lt;Mac&gt; &amp; &quot;Lab&quot;/state</string>"
        ));
        assert!(plist.contains(
            "<string>/Applications/Layr0 &amp; Co&apos;s &lt;App&gt; &quot;v1&quot;/layr0</string>"
        ));
        assert!(plist.contains(
            "<string>/Users/Jane&apos;s &lt;Mac&gt; &amp; &quot;Lab&quot;/Logs/dev.layr0.agent.out.log</string>"
        ));
        assert!(!plist.contains("<Mac>"));
        assert!(!plist.contains("<App>"));
        assert!(!plist.contains(" & "));

        // Round-trip via XML unescape recovers exact paths.
        let args = extract_program_arguments(&plist);
        assert_eq!(args[0], binary);
        assert_eq!(args[4], state);
    }

    #[test]
    fn refuses_invalid_labels_paths_and_relay_urls() {
        for bad_label in [
            "",
            ".dev.layr0",
            "dev.layr0.",
            "dev..layr0",
            "dev--layr0",
            "dev/layr0",
            "dev layr0",
            "dev<layr0>",
            "dev&layr0",
            &"a".repeat(129),
        ] {
            assert!(
                render(&[&format!("--label={bad_label}")]).is_err(),
                "accepted invalid label {bad_label:?}"
            );
        }

        for bad_path in [
            "",
            "/",
            "//",
            "relative/path",
            "/Users/bot/../etc",
            "/Users/bot/./state",
            "/Users/bot//state",
            "/Users/bot\n<key>Evil</key>",
            "/Users/bot\r/state",
            "/Users/bot\0/state",
            "/Users/bot\t/state",
            "/Users/bot\u{FFFE}/state",
            "/Users/bot\u{FFFF}/state",
        ] {
            assert!(
                render(&[&format!("--state-dir={bad_path}")]).is_err(),
                "accepted invalid --state-dir {bad_path:?}"
            );
            assert!(
                render(&[&format!("--binary={bad_path}")]).is_err(),
                "accepted invalid --binary {bad_path:?}"
            );
            assert!(
                render(&[&format!("--log-dir={bad_path}")]).is_err(),
                "accepted invalid --log-dir {bad_path:?}"
            );
        }

        for bad_relay in [
            "",
            "http://relay.layr0.dev",
            "http://127.0.0.1:8787",
            "ftp://relay.layr0.dev",
            "https://relay.layr0.dev/path",
            "https://relay.layr0.dev\n<key>Evil</key>",
        ] {
            assert!(
                render(&[&format!("--relay-url={bad_relay}")]).is_err(),
                "accepted invalid --relay-url {bad_relay:?}"
            );
        }
    }

    #[test]
    fn unset_home_refuses_tmp_fallback_and_requires_log_dir() {
        for missing in [None, Some(OsString::new())] {
            let err = default_log_dir_from(missing).expect_err("unset HOME must fail closed");
            assert!(err.contains("--log-dir") && err.contains("HOME"), "{err}");
        }
        let ok = default_log_dir_from(Some(OsString::from("/Users/example"))).unwrap();
        assert_eq!(ok, PathBuf::from("/Users/example/Library/Logs/layr0"));
    }

    #[test]
    fn daemon_flags_before_print_launchd_are_refused() {
        let argv = ["layr0", "agent", "--state-dir", "/srv/x", "print-launchd"];
        assert!(Cli::try_parse_from(argv).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plutil_lint_accepts_default_and_special_char_plists() {
        use std::io::Write;
        use std::process::{Command as ProcessCommand, Stdio};

        let cases = [
            render(&[
                "--binary=/usr/local/bin/layr0",
                "--log-dir=/Users/bot/Library/Logs/layr0",
            ])
            .unwrap(),
            render(&[
                "--label=dev.layr0.agent_custom",
                "--state-dir=/Users/Jane's <Mac> & \"Lab\"/state",
                "--binary=/Applications/Layr0 & Co's <App> \"v1\"/layr0",
                "--log-dir=/Users/Jane's <Mac> & \"Lab\"/Logs",
                "--require-pq",
            ])
            .unwrap(),
        ];

        for plist in cases {
            let mut child = ProcessCommand::new("plutil")
                .args(["-lint", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn plutil -lint -");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(plist.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "plutil -lint rejected plist:\nstdout: {}\nstderr: {}\nplist:\n{plist}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
