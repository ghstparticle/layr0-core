//! `layr0 upgrade`: replace this binary with a published release.
//!
//! Follows `.github/workflows/release-layr0.yml`: tag `layr0-v<version>`, one
//! `layr0-<version>-<target>.tar.gz` per target, and `<archive>.sha256` beside it. The archive is
//! read only after its SHA-256 matches, only the `layr0` file is taken out of it, and the new
//! binary is renamed over the old one, so a failure at any point leaves the old one in place.
//!
//! The checksum comes from the same release as the archive. It catches a damaged or swapped
//! download, not a release published by someone who controls the repository.
//!
//! Modelled on `tincan upgrade` in Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::error::Error;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::time::Duration;

use flate2::read::GzDecoder;
use reqwest::{redirect, Client, StatusCode, Url};
use semver::Version;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;

use crate::agent::ops::AgentOp;
use crate::agent::socket::AgentClient;
use crate::cli::UpgradeArgs;
use crate::messaging::print_line;

const TAG_PREFIX: &str = "layr0-v";
const BINARY: &str = "layr0";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest silence during a transfer; a slow download that keeps moving is fine.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const DAEMON_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REDIRECTS: usize = 5;
/// Pages of 100 releases searched for a `layr0` one; the repository also releases other crates.
const MAX_RELEASE_PAGES: usize = 10;

const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 4 * 1024;
/// Several times the size of a current release (14 MiB packed, 36 MiB unpacked).
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

type UpgradeResult<T> = Result<T, Box<dyn Error>>;

pub async fn run_upgrade(args: UpgradeArgs) -> UpgradeResult<i32> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let target = release_target(std::env::consts::OS, std::env::consts::ARCH)?;
    let source = Source::new(&args.repo, args.releases_base_url.as_deref())?;

    let release = match &args.version {
        Some(version) => source.pinned(&parse_version(version)?).await?,
        None => source.latest().await?,
    };
    // Only an explicit --version goes back to an older release.
    let wanted = match args.version {
        Some(_) => release.version != current,
        None => release.version > current,
    };
    let mut report = json!({
        "current_version": current.to_string(),
        "release_version": release.version.to_string(),
        "update_available": wanted,
        "upgraded": false,
    });
    if !wanted {
        return finish(
            args.json,
            &report,
            &format!("layr0 {current} is up to date"),
        );
    }

    // Resolved for --check too, so it never promises a release this machine cannot install.
    let archive_name = format!("layr0-{}-{target}.tar.gz", release.version);
    let archive_url = source.asset_url(&release, &archive_name)?;
    let checksum_url = source.asset_url(&release, &format!("{archive_name}.sha256"))?;
    report["asset"] = json!(archive_name);
    if args.check {
        let text = format!(
            "layr0 {} is available (this is {current}). Install it with `layr0 upgrade`",
            release.version
        );
        return finish(args.json, &report, &text);
    }

    let exe = std::env::current_exe()?.canonicalize()?;
    if exe.components().any(|c| c.as_os_str() == "Cellar") {
        return Err("Homebrew manages this binary; use `brew upgrade layr0`".into());
    }
    let dir = exe.parent().ok_or("this binary has no parent directory")?;
    // Created before the download, so that a missing permission shows up at once.
    let mut new_binary = NamedTempFile::new_in(dir)
        .map_err(|e| format!("cannot write to {}: {e}", dir.display()))?;

    if !args.json {
        eprintln!("downloading {archive_name}");
    }
    let checksum = source.fetch(checksum_url, MAX_CHECKSUM_BYTES).await?;
    let expected = parse_checksum(&checksum, &archive_name)?;
    let archive = source.fetch(archive_url, MAX_ARCHIVE_BYTES).await?;
    verify_digest(&archive, &expected)?;
    unpack_binary(&archive, new_binary.as_file_mut(), MAX_BINARY_BYTES)?;
    install(new_binary, &exe)?;

    let restart = daemon_is_running().await;
    report["upgraded"] = json!(true);
    report["path"] = json!(exe.display().to_string());
    report["sha256"] = json!(hex::encode(expected));
    report["restart_agent"] = json!(restart);
    let mut text = format!(
        "upgraded {} from {current} to {}",
        exe.display(),
        release.version
    );
    if restart {
        text.push_str(
            "\n`layr0 agent` is still running the old version. Restart it, and any MCP client \
             that uses `layr0 mcp`",
        );
    }
    finish(args.json, &report, &text)
}

fn finish(as_json: bool, report: &serde_json::Value, text: &str) -> UpgradeResult<i32> {
    if as_json {
        print_line(&report.to_string())?;
    } else {
        print_line(text)?;
    }
    Ok(0)
}

/// The target name the release workflow gives this platform's archive.
fn release_target(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "x86_64" | "aarch64") => Ok("universal-apple-darwin"),
        _ => Err(format!("no layr0 release is built for {os}-{arch}")),
    }
}

/// Accepts what `install.sh --version` accepts: `0.2.0`, `v0.2.0`, or `layr0-v0.2.0`.
fn parse_version(raw: &str) -> Result<Version, String> {
    let bare = raw.strip_prefix(TAG_PREFIX).unwrap_or(raw);
    let bare = bare.strip_prefix('v').unwrap_or(bare);
    Version::parse(bare).map_err(|e| format!("invalid version '{raw}': {e}"))
}

#[derive(Deserialize)]
struct ApiRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ApiAsset>,
}

#[derive(Deserialize)]
struct ApiAsset {
    name: String,
    browser_download_url: String,
}

struct Release {
    version: Version,
    assets: Vec<ApiAsset>,
}

impl Release {
    /// `None` for drafts and for releases of other crates in the repository.
    fn from_api(release: ApiRelease) -> Option<Self> {
        let version = Version::parse(release.tag_name.strip_prefix(TAG_PREFIX)?).ok()?;
        (!release.draft).then_some(Self {
            version,
            assets: release.assets,
        })
    }
}

/// Where releases are listed and where their files may come from.
struct Source {
    http: Client,
    releases_url: String,
    /// Every asset URL has to start with this.
    asset_prefix: String,
}

impl Source {
    fn new(repo: &str, base_url: Option<&str>) -> UpgradeResult<Self> {
        let (releases_url, asset_prefix) = match base_url {
            None => {
                if !is_repo_name(repo) {
                    return Err(format!("invalid --repo '{repo}', expected owner/name").into());
                }
                (
                    format!("https://api.github.com/repos/{repo}/releases"),
                    format!("https://github.com/{repo}/releases/download/"),
                )
            }
            Some(raw) => {
                let url = Url::parse(raw)?;
                if !is_allowed(&url, true) {
                    return Err(
                        "--releases-base-url must use https:// and hold no credentials \
                                (http:// only on loopback)"
                            .into(),
                    );
                }
                let origin = url.origin().ascii_serialization();
                (raw.trim_end_matches('/').to_string(), format!("{origin}/"))
            }
        };
        let allow_loopback = releases_url.starts_with("http://");
        let http = Client::builder()
            .user_agent(concat!("layr0/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            // GitHub serves release files through a redirect to its storage host.
            .redirect(redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if is_allowed(attempt.url(), allow_loopback) {
                    attempt.follow()
                } else {
                    attempt.error("redirected to a URL that is not https://")
                }
            }))
            .build()?;
        Ok(Self {
            http,
            releases_url,
            asset_prefix,
        })
    }

    async fn pinned(&self, version: &Version) -> UpgradeResult<Release> {
        let url = format!("{}/tags/{TAG_PREFIX}{version}", self.releases_url);
        let body = self.fetch(Url::parse(&url)?, MAX_METADATA_BYTES).await?;
        Release::from_api(parse_api(&body)?)
            .filter(|release| release.version == *version)
            .ok_or_else(|| format!("no published release {TAG_PREFIX}{version}").into())
    }

    /// The highest stable version on the first page that lists any.
    async fn latest(&self) -> UpgradeResult<Release> {
        for page in 1..=MAX_RELEASE_PAGES {
            let url = format!("{}?per_page=100&page={page}", self.releases_url);
            let body = self.fetch(Url::parse(&url)?, MAX_METADATA_BYTES).await?;
            let listed: Vec<ApiRelease> = parse_api(&body)?;
            if listed.is_empty() {
                break;
            }
            let latest = listed
                .into_iter()
                .filter(|release| !release.prerelease)
                .filter_map(Release::from_api)
                .filter(|release| release.version.pre.is_empty())
                .max_by(|a, b| a.version.cmp(&b.version));
            if let Some(latest) = latest {
                return Ok(latest);
            }
        }
        Err(format!("no stable {TAG_PREFIX}* release found").into())
    }

    fn asset_url(&self, release: &Release, name: &str) -> UpgradeResult<Url> {
        let version = &release.version;
        let mut named = release.assets.iter().filter(|asset| asset.name == name);
        let (Some(asset), None) = (named.next(), named.next()) else {
            return Err(format!("release {TAG_PREFIX}{version} has no single asset {name}").into());
        };
        // Compared after parsing, which resolves any `..` in the path.
        let url = Url::parse(&asset.browser_download_url)?;
        if !url.as_str().starts_with(&self.asset_prefix) {
            return Err(format!("asset {name} is not hosted under {}", self.asset_prefix).into());
        }
        Ok(url)
    }

    async fn fetch(&self, url: Url, max_bytes: usize) -> UpgradeResult<Vec<u8>> {
        let shown = url.to_string();
        let mut resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("{shown}: {}", root_cause(&e)))?;
        match resp.status() {
            StatusCode::OK => {}
            status @ (StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS) => {
                return Err(format!(
                    "{shown} returned HTTP {status}. GitHub limits anonymous requests by IP \
                     address; try again later"
                )
                .into());
            }
            status => return Err(format!("{shown} returned HTTP {status}").into()),
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if chunk.len() > max_bytes - body.len() {
                return Err(format!("{shown} is larger than {max_bytes} bytes").into());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

fn parse_api<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body)
        .map_err(|e| format!("unexpected answer from the releases API: {e}"))
}

/// reqwest's own message for a refused redirect does not say why.
fn root_cause(error: &reqwest::Error) -> String {
    let mut cause: &dyn Error = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

fn is_repo_name(repo: &str) -> bool {
    let is_part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    repo.split_once('/')
        .is_some_and(|(owner, name)| is_part(owner) && is_part(name))
}

fn is_allowed(url: &Url, allow_loopback_http: bool) -> bool {
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    url.username().is_empty()
        && url.password().is_none()
        && match url.scheme() {
            "https" => true,
            "http" => allow_loopback_http && loopback,
            _ => false,
        }
}

/// Parse one `sha256sum` line. The file name in it, if any, must be the archive's.
fn parse_checksum(file: &[u8], archive_name: &str) -> Result<[u8; 32], String> {
    let malformed = || format!("{archive_name}.sha256 is malformed");
    let text = std::str::from_utf8(file).map_err(|_| malformed())?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(malformed());
    };
    let mut fields = line.split_whitespace();
    let mut digest = [0u8; 32];
    hex::decode_to_slice(fields.next().unwrap_or_default(), &mut digest)
        .map_err(|_| malformed())?;
    if let Some(name) = fields.next() {
        let name = name.trim_start_matches('*');
        if name.strip_prefix("./").unwrap_or(name) != archive_name || fields.next().is_some() {
            return Err(format!("{archive_name}.sha256 is for another file"));
        }
    }
    Ok(digest)
}

fn verify_digest(archive: &[u8], expected: &[u8; 32]) -> Result<(), String> {
    let actual = Sha256::digest(archive);
    if bool::from(actual.as_slice().ct_eq(expected)) {
        return Ok(());
    }
    Err(format!(
        "SHA-256 mismatch: expected {}, got {}. Nothing was installed",
        hex::encode(expected),
        hex::encode(actual)
    ))
}

/// Copy the `layr0` file out of a release archive. An archive that also holds anything the
/// release workflow never produces, such as a link or a path with a directory, is refused whole.
fn unpack_binary(archive: &[u8], out: &mut impl Write, max_bytes: u64) -> Result<(), String> {
    let unreadable = |e: std::io::Error| format!("cannot read the release archive: {e}");
    // Bounds the whole unpacked stream, so skipped entries cannot expand without limit either.
    let unpacked = GzDecoder::new(archive).take(max_bytes);
    let mut tar = tar::Archive::new(unpacked);
    let mut found = false;
    for entry in tar.entries().map_err(unreadable)? {
        let mut entry = entry.map_err(unreadable)?;
        let path = entry.path().map_err(unreadable)?.into_owned();
        let mut parts = path.components();
        let (Some(Component::Normal(name)), None) = (parts.next(), parts.next()) else {
            return Err(refused(&path, "is not a plain file name"));
        };
        if !entry.header().entry_type().is_file() {
            return Err(refused(&path, "is not a regular file"));
        }
        if name != OsStr::new(BINARY) {
            continue;
        }
        if found {
            return Err(refused(&path, "appears twice"));
        }
        let size = entry.size();
        if size == 0 || size > max_bytes {
            return Err(refused(&path, "has an implausible size"));
        }
        let copied = std::io::copy(&mut entry, out).map_err(unreadable)?;
        if copied != size {
            return Err(refused(&path, "is cut short"));
        }
        found = true;
    }
    if found {
        Ok(())
    } else {
        Err("the release archive holds no layr0 binary".to_string())
    }
}

fn refused(path: &Path, reason: &str) -> String {
    format!("release archive refused: entry {path:?} {reason}")
}

/// Rename the finished file over `exe`. A process that runs the old binary keeps it.
fn install(new_binary: NamedTempFile, exe: &Path) -> UpgradeResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(0o755);
        new_binary.as_file().set_permissions(mode)?;
    }
    new_binary.as_file().sync_all()?;
    new_binary
        .persist(exe)
        .map_err(|e| format!("cannot replace {}: {}", exe.display(), e.error))?;
    Ok(())
}

/// Any answer counts, also a refusal: some daemon is there and runs the old binary.
async fn daemon_is_running() -> bool {
    let Ok(socket) = AgentClient::resolve_socket_path(None, None) else {
        return false;
    };
    let client = AgentClient::new(socket);
    let answer = tokio::time::timeout(DAEMON_TIMEOUT, client.call(&AgentOp::Status)).await;
    matches!(answer, Ok(Ok(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use tar::{EntryType, Header};

    /// Writes the path bytes directly, since `tar::Builder` refuses unsafe paths.
    fn archive(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (path, kind, data) in entries {
            let mut header = Header::new_gnu();
            header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_entry_type(*kind);
            header.set_mode(0o755);
            header.set_size(data.len() as u64);
            if !kind.is_file() {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn unpack(archive: &[u8], max_bytes: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        unpack_binary(archive, &mut out, max_bytes).map(|()| out)
    }

    const FILE: EntryType = EntryType::Regular;

    #[test]
    fn unpacks_only_the_binary() {
        let release = archive(&[
            ("LICENSE-MIT", FILE, b"text"),
            ("layr0", FILE, b"new binary"),
            ("NOTICE", FILE, b"text"),
        ]);
        assert_eq!(unpack(&release, 1 << 20).unwrap(), b"new binary");
    }

    #[test]
    fn refuses_archives_the_release_workflow_never_makes() {
        let ok = ("layr0", FILE, b"x".as_slice());
        for (bad, reason) in [
            (("../layr0", FILE, b"x".as_slice()), "plain file name"),
            (("/layr0", FILE, b"x"), "plain file name"),
            (("bin/layr0", FILE, b"x"), "plain file name"),
            (("layr0", EntryType::Symlink, b""), "regular file"),
            (("other", EntryType::Symlink, b""), "regular file"),
            (("layr0", EntryType::Link, b""), "regular file"),
            (("dir", EntryType::Directory, b""), "regular file"),
            (("layr0", FILE, b"y"), "twice"),
        ] {
            let err = unpack(&archive(&[ok, bad]), 1 << 20).unwrap_err();
            assert!(err.contains(reason), "{bad:?}: {err}");
        }
        assert!(unpack(&archive(&[("layr0", FILE, b"")]), 1 << 20).is_err());
        assert!(unpack(&archive(&[("NOTICE", FILE, b"x")]), 1 << 20).is_err());
        assert!(unpack(b"not gzip", 1 << 20).is_err());
    }

    #[test]
    fn unpacking_is_bounded() {
        let zeros = vec![0u8; 1 << 20];
        let too_big = archive(&[("layr0", FILE, &zeros)]);
        assert!(too_big.len() < 1 << 14);
        assert!(unpack(&too_big, 1 << 16).unwrap_err().contains("size"));
        let padded = archive(&[("NOTICE", FILE, &zeros), ("layr0", FILE, b"x")]);
        assert!(unpack(&padded, 1 << 16).is_err());
    }

    #[test]
    fn checksum_file_must_be_one_line_for_this_archive() {
        let hex = "ab".repeat(32);
        for good in [
            hex.clone(),
            format!("{hex}  a.tar.gz\n"),
            format!("{hex} *a.tar.gz\n"),
            format!("{hex}  ./a.tar.gz\n"),
        ] {
            assert_eq!(
                parse_checksum(good.as_bytes(), "a.tar.gz"),
                Ok([0xab; 32]),
                "{good}"
            );
        }
        for bad in [
            String::new(),
            hex[2..].to_string(),
            format!("{hex}ab"),
            format!("{hex}  b.tar.gz"),
            format!("{hex}  a.tar.gz b.tar.gz"),
            format!("{hex}  a.tar.gz\n{hex}  b.tar.gz\n"),
            "<html>".to_string(),
        ] {
            assert!(parse_checksum(bad.as_bytes(), "a.tar.gz").is_err(), "{bad}");
        }
    }

    #[test]
    fn target_names_match_the_release_workflow() {
        let workflow = include_str!("../../.github/workflows/release-layr0.yml");
        for (os, arch) in [
            ("linux", "x86_64"),
            ("linux", "aarch64"),
            ("macos", "aarch64"),
        ] {
            assert!(workflow.contains(release_target(os, arch).unwrap()));
        }
        assert!(release_target("windows", "x86_64").is_err());
        assert!(release_target("linux", "riscv64").is_err());
    }

    #[test]
    fn only_https_github_or_an_explicit_mirror_is_used() {
        layr0_sdk::install_pq_tls_provider();
        for bad in [
            "http://example.com/releases",
            "http://localhost/releases",
            "http://127.0.0.1.example.com/",
            "https://user:pass@example.com/",
            "file:///tmp/releases",
        ] {
            assert!(Source::new("a/b", Some(bad)).is_err(), "{bad}");
        }
        for bad in ["a", "a/b/c", "../b", "a/..", "a/b?x", "/b"] {
            assert!(Source::new(bad, None).is_err(), "{bad}");
        }

        let source = Source::new("a/b", None).unwrap();
        let asset = |url: &str| Release {
            version: Version::new(1, 0, 0),
            assets: vec![ApiAsset {
                name: "f".into(),
                browser_download_url: url.into(),
            }],
        };
        let good = "https://github.com/a/b/releases/download/layr0-v1.0.0/f";
        assert!(source.asset_url(&asset(good), "f").is_ok());
        assert!(source.asset_url(&asset(good), "g").is_err());
        for bad in [
            "http://github.com/a/b/releases/download/layr0-v1.0.0/f",
            "https://github.com/a/evil/releases/download/layr0-v1.0.0/f",
            "https://github.com/a/b/releases/download/../../../evil/f",
            "https://example.com/f",
        ] {
            assert!(source.asset_url(&asset(bad), "f").is_err(), "{bad}");
        }
    }

    #[test]
    fn versions_are_read_like_the_installer_reads_them() {
        for raw in ["1.2.3", "v1.2.3", "layr0-v1.2.3"] {
            assert_eq!(parse_version(raw).unwrap(), Version::new(1, 2, 3));
        }
        for raw in ["", "latest", "1.2", "../1.2.3", "1.2.3/x"] {
            assert!(parse_version(raw).is_err(), "{raw}");
        }
    }
}
