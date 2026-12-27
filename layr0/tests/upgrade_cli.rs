//! `layr0 upgrade` on a copy of the real binary, against a loopback releases server.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::process::Command;

const NEW_BINARY: &[u8] = b"#!/bin/sh\necho new layr0\n";

/// Path to status and body. A redirect's body is its target.
type Routes = Arc<Mutex<HashMap<String, (u16, Vec<u8>)>>>;

struct Fixture {
    base: String,
    routes: Routes,
    dir: TempDir,
    exe: PathBuf,
    original: Vec<u8>,
}

fn target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", _) => "aarch64-unknown-linux-musl",
        _ => "universal-apple-darwin",
    }
}

fn archive_name(version: &str) -> String {
    format!("layr0-{version}-{}.tar.gz", target())
}

/// A release archive holding one file, whose path may be unsafe.
fn archive(path: &str, data: &[u8]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(data.len() as u64);
    header.set_cksum();
    builder.append(&header, data).unwrap();
    builder.into_inner().unwrap().finish().unwrap()
}

async fn serve(State(routes): State<Routes>, uri: Uri) -> Response {
    let found = routes.lock().get(uri.path()).cloned();
    let (status, body) = found.unwrap_or((404, Vec::new()));
    let status = StatusCode::from_u16(status).unwrap();
    if status.is_redirection() {
        let target = String::from_utf8(body).unwrap();
        return (status, [(header::LOCATION, target)]).into_response();
    }
    (status, body).into_response()
}

impl Fixture {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes = Routes::default();
        let app = Router::new().fallback(serve).with_state(routes.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let dir = TempDir::new().unwrap();
        let exe = dir.path().join("bin/layr0");
        std::fs::create_dir(exe.parent().unwrap()).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_layr0"), &exe).unwrap();
        let original = std::fs::read(&exe).unwrap();
        Self {
            base,
            routes,
            dir,
            exe,
            original,
        }
    }

    fn serve(&self, path: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.routes
            .lock()
            .insert(path.to_string(), (status, body.into()));
    }

    /// Publish `archive` as release `version` and return its entry in the releases API.
    fn publish(&self, version: &str, archive: &[u8]) -> Value {
        let name = archive_name(version);
        let sums = format!("{}  {name}\n", hex::encode(Sha256::digest(archive)));
        self.serve(&format!("/files/{name}"), 200, archive);
        self.serve(&format!("/files/{name}.sha256"), 200, sums);
        let asset = |name: String| {
            let url = format!("{}/files/{name}", self.base);
            json!({ "name": name, "browser_download_url": url })
        };
        let release = json!({
            "tag_name": format!("layr0-v{version}"),
            "draft": false,
            "prerelease": false,
            "assets": [asset(name.clone()), asset(format!("{name}.sha256"))],
        });
        let tag = format!("/releases/tags/layr0-v{version}");
        self.serve(&tag, 200, release.to_string());
        release
    }

    fn list(&self, releases: &[Value]) {
        self.serve("/releases", 200, json!(releases).to_string());
    }

    async fn upgrade(&self, args: &[&str]) -> Output {
        Command::new(&self.exe)
            .args(["upgrade", "--releases-base-url"])
            .arg(format!("{}/releases", self.base))
            .args(args)
            .env("HOME", self.dir.path())
            .env("LAYR0_STATE_DIR", self.dir.path())
            .env_remove("LAYR0_AGENT_SOCKET")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .await
            .unwrap()
    }

    /// The upgrade fails for `reason`, and leaves the binary and its directory as they were.
    async fn refuses(&self, args: &[&str], reason: &str) {
        let out = self.upgrade(args).await;
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains(reason), "expected '{reason}' in: {err}");
        self.assert_untouched();
    }

    fn assert_untouched(&self) {
        assert!(std::fs::read(&self.exe).unwrap() == self.original);
        let files = std::fs::read_dir(self.exe.parent().unwrap()).unwrap();
        assert_eq!(files.count(), 1, "a temporary file was left behind");
    }
}

fn report(out: &Output) -> Value {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    serde_json::from_slice(&out.stdout).unwrap()
}

#[tokio::test]
async fn upgrades_to_the_highest_stable_release() {
    let f = Fixture::start().await;
    let new = f.publish("99.1.0", &archive("layr0", NEW_BINARY));
    let older = f.publish("99.0.0", &archive("layr0", b"wrong"));
    let mut beta = f.publish("99.2.0", &archive("layr0", b"wrong"));
    beta["prerelease"] = json!(true);
    let mut draft = f.publish("99.3.0", &archive("layr0", b"wrong"));
    draft["draft"] = json!(true);
    let other_crate = json!({ "tag_name": "layr0-mcp-v100.0.0" });
    f.list(&[other_crate, draft, beta, older, new]);

    let checked = report(&f.upgrade(&["--check", "--json"]).await);
    assert_eq!(checked["update_available"], true);
    assert_eq!(checked["release_version"], "99.1.0");
    assert_eq!(checked["upgraded"], false);
    f.assert_untouched();

    let done = report(&f.upgrade(&["--json"]).await);
    assert_eq!(done["upgraded"], true);
    assert_eq!(done["restart_agent"], false);
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BINARY);
    let mode = std::fs::metadata(&f.exe).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o755);
    assert_eq!(
        std::fs::read_dir(f.exe.parent().unwrap()).unwrap().count(),
        1
    );
}

#[tokio::test]
async fn stays_put_unless_there_is_something_newer_or_a_version_is_named() {
    let f = Fixture::start().await;
    let current = env!("CARGO_PKG_VERSION");
    let same = f.publish(current, &archive("layr0", b"wrong"));
    let old = f.publish("0.0.1", &archive("layr0", NEW_BINARY));
    f.list(&[old.clone(), same]);
    let out = f.upgrade(&[]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("up to date"));
    f.list(&[old]);
    assert_eq!(report(&f.upgrade(&["--json"]).await)["upgraded"], false);
    let pinned = report(&f.upgrade(&["--json", "--version", current]).await);
    assert_eq!(pinned["upgraded"], false);
    f.assert_untouched();

    let pinned = report(&f.upgrade(&["--json", "--version", "v0.0.1"]).await);
    assert_eq!(pinned["upgraded"], true);
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BINARY);
}

#[tokio::test]
async fn refuses_archives_that_do_not_check_out() {
    let f = Fixture::start().await;
    let name = archive_name("99.0.0");
    let good = archive("layr0", NEW_BINARY);
    f.list(&[f.publish("99.0.0", &good)]);

    let mut tampered = good.clone();
    *tampered.last_mut().unwrap() ^= 1;
    f.serve(&format!("/files/{name}"), 200, tampered);
    f.refuses(&[], "SHA-256 mismatch").await;

    f.publish("99.0.0", &good);
    let other = format!("{}  other.tar.gz\n", hex::encode(Sha256::digest(&good)));
    f.serve(&format!("/files/{name}.sha256"), 200, other);
    f.refuses(&[], "for another file").await;

    for path in ["../layr0", "/tmp/layr0", "bin/layr0"] {
        f.publish("99.0.0", &archive(path, NEW_BINARY));
        f.refuses(&[], "not a plain file name").await;
    }
    assert!(!f.dir.path().join("layr0").exists());
}

#[tokio::test]
async fn reports_http_errors_and_missing_or_foreign_assets() {
    let f = Fixture::start().await;
    f.refuses(&[], "404").await;
    f.refuses(&["--version", "99.0.0"], "404").await;
    f.serve("/releases", 429, "");
    f.refuses(&["--check"], "try again later").await;
    f.serve("/releases", 200, "<html>");
    f.refuses(&[], "unexpected answer").await;
    f.list(&[]);
    f.refuses(&[], "no stable").await;

    let name = archive_name("99.0.0");
    let mut release = f.publish("99.0.0", &archive("layr0", NEW_BINARY));
    f.serve(&format!("/files/{name}"), 500, "");
    f.list(&[release.clone()]);
    f.refuses(&[], "500").await;

    // Redirects are followed, but not to plain HTTP elsewhere.
    f.serve(&format!("/files/{name}"), 302, "http://example.com/x");
    f.refuses(&[], "not https://").await;

    let assets = release["assets"].as_array_mut().unwrap();
    assets[0]["browser_download_url"] = json!("https://example.com/x");
    f.list(&[release.clone()]);
    f.refuses(&[], "not hosted under").await;
    release["assets"].as_array_mut().unwrap().remove(1);
    release["assets"][0]["browser_download_url"] = json!(format!("{}/files/{name}", f.base));
    f.list(&[release]);
    // --check does not promise a release that cannot be verified.
    f.refuses(&["--check"], ".sha256").await;
}
