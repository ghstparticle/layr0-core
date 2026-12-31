//! `layr0 rotate`, `layr0 revoke`, and `layr0 recover`.
//!
//! Each command stages a change, publishes the staged DID log, and commits the change (see
//! [`crate::custody::lifecycle`]). A running agent performs the steps itself, asked over
//! `operator.sock`, so its keys never leave it. Without one, this process takes the lock of the
//! state directory and performs them here.
//!
//! Running a command again after a failure continues where it stopped.

use std::error::Error;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use layr0_sdk::webvh::UpdateKeyAlgorithm;

use crate::agent::inspect_identity;
use crate::agent::ops::{AgentOp, AgentResponse, LifecycleRequest, LifecycleState, SecretString};
use crate::agent::socket::{AgentCallError, AgentClient};
use crate::cli::{LifecycleArgs, RecoverArgs, RevokeArgs, RotateArgs};
use crate::custody::lifecycle::{
    commit_staged, did_jsonl_uses_pq_update_keys, recovery_key_from_seed, stage_recovery,
    staged_change, ChangeKind, RecoverOptions, RecoveryKeyFile, RotateOptions, StagedChange,
    EMERGENCY_DID_LOG_HEADROOM_BYTES, EMERGENCY_DID_LOG_HEADROOM_ENTRIES,
    MAX_ROTATION_DID_LOG_BYTES, MAX_ROTATION_DID_LOG_ENTRIES, ROTATION_CAPACITY_WARN_PCT,
};
use crate::custody::{CustodyError, CustodyIdentity, StateDirLock};
use crate::messaging::{print_line, unexpected};
use crate::publish::{get_log, http_client, post_log, resolve_publish_url};
use crate::verify::sanitize_terminal_str;

type CliResult<T> = Result<T, Box<dyn Error>>;

/// The identity to change, and who holds its keys.
struct Target {
    holder: Holder,
    /// `None` in a state directory without an identity. Only `recover` accepts that.
    identity: Option<LifecycleState>,
    staged: Option<StagedChange>,
}

enum Holder {
    Agent(AgentClient),
    Local {
        lock: StateDirLock,
        accept_weak_custody: bool,
    },
}

impl Target {
    async fn open(args: &LifecycleArgs, may_be_empty: bool) -> CliResult<Self> {
        // As in `layr0 peer`: an explicit --state-dir must not reach the agent of another one
        // through $LAYR0_OPERATOR_SOCKET.
        let socket = match (&args.operator_socket, &args.state_dir) {
            (None, Some(dir)) => dir.join("operator.sock"),
            (socket, dir) => {
                AgentClient::resolve_operator_socket_path(socket.as_deref(), dir.as_deref())?
            }
        };
        let client = AgentClient::new(&socket);
        if let Some(state) = ask_agent(&client, LifecycleRequest::Inspect).await? {
            if let Some(dir) = &args.state_dir {
                let real = |dir: &Path| dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
                if real(dir) != real(Path::new(&state.state_dir)) {
                    return Err(format!(
                        "the agent at {} uses {}, not {}",
                        socket.display(),
                        state.state_dir,
                        dir.display()
                    )
                    .into());
                }
            }
            return Ok(Self {
                staged: state.staged.clone(),
                identity: Some(state),
                holder: Holder::Agent(client),
            });
        }

        let dir = match &args.state_dir {
            Some(dir) => dir.clone(),
            None if args.operator_socket.is_some() => {
                return Err(format!(
                    "no agent answers at {}; without one, pass --state-dir",
                    socket.display()
                )
                .into());
            }
            None => CustodyIdentity::default_state_dir()?,
        };
        if !may_be_empty {
            // Before the lock, which would create the directory.
            CustodyIdentity::read_public_record(&dir)?;
        }
        let lock = StateDirLock::acquire(&dir).map_err(|e| match e {
            CustodyError::StateDirLocked { .. } => format!(
                "{e}. That process does not answer at {}; pass the --operator-socket it was \
                 started with",
                socket.display()
            ),
            e => e.to_string(),
        })?;
        let identity = match inspect_identity(&lock) {
            Ok(state) => Some(state),
            Err(CustodyError::NotInitialized { .. }) if may_be_empty => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            identity,
            staged: staged_change(&dir)?,
            holder: Holder::Local {
                lock,
                accept_weak_custody: args.accept_weak_custody,
            },
        })
    }

    fn identity(&self) -> CliResult<&LifecycleState> {
        self.identity
            .as_ref()
            .ok_or_else(|| "this state directory holds no identity".into())
    }

    /// The log to continue: the staged one if there is one.
    fn latest_log(&self) -> Option<&str> {
        match (&self.staged, &self.identity) {
            (Some(staged), _) => Some(&staged.did_jsonl),
            (None, Some(identity)) => Some(&identity.did_jsonl),
            (None, None) => None,
        }
    }

    async fn step(&mut self, request: LifecycleRequest) -> CliResult<()> {
        match &self.holder {
            Holder::Agent(client) => {
                let state = ask_agent(client, request)
                    .await?
                    .ok_or("the agent stopped before the change was finished")?;
                self.staged = state.staged.clone();
                self.identity = Some(state);
            }
            Holder::Local {
                lock,
                accept_weak_custody,
            } => {
                let result = run_locally(lock, *accept_weak_custody, request);
                self.staged = staged_change(lock.state_dir())?;
                result?;
                self.identity = match inspect_identity(lock) {
                    Ok(state) => Some(state),
                    Err(CustodyError::NotInitialized { .. }) => None,
                    Err(e) => return Err(e.into()),
                };
            }
        }
        Ok(())
    }

    /// Publish the staged change, then make it take effect.
    async fn finish(&mut self, publisher: Option<&Publisher>) -> CliResult<Finished> {
        let staged = self
            .staged
            .clone()
            .ok_or("the change is not staged; run the command again")?;
        let kind = staged.kind.as_str();
        if let Some(publisher) = publisher {
            publisher.publish(&staged.did_jsonl).await.map_err(|e| {
                format!(
                    "{e}. The change is prepared and the old keys are still in use. Run \
                     `layr0 {kind}` again to finish it, or with --offline to finish without \
                     publishing"
                )
            })?;
        }
        self.step(LifecycleRequest::Commit {
            version_id: staged.version_id.clone(),
        })
        .await
        .map_err(|e| {
            let published = match publisher {
                Some(_) => "The new DID log is published, but",
                None => "Not finished:",
            };
            if staged.kind == ChangeKind::Revoke {
                return format!(
                    "{e}. {published} the private keys may not be erased completely. Run \
                     `layr0 revoke --confirm-revoke` again"
                );
            }
            format!("{e}. {published} this agent has not switched. Run `layr0 {kind}` again")
        })?;
        Ok(Finished {
            staged,
            url: publisher.map(|p| p.url.clone()),
            by_agent: matches!(self.holder, Holder::Agent(_)),
        })
    }

    /// Run a stage step that commits to the new recovery key in `key_file`, if there is one.
    /// The file is removed again only once it is certain that no staged log needs it.
    async fn stage(
        &mut self,
        request: LifecycleRequest,
        key_file: Option<(&RecoveryKeyFile, &Path)>,
    ) -> CliResult<()> {
        if let Some((key, path)) = key_file {
            key.write_new(path)?;
        }
        let Err(error) = self.step(request).await else {
            return Ok(());
        };
        let Some((key, path)) = key_file else {
            return Err(error);
        };
        let staged = match &self.holder {
            Holder::Local { lock, .. } => staged_change(lock.state_dir()).map_err(Into::into),
            Holder::Agent(client) => ask_agent(client, LifecycleRequest::Inspect)
                .await
                .and_then(|state| Ok(state.ok_or("the agent stopped")?.staged)),
        };
        match staged {
            Ok(staged)
                if !staged
                    .as_ref()
                    .is_some_and(|s| commits_to(&s.did_jsonl, key)) =>
            {
                std::fs::remove_file(path)?;
                Err(error)
            }
            _ => Err(format!(
                "{error}. Keep {}: the change may have been prepared with it",
                path.display()
            )
            .into()),
        }
    }
}

struct Finished {
    staged: StagedChange,
    url: Option<String>,
    by_agent: bool,
}

/// `None` if no agent runs.
async fn ask_agent(
    client: &AgentClient,
    request: LifecycleRequest,
) -> CliResult<Option<LifecycleState>> {
    let op = AgentOp::Lifecycle {
        request,
        operator_secret: None,
    };
    match client.call_classified(&op).await {
        Ok(AgentResponse::Lifecycle { state }) => Ok(Some(*state)),
        Ok(AgentResponse::Error { code, message }) if code == "invalid_op" => {
            Err(format!("{message}. If layr0 was upgraded, restart `layr0 agent`").into())
        }
        Ok(AgentResponse::Error { message, .. }) => Err(message.into()),
        Ok(other) => Err(unexpected(&other)),
        Err(AgentCallError::NotRunning(_)) => Ok(None),
        Err(e) => Err(e.to_string().into()),
    }
}

/// What the agent does for the same request, in a state directory that no agent uses.
fn run_locally(
    lock: &StateDirLock,
    weak: bool,
    request: LifecycleRequest,
) -> Result<(), CustodyError> {
    match request {
        LifecycleRequest::Inspect => {}
        LifecycleRequest::StageRotate { options } => {
            CustodyIdentity::load(lock, weak, &[])?.stage_rotation(lock, &options, weak, &[])?;
        }
        LifecycleRequest::StageRevoke => {
            CustodyIdentity::load(lock, weak, &[])?.stage_revocation(lock)?;
        }
        LifecycleRequest::StageRecover {
            did,
            base_did_jsonl,
            recovery_key,
            recovery_key_alg,
            next_recovery_key_hash,
            next_update_key_alg,
            kem_grace_days,
        } => {
            stage_recovery(
                lock,
                RecoverOptions {
                    did: &did,
                    base_did_jsonl: &base_did_jsonl,
                    recovery_key: recovery_key_from_seed(recovery_key.expose(), recovery_key_alg)?,
                    next_recovery_key_hash: &next_recovery_key_hash,
                    next_update_key_alg,
                    kem_grace_days,
                    accept_weak_custody: weak,
                    allowed_client_uids: &[],
                },
            )?;
        }
        LifecycleRequest::Commit { version_id } => {
            commit_staged(lock, &version_id, weak, &[])?;
        }
    }
    Ok(())
}

struct Publisher {
    client: reqwest::Client,
    url: String,
}

impl Publisher {
    fn new(did: &str, args: &LifecycleArgs) -> CliResult<Option<Self>> {
        if args.offline {
            return Ok(None);
        }
        let url = resolve_publish_url(
            did,
            args.directory.as_deref(),
            args.allow_directory_mismatch,
        )
        .map_err(|e| {
            format!("{e}. For a log hosted elsewhere, use --offline and upload did.jsonl yourself")
        })?;
        Ok(Some(Self {
            client: http_client()?,
            url,
        }))
    }

    async fn served(&self) -> CliResult<Option<String>> {
        get_log(&self.client, &self.url)
            .await
            .map_err(|e| format!("cannot read the published DID log: {e}").into())
    }

    /// Refuse to continue a log that someone else has continued already.
    async fn check_not_ahead(&self, local: &str) -> CliResult<()> {
        match self.served().await? {
            Some(served) if !matches!(compare(&served, local)?, Order::Same | Order::Behind) => {
                Err(diverged(&self.url).into())
            }
            _ => Ok(()),
        }
    }

    /// Repeatable: it posts only what the directory does not have yet.
    async fn publish(&self, log: &str) -> CliResult<()> {
        if let Some(served) = self.served().await? {
            match compare(&served, log)? {
                Order::Same => return Ok(()),
                Order::Behind => {}
                Order::Ahead | Order::Forked => return Err(diverged(&self.url).into()),
            }
        }
        let (status, body) = post_log(&self.client, &self.url, log.to_string()).await?;
        if matches!(status, 200 | 201) {
            return Ok(());
        }
        // An earlier attempt whose answer was lost may have arrived in the meantime.
        if status == 409 {
            if let Some(served) = self.served().await? {
                if matches!(compare(&served, log)?, Order::Same) {
                    return Ok(());
                }
            }
        }
        Err(format!(
            "{} refused the DID log with HTTP {status}: {body}",
            self.url
        )
        .into())
    }
}

fn diverged(url: &str) -> String {
    format!(
        "{url} serves a DID log with entries that this agent did not write. Someone else holds an \
         update key of this DID. If you have an offline recovery key, use `layr0 recover`"
    )
}

/// How a served log relates to ours.
#[derive(Debug, PartialEq, Eq)]
enum Order {
    Same,
    Behind,
    Ahead,
    Forked,
}

/// Compare by `versionId`. Each one contains a hash over its entry and the previous `versionId`.
fn compare(served: &str, ours: &str) -> CliResult<Order> {
    let served = version_ids(served).map_err(|e| format!("the published DID log: {e}"))?;
    let ours = version_ids(ours).map_err(|e| format!("the local DID log: {e}"))?;
    Ok(if served == ours {
        Order::Same
    } else if ours.starts_with(&served) {
        Order::Behind
    } else if served.starts_with(&ours) {
        Order::Ahead
    } else {
        Order::Forked
    })
}

fn version_ids(log: &str) -> Result<Vec<String>, String> {
    entries(log)
        .map(|entry| match entry?["versionId"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => Err("an entry has no versionId".to_string()),
        })
        .collect()
}

fn entries(log: &str) -> impl Iterator<Item = Result<Value, String>> + '_ {
    log.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(|e| format!("invalid JSON: {e}")))
}

/// Whether the latest entry of `log` commits to `key`.
fn commits_to(log: &str, key: &RecoveryKeyFile) -> bool {
    let latest = entries(log).last().and_then(Result::ok);
    latest
        .and_then(|entry| entry["parameters"]["nextKeyHashes"].as_array().cloned())
        .is_some_and(|hashes| hashes.iter().any(|h| h == key.next_key_hash.as_str()))
}

pub async fn run_rotate(args: RotateArgs) -> CliResult<i32> {
    let mut target = Target::open(&args.common, false).await?;
    let active_state = active(&target)?;
    let did = active_state.did.clone();
    let use_pq_update_keys = args.pq_update_keys || active_state.pq_update_keys;
    let publisher = Publisher::new(&did, &args.common)?;
    let resumed = match &target.staged {
        None => false,
        Some(staged) if staged.kind != ChangeKind::Rotate => return Err(unfinished(staged).into()),
        Some(_) if args.recovery_key_out.is_some() => {
            return Err(
                "an earlier rotation is not finished. Run `layr0 rotate` without \
                        --recovery-key-out first"
                    .into(),
            );
        }
        Some(_) if args.drop_recovery_key => {
            return Err(
                "an earlier rotation is not finished. Run `layr0 rotate` without \
                        --drop-recovery-key first"
                    .into(),
            );
        }
        Some(staged) if args.pq_update_keys && !staged.pq_update_keys => {
            return Err(
                "an earlier rotation is not finished and was started without --pq-update-keys. \
                 Run `layr0 rotate` without --pq-update-keys to finish it first"
                    .into(),
            );
        }
        Some(_) => true,
    };
    if !resumed {
        if let (Some(publisher), Some(log)) = (&publisher, target.latest_log()) {
            publisher.check_not_ahead(log).await.map_err(offline_hint)?;
        }
        let recovery_alg = if use_pq_update_keys {
            UpdateKeyAlgorithm::MlDsa65
        } else {
            UpdateKeyAlgorithm::Ed25519
        };
        let key = args
            .recovery_key_out
            .as_ref()
            .map(|path| -> CliResult<_> {
                Ok((
                    RecoveryKeyFile::generate_for(Some(&did), recovery_alg)?,
                    path,
                ))
            })
            .transpose()?;
        let request = LifecycleRequest::StageRotate {
            options: RotateOptions {
                signing: !args.kem_only,
                kem: !args.sign_only,
                kem_grace_days: args.kem_grace_days,
                recovery_key_hash: key.as_ref().map(|(key, _)| key.next_key_hash.clone()),
                pq_update_keys: use_pq_update_keys,
                drop_recovery_key: args.drop_recovery_key,
            },
        };
        let key_file = key.as_ref().map(|(key, path)| (key, path.as_path()));
        target.stage(request, key_file).await?;
    }
    let done = target.finish(publisher.as_ref()).await?;
    let mut notes = Vec::new();
    if resumed {
        notes.push(
            "This finished a rotation that was started earlier, with the options given then."
                .to_string(),
        );
    }
    let log_len = done.staged.did_jsonl.len();
    let log_entries = done
        .staged
        .did_jsonl
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count();
    notes.extend(rotation_capacity_warnings(log_len, log_entries));
    if let Some(path) = &args.recovery_key_out {
        notes.push(store_key(path));
    }
    report(
        &args.common,
        &done,
        resumed,
        args.recovery_key_out.as_ref(),
        notes,
    )
}

pub async fn run_revoke(args: RevokeArgs) -> CliResult<i32> {
    if !args.confirm_revoke {
        return Err(
            "revoking deactivates this DID forever and destroys its keys. Nothing can undo it. \
             Pass --confirm-revoke to go ahead"
                .into(),
        );
    }
    let mut target = Target::open(&args.common, false).await?;
    let identity = target.identity()?;
    let did = identity.did.clone();
    let publisher = Publisher::new(&did, &args.common)?;
    // While the change is still staged, some keys may not have been erased.
    if identity.revoked && target.staged.is_none() {
        let log = identity.did_jsonl.clone();
        if let Some(publisher) = &publisher {
            publisher.publish(&log).await?;
        }
        return report_revoked_before(&args.common, identity, publisher.as_ref());
    }
    let resumed = match target.staged.as_ref().map(|s| s.kind) {
        None => false,
        Some(ChangeKind::Revoke) => true,
        Some(_) => {
            // A log entry may be on its way with this number, so the deactivation comes after it.
            target.finish(publisher.as_ref()).await?;
            false
        }
    };
    if !resumed {
        if let (Some(publisher), Some(log)) = (&publisher, target.latest_log()) {
            publisher.check_not_ahead(log).await.map_err(offline_hint)?;
        }
        target.stage(LifecycleRequest::StageRevoke, None).await?;
    }
    let done = target.finish(publisher.as_ref()).await?;
    report(&args.common, &done, resumed, None, Vec::new())
}

pub async fn run_recover(args: RecoverArgs) -> CliResult<i32> {
    let key = RecoveryKeyFile::read(&args.recovery_key)?;
    let mut target = Target::open(&args.common, true).await?;
    let did = args
        .did
        .clone()
        .or_else(|| key.did.clone())
        .or_else(|| target.identity.as_ref().map(|i| i.did.clone()))
        .ok_or("the recovery key file names no DID; pass --did")?;
    let publisher = Publisher::new(&did, &args.common)?;
    let served = match &publisher {
        Some(publisher) => publisher.served().await.map_err(offline_hint)?,
        None => None,
    };

    let resumed = match &target.staged {
        Some(staged) if staged.kind == ChangeKind::Recover && staged.did == did => may_resume(
            staged,
            &args.recovery_key_out,
            served.as_deref(),
            publisher.is_some(),
        )?,
        _ => false,
    };
    if !resumed {
        let base = match &args.log {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| format!("read {}: {e}", path.display()))?,
            None => base_log(&target, served)?,
        };
        let key_alg = key.algorithm()?;
        let next_alg = if args.pq_update_keys
            || key_alg == UpdateKeyAlgorithm::MlDsa65
            || did_jsonl_uses_pq_update_keys(&base)
            || target.identity.as_ref().is_some_and(|i| i.pq_update_keys)
        {
            UpdateKeyAlgorithm::MlDsa65
        } else {
            UpdateKeyAlgorithm::Ed25519
        };
        let next = RecoveryKeyFile::generate_for(Some(&did), next_alg)?;
        let request = LifecycleRequest::StageRecover {
            did: did.clone(),
            base_did_jsonl: base,
            recovery_key: SecretString::new(key.seed_b64()?.to_string()),
            recovery_key_alg: key_alg,
            next_recovery_key_hash: next.next_key_hash.clone(),
            next_update_key_alg: next_alg,
            kem_grace_days: args.kem_grace_days,
        };
        target
            .stage(request, Some((&next, &args.recovery_key_out)))
            .await?;
    }
    let done = target.finish(publisher.as_ref()).await?;
    let notes = vec![
        store_key(&args.recovery_key_out),
        format!(
            "{} is used up and can be deleted.",
            args.recovery_key.display()
        ),
    ];
    report(
        &args.common,
        &done,
        resumed,
        Some(&args.recovery_key_out),
        notes,
    )
}

/// Whether to go on with a recovery that was staged earlier. `false` means to stage a new one.
fn may_resume(
    staged: &StagedChange,
    key_out: &Path,
    served: Option<&str>,
    online: bool,
) -> CliResult<bool> {
    let order = match served {
        Some(served) => compare(served, &staged.did_jsonl)?,
        None => Order::Behind,
    };
    if matches!(order, Order::Ahead | Order::Forked) {
        return Ok(false);
    }
    let has_key = key_out.exists()
        && RecoveryKeyFile::read(key_out).is_ok_and(|key| commits_to(&staged.did_jsonl, &key));
    match order {
        _ if has_key => Ok(true),
        // The directory answered, and it does not have the staged entry.
        Order::Behind if online => Ok(false),
        _ => Err(format!(
            "an earlier `layr0 recover` is not finished, and {} is not the recovery key file \
             that it wrote. Pass that file as --recovery-key-out",
            key_out.display()
        )
        .into()),
    }
}

/// The published log, or ours if that one continues it.
fn base_log(target: &Target, served: Option<String>) -> CliResult<String> {
    // A staged recovery has used up the recovery key, so the new one must replace its entry.
    let ours = match &target.staged {
        Some(staged) if staged.kind == ChangeKind::Recover => {
            target.identity.as_ref().map(|i| i.did_jsonl.as_str())
        }
        _ => target.latest_log(),
    };
    match (served, ours) {
        (Some(served), Some(ours)) => Ok(match compare(&served, ours)? {
            Order::Same | Order::Behind => ours.to_string(),
            Order::Ahead | Order::Forked => served,
        }),
        (Some(served), None) => Ok(served),
        (None, Some(ours)) => Ok(ours.to_string()),
        (None, None) => {
            Err("there is no DID log to continue: none is published, and none is here".into())
        }
    }
}

fn active(target: &Target) -> CliResult<&LifecycleState> {
    let identity = target.identity()?;
    if identity.revoked {
        return Err(CustodyError::Revoked {
            did: identity.did.clone(),
        }
        .into());
    }
    Ok(identity)
}

fn unfinished(staged: &StagedChange) -> String {
    format!(
        "an earlier `layr0 {}` is not finished. Run it again first",
        staged.kind.as_str()
    )
}

fn offline_hint(e: Box<dyn Error>) -> Box<dyn Error> {
    format!("{e}. Nothing was changed. Use --offline to go ahead without the directory").into()
}

fn store_key(path: &Path) -> String {
    format!(
        "Move {} off this machine now. Whoever has it can take over this DID.",
        path.display()
    )
}

fn report(
    args: &LifecycleArgs,
    done: &Finished,
    resumed: bool,
    recovery_key: Option<&PathBuf>,
    mut notes: Vec<String>,
) -> CliResult<i32> {
    let staged = &done.staged;
    let revoked = staged.kind == ChangeKind::Revoke;
    if done.url.is_none() {
        notes.push(
            "Not published: until you run `layr0 publish`, peers and relays go by the old DID log."
                .to_string(),
        );
    }
    if !revoked {
        notes.push(
            "If this agent has a card in a directory, publish the card again: the old key signed it."
                .to_string(),
        );
    }
    print_report(
        args,
        json!({
            "ok": true,
            "action": staged.kind.as_str(),
            "did": staged.did,
            "kid": (!revoked).then_some(&staged.kid),
            "version_id": staged.version_id,
            "published": done.url.is_some(),
            "url": done.url,
            "running_agent_updated": done.by_agent,
            "resumed": resumed,
            "recovery_key": recovery_key.map(|p| p.display().to_string()),
        }),
        &notes,
    )
}

fn report_revoked_before(
    args: &LifecycleArgs,
    identity: &LifecycleState,
    publisher: Option<&Publisher>,
) -> CliResult<i32> {
    print_report(
        args,
        json!({
            "ok": true,
            "action": ChangeKind::Revoke.as_str(),
            "did": identity.did,
            "version_id": version_ids(&identity.did_jsonl)?.last(),
            "published": publisher.is_some(),
            "url": publisher.map(|p| &p.url),
        }),
        &["This identity was revoked before.".to_string()],
    )
}

/// Print the result to stdout and the notes to stderr. Fields that are null are left out of the
/// plain output.
fn print_report(args: &LifecycleArgs, mut result: Value, notes: &[String]) -> CliResult<i32> {
    for note in notes {
        eprintln!("{}", sanitize_terminal_str(note));
    }
    if args.json {
        result["notes"] = json!(notes);
        print_line(&serde_json::to_string_pretty(&result)?)?;
        return Ok(0);
    }
    for (name, value) in result.as_object().into_iter().flatten() {
        match value {
            Value::Null => {}
            Value::String(text) => print_line(&sanitize_terminal_str(&format!("{name}={text}")))?,
            other => print_line(&format!("{name}={other}"))?,
        }
    }
    Ok(0)
}

fn rotation_capacity_warnings(log_len: usize, log_entries: usize) -> Vec<String> {
    let mut warnings = Vec::new();
    if log_len.saturating_mul(100) >= MAX_ROTATION_DID_LOG_BYTES * ROTATION_CAPACITY_WARN_PCT {
        warnings.push(format!(
            "DID log is at {}% of rotation byte capacity ({log_len} / {MAX_ROTATION_DID_LOG_BYTES} \
             bytes; {} KiB reserved for emergency revoke/recover).",
            (log_len * 100) / MAX_ROTATION_DID_LOG_BYTES,
            EMERGENCY_DID_LOG_HEADROOM_BYTES / 1024,
        ));
    }
    if log_entries.saturating_mul(100) >= MAX_ROTATION_DID_LOG_ENTRIES * ROTATION_CAPACITY_WARN_PCT
    {
        warnings.push(format!(
            "DID log is at {}% of rotation entry capacity ({log_entries} / \
             {MAX_ROTATION_DID_LOG_ENTRIES} entries; {EMERGENCY_DID_LOG_HEADROOM_ENTRIES} \
             entries reserved for emergency revoke/recover).",
            (log_entries * 100) / MAX_ROTATION_DID_LOG_ENTRIES,
        ));
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_are_compared_by_their_version_ids() {
        let log = |ids: &[&str]| -> String {
            ids.iter()
                .map(|id| format!("{}\n", json!({ "versionId": id })))
                .collect()
        };
        let ours = log(&["1-a", "2-b"]);
        for (served, order) in [
            (log(&["1-a", "2-b"]), Order::Same),
            (log(&["1-a"]), Order::Behind),
            (log(&["1-a", "2-b", "3-c"]), Order::Ahead),
            (log(&["1-a", "2-x"]), Order::Forked),
            (log(&["1-a", "2-x", "3-c"]), Order::Forked),
        ] {
            assert_eq!(compare(&served, &ours).unwrap(), order);
        }
        assert!(compare("<html>", &ours).is_err());
        assert!(compare("{}", &ours).is_err());
    }

    #[tokio::test]
    async fn resuming_staged_rotation_rejects_mismatched_pq_or_drop_flags() {
        use crate::custody::InitIdentityOptions;
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        {
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let id = CustodyIdentity::create_with_recovery_and_alg(
                &lock,
                &InitIdentityOptions {
                    host: "example.com".into(),
                    path_segments: vec!["agents".into(), "resume-flag".into()],
                    with_legacy_ed25519: false,
                    accept_weak_custody: true,
                    force: true,
                    allowed_client_uids: Vec::new(),
                },
                None,
                UpdateKeyAlgorithm::Ed25519,
            )
            .unwrap();
            id.stage_rotation(
                &lock,
                &RotateOptions {
                    signing: true,
                    kem: true,
                    kem_grace_days: 0,
                    recovery_key_hash: None,
                    pq_update_keys: false,
                    drop_recovery_key: false,
                },
                true,
                &[],
            )
            .unwrap();
        }

        let make_args = |pq_update_keys: bool, drop_recovery_key: bool| RotateArgs {
            sign_only: false,
            kem_only: false,
            kem_grace_days: 0,
            recovery_key_out: None,
            drop_recovery_key,
            pq_update_keys,
            common: LifecycleArgs {
                offline: true,
                directory: None,
                allow_directory_mismatch: false,
                accept_weak_custody: true,
                operator_socket: None,
                state_dir: Some(dir.path().to_path_buf()),
                json: true,
            },
        };

        let err_pq = run_rotate(make_args(true, false))
            .await
            .expect_err("mismatched --pq-update-keys on resume must fail closed");
        assert!(err_pq.to_string().contains("--pq-update-keys"), "{err_pq}");

        let err_drop = run_rotate(make_args(false, true))
            .await
            .expect_err("mismatched --drop-recovery-key on resume must fail closed");
        assert!(
            err_drop.to_string().contains("--drop-recovery-key"),
            "{err_drop}"
        );

        // Plain resume without conflicting flags completes cleanly.
        assert_eq!(run_rotate(make_args(false, false)).await.unwrap(), 0);
    }

    #[test]
    fn rotation_capacity_warnings_trigger_at_80_pct_of_bytes_or_entries() {
        assert!(rotation_capacity_warnings(500_000, 78).is_empty());

        let entry_only = rotation_capacity_warnings(500_000, 79);
        assert_eq!(entry_only.len(), 1);
        assert!(entry_only[0].contains("rotation entry capacity"));
        assert!(entry_only[0].contains("79 / 98"));

        let byte_only = rotation_capacity_warnings(800_000, 40);
        assert_eq!(byte_only.len(), 1);
        assert!(byte_only[0].contains("rotation byte capacity"));

        let both = rotation_capacity_warnings(900_000, 90);
        assert_eq!(both.len(), 2);
    }
}
