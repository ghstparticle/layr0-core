//! SSRF-safe `did:webvh` v1.0 resolver with compact byte-capped LRU + TTL cache,
//! structural DoS pre-checks, bounded concurrency semaphores with fail-fast 503 timeouts,
//! owned blocking-thread permits, and cancellation-safe detached single-flight deduplication.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use layr0_core::identity::{KeyIdMultihash, MlDsa65PublicKey, ML_DSA_65_PK_LEN};
use layr0_sdk::webvh::{
    derive_sibling_witness_url, did_log_requires_witness, verify_did_log, ParsedWebvhDid,
    VerifiedDidLog,
};
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::{watch, Semaphore};

use crate::config::{Clock, MAX_DID_LEN};
use crate::error::RelayError;

/// Hard response cap for fetched `did.jsonl` logs (`1 MiB`, matching directory.layr0.dev and ML-DSA-65 log sizing).
pub const MAX_DID_LOG_BYTES: usize = 1_048_576;

/// Maximum log entries permitted in a fetched `did.jsonl` (`100`, matching directory.layr0.dev).
pub const MAX_DID_LOG_ENTRIES: usize = 100;

/// Maximum Data Integrity proofs permitted per `did.jsonl` entry (CPU DoS guard).
pub const MAX_PROOFS_PER_ENTRY: usize = 16;

/// Maximum `verificationMethod` or verification-relationship entries permitted per `did.jsonl` entry.
pub const MAX_VERIFICATION_METHODS_PER_ENTRY: usize = 32;

/// Maximum `versionId` string length permitted in a `did.jsonl` entry (R3-P1-A).
pub const MAX_VERSION_ID_LEN: usize = 128;

/// Maximum `proofValue` string length permitted in a `did.jsonl` proof (R3-P1-A).
///
/// Accommodates both `eddsa-jcs-2022` (`<= 89` chars) and `mldsa65-jcs-2026`
/// (3,309-byte ML-DSA-65 signature in base58btc `z...` = `<= 4,521` chars).
pub const MAX_PROOF_VALUE_LEN: usize = 4_800;

/// Maximum `verificationMethod` URI/ref length permitted in a `did.jsonl` DID document (R3-P1-A).
pub const MAX_VERIFICATION_METHOD_LEN: usize = 4_096;

/// Maximum `proof.verificationMethod` URI length permitted in a `did.jsonl` proof.
///
/// Accommodates ML-DSA-65 `did:key:z...#z...` URIs (1,954-byte multikey repeated twice:
/// `<= 5,349` chars).
pub const MAX_PROOF_VERIFICATION_METHOD_LEN: usize = 6_144;

/// Maximum `publicKeyMultibase` string length permitted in a `did.jsonl` entry (R3-P1-A).
pub const MAX_PUBLIC_KEY_MULTIBASE_LEN: usize = 4_096;

/// All W3C DID Core verification-relationship arrays checked in [`precheck_did_jsonl_bounds`].
const VERIFICATION_RELATIONSHIP_FIELDS: [&str; 5] = [
    "assertionMethod",
    "authentication",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// DNS lookup timeout before failing closed (P2-10).
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Connect and total request timeout for outbound `did.jsonl` fetches.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent outbound DNS + HTTP `did.jsonl` fetches.
const MAX_CONCURRENT_FETCHES: usize = 32;

/// Compact verified identity snapshot retained in the LRU cache.
///
/// Explicitly drops the raw JSONL text and historical `WebvhLogEntry` objects so memory
/// per cached DID stays ~2 KiB instead of up to 1+ MiB (P1-1).
#[derive(Clone, Debug)]
pub struct CachedDidIdentity {
    pub did: String,
    pub deactivated: bool,
    pub current_mldsa65_keys: Vec<(KeyIdMultihash, MlDsa65PublicKey)>,
    pub current_ed25519_key: Option<VerifyingKey>,
}

impl CachedDidIdentity {
    /// Distill a full [`VerifiedDidLog`] down to only the compact active key set and status.
    pub fn from_verified_log(log: &VerifiedDidLog) -> Self {
        let deactivated = log.is_deactivated();
        let current_mldsa65_keys = if deactivated {
            Vec::new()
        } else {
            log.current_mldsa65_keys()
                .into_iter()
                .map(|pk| (pk.key_id(), pk))
                .collect()
        };
        let current_ed25519_key = if deactivated {
            None
        } else {
            log.current_ed25519_keys().into_iter().next()
        };
        Self {
            did: log.did().to_string(),
            deactivated,
            current_mldsa65_keys,
            current_ed25519_key,
        }
    }

    /// Look up an active ML-DSA-65 public key by `kid`.
    pub fn find_active_mldsa65(&self, kid: &KeyIdMultihash) -> Option<&MlDsa65PublicKey> {
        if self.deactivated {
            return None;
        }
        self.current_mldsa65_keys
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, pk)| pk)
    }

    /// Conservative heap memory estimate for cache byte budgeting.
    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.did.capacity()
            + self.current_mldsa65_keys.len() * (ML_DSA_65_PK_LEN + 64)
            + if self.current_ed25519_key.is_some() {
                32
            } else {
                0
            }
    }
}

/// Shortest time between two [`DidResolver::refresh_cached`] fetches of one DID.
const REFRESH_COOLDOWN_SECS: u64 = 5;

struct CacheEntry {
    identity: Arc<CachedDidIdentity>,
    estimated_bytes: usize,
    expires_at: u64,
    last_used: u64,
    last_refresh: Option<u64>,
}

/// Bounded LRU + TTL cache capped by BOTH entry count and total estimated bytes.
struct DidLruCache {
    capacity: usize,
    max_bytes: usize,
    total_bytes: usize,
    ttl_secs: u64,
    tick: u64,
    entries: HashMap<String, CacheEntry>,
}

impl DidLruCache {
    fn new(capacity: usize, max_bytes: usize, ttl_secs: u64) -> Self {
        Self {
            capacity,
            max_bytes,
            total_bytes: 0,
            ttl_secs,
            tick: 0,
            entries: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn get(&mut self, did: &str, now: u64) -> Option<Arc<CachedDidIdentity>> {
        if self.capacity == 0 || self.max_bytes == 0 || self.ttl_secs == 0 {
            return None;
        }
        let expired = self
            .entries
            .get(did)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            if let Some(removed) = self.entries.remove(did) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
            }
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if let Some(entry) = self.entries.get_mut(did) {
            entry.last_used = tick;
            return Some(Arc::clone(&entry.identity));
        }
        None
    }

    fn insert(&mut self, identity: Arc<CachedDidIdentity>, now: u64) {
        if self.capacity == 0 || self.max_bytes == 0 || self.ttl_secs == 0 {
            return;
        }
        let entry_bytes = identity.estimated_bytes() + identity.did.len() + 64;
        if entry_bytes > self.max_bytes {
            return;
        }

        let mut last_refresh = None;
        if let Some(prev) = self.entries.remove(&identity.did) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.estimated_bytes);
            last_refresh = prev.last_refresh;
        }

        if self.entries.len() >= self.capacity
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let mut expired_bytes = 0usize;
            self.entries.retain(|_, v| {
                let keep = now < v.expires_at;
                if !keep {
                    expired_bytes = expired_bytes.saturating_add(v.estimated_bytes);
                }
                keep
            });
            self.total_bytes = self.total_bytes.saturating_sub(expired_bytes);
        }

        while self.entries.len() >= self.capacity
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&lru_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
            }
        }

        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let expires_at = now.saturating_add(self.ttl_secs);
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.insert(
            identity.did.clone(),
            CacheEntry {
                identity,
                estimated_bytes: entry_bytes,
                expires_at,
                last_used: tick,
                last_refresh,
            },
        );
    }

    /// Whether the cached entry of `did` may be fetched again now. Grants it once per cooldown.
    fn claim_refresh(&mut self, did: &str, now: u64) -> bool {
        let Some(entry) = self.entries.get_mut(did) else {
            return false;
        };
        if entry
            .last_refresh
            .is_some_and(|at| now.saturating_sub(at) < REFRESH_COOLDOWN_SECS)
        {
            return false;
        }
        entry.last_refresh = Some(now);
        true
    }

    fn invalidate(&mut self, did: &str) {
        if let Some(removed) = self.entries.remove(did) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.estimated_bytes);
        }
    }
}

/// Outcome returned by [`DidResolver::resolve_without_caching`].
#[derive(Clone, Debug)]
pub struct ResolvedDid {
    pub identity: Arc<CachedDidIdentity>,
    pub from_cache: bool,
}

type Flight = watch::Receiver<Option<FlightResult>>;
type FlightResult = Result<Arc<CachedDidIdentity>, FlightError>;

#[derive(Clone, Debug)]
enum FlightError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    DidResolutionUnavailable(String),
    ServiceUnavailable(String),
    Internal(String),
}

impl From<&RelayError> for FlightError {
    fn from(err: &RelayError) -> Self {
        match err {
            RelayError::BadRequest(m) => Self::BadRequest(m.clone()),
            RelayError::Unauthorized(m) => Self::Unauthorized(m.clone()),
            RelayError::Forbidden(m) => Self::Forbidden(m.clone()),
            RelayError::DidResolutionUnavailable(m) => Self::DidResolutionUnavailable(m.clone()),
            RelayError::ServiceUnavailable(m) => Self::ServiceUnavailable(m.clone()),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<FlightError> for RelayError {
    fn from(err: FlightError) -> Self {
        match err {
            FlightError::BadRequest(m) => Self::BadRequest(m),
            FlightError::Unauthorized(m) => Self::Unauthorized(m),
            FlightError::Forbidden(m) => Self::Forbidden(m),
            FlightError::DidResolutionUnavailable(m) => Self::DidResolutionUnavailable(m),
            FlightError::ServiceUnavailable(m) => Self::ServiceUnavailable(m),
            FlightError::Internal(m) => Self::Internal(m),
        }
    }
}

/// Cached, SSRF-hardened `did:webvh` log resolver.
#[derive(Clone)]
pub struct DidResolver {
    allow_insecure_local_did: bool,
    semaphore_acquire_timeout: Duration,
    clock: Arc<dyn Clock>,
    cache: Arc<Mutex<DidLruCache>>,
    in_flight: Arc<Mutex<HashMap<String, Flight>>>,
    fetch_semaphore: Arc<Semaphore>,
    verify_semaphore: Arc<Semaphore>,
}

impl std::fmt::Debug for DidResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DidResolver")
            .field("allow_insecure_local_did", &self.allow_insecure_local_did)
            .finish_non_exhaustive()
    }
}

impl DidResolver {
    pub fn new(
        cache_capacity: usize,
        cache_max_bytes: usize,
        cache_ttl_secs: u64,
        semaphore_acquire_timeout: Duration,
        allow_insecure_local_did: bool,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let verify_permits = std::thread::available_parallelism()
            .map(|n| (n.get() / 2).max(2))
            .unwrap_or(2);
        Self {
            allow_insecure_local_did,
            semaphore_acquire_timeout,
            clock,
            cache: Arc::new(Mutex::new(DidLruCache::new(
                cache_capacity,
                cache_max_bytes,
                cache_ttl_secs,
            ))),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            fetch_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            verify_semaphore: Arc::new(Semaphore::new(verify_permits)),
        }
    }

    /// Return current number of cached DID entries.
    pub fn cache_len(&self) -> usize {
        self.cache.lock().len()
    }

    /// Return current estimated memory footprint of the DID cache in bytes.
    pub fn cache_bytes(&self) -> usize {
        self.cache.lock().total_bytes()
    }

    /// Access the outbound fetch concurrency semaphore (diagnostics / saturation tests).
    pub fn fetch_semaphore(&self) -> &Arc<Semaphore> {
        &self.fetch_semaphore
    }

    /// Access the CPU verification concurrency semaphore (diagnostics / saturation tests).
    pub fn verify_semaphore(&self) -> &Arc<Semaphore> {
        &self.verify_semaphore
    }

    /// Evict a specific DID from the cache.
    pub fn invalidate(&self, did: &str) {
        self.cache.lock().invalidate(did);
    }

    /// Commit a verified identity to the cache.
    ///
    /// Callers MUST invoke this ONLY AFTER the request has been authenticated so
    /// unauthenticated requests cannot pollute or OOM the cache (P1-1).
    pub fn cache_insert(&self, identity: Arc<CachedDidIdentity>) {
        let now = self.clock.now_unix_secs();
        self.cache.lock().insert(identity, now);
    }

    /// Resolve `did` from cache or via SSRF-safe fetch + cryptographic verification WITHOUT
    /// inserting a cache miss into the LRU cache.
    ///
    /// Uses cancellation-safe detached single-flight deduplication (R2-P2-C): the leader runs
    /// inside a detached `tokio::spawn` task so a disconnecting caller can NEVER cancel a
    /// shared in-flight DID resolution for other concurrent callers.
    pub async fn resolve_without_caching(&self, did: &str) -> Result<ResolvedDid, RelayError> {
        if did.len() > MAX_DID_LEN {
            return Err(RelayError::BadRequest(
                "invalid did:webvh identifier".to_string(),
            ));
        }

        let now = self.clock.now_unix_secs();
        if let Some(cached) = self.cache.lock().get(did, now) {
            return Ok(ResolvedDid {
                identity: cached,
                from_cache: true,
            });
        }

        self.fetch_shared(did).await
    }

    /// Fetch the log of a cached DID again, because a request names a key that the cached copy
    /// lacks: the caller may have rotated its keys.
    ///
    /// Anyone can cause this, so it happens at most once per [`REFRESH_COOLDOWN_SECS`] and DID.
    /// Returns `None` within that time, unless a fetch is under way that can be shared.
    ///
    /// The caller is not authenticated yet, so this only replaces an entry and never adds one: the
    /// DID may have been evicted meanwhile. A deactivation is the exception, because it has to
    /// take effect at once and no request of that DID will ever be authenticated.
    pub async fn refresh_cached(&self, did: &str) -> Result<Option<ResolvedDid>, RelayError> {
        let now = self.clock.now_unix_secs();
        let flight = {
            // One critical section, so that a flight which ends in between cannot make a request
            // without a claim start the next. Lock order: `in_flight`, then `cache`.
            let mut flights = self.in_flight.lock();
            let claimed = self.cache.lock().claim_refresh(did, now);
            match flights.get(did) {
                Some(existing) => existing.clone(),
                None if claimed => self.start_flight(did, &mut flights),
                None => return Ok(None),
            }
        };
        let resolved = Self::join_flight(flight).await?;
        let now = self.clock.now_unix_secs();
        let mut cache = self.cache.lock();
        if resolved.identity.deactivated || cache.entries.contains_key(did) {
            cache.insert(Arc::clone(&resolved.identity), now);
        }
        drop(cache);
        Ok(Some(resolved))
    }

    async fn fetch_shared(&self, did: &str) -> Result<ResolvedDid, RelayError> {
        let flight = {
            let mut flights = self.in_flight.lock();
            match flights.get(did) {
                Some(existing) => existing.clone(),
                None => self.start_flight(did, &mut flights),
            }
        };
        Self::join_flight(flight).await
    }

    fn start_flight(&self, did: &str, flights: &mut HashMap<String, Flight>) -> Flight {
        let (tx, rx) = watch::channel(None);
        flights.insert(did.to_string(), rx.clone());

        // Detached leader task (R2-P2-C): disconnecting callers cannot cancel this flight.
        let resolver = self.clone();
        let did_owned = did.to_string();
        let flights_map = Arc::clone(&self.in_flight);
        tokio::spawn(async move {
            struct InFlightGuard {
                map: Arc<Mutex<HashMap<String, Flight>>>,
                did: String,
            }
            impl Drop for InFlightGuard {
                fn drop(&mut self) {
                    self.map.lock().remove(&self.did);
                }
            }
            let _guard = InFlightGuard {
                map: flights_map,
                did: did_owned.clone(),
            };

            let res = resolver.fetch_and_verify_uncached(&did_owned).await;
            let flight_res: FlightResult = match &res {
                Ok(id) => Ok(Arc::clone(id)),
                Err(e) => Err(FlightError::from(e)),
            };
            let _ = tx.send(Some(flight_res));
        });

        rx
    }

    async fn join_flight(mut rx: Flight) -> Result<ResolvedDid, RelayError> {
        loop {
            if let Some(result) = rx.borrow().clone() {
                return result
                    .map(|identity| ResolvedDid {
                        identity,
                        from_cache: false,
                    })
                    .map_err(RelayError::from);
            }
            if rx.changed().await.is_err() {
                return Err(RelayError::DidResolutionUnavailable(
                    "DID resolution unavailable".to_string(),
                ));
            }
        }
    }

    async fn fetch_and_verify_uncached(
        &self,
        did: &str,
    ) -> Result<Arc<CachedDidIdentity>, RelayError> {
        let target = derive_did_fetch_target(did, self.allow_insecure_local_did)?;

        let (jsonl, witness_json) = {
            let _fetch_permit = tokio::time::timeout(
                self.semaphore_acquire_timeout,
                Arc::clone(&self.fetch_semaphore).acquire_owned(),
            )
            .await
            .map_err(|_| {
                RelayError::ServiceUnavailable("DID resolution busy; try again later".to_string())
            })?
            .map_err(|_| RelayError::Internal("fetch semaphore closed".to_string()))?;

            let addrs = resolve_and_validate_socket_addrs(&target).await?;
            let client = build_pinned_http_client(&target.host, &addrs, target.is_loopback_http)?;
            let jsonl = fetch_did_jsonl_bounded(&client, &target.url).await?;
            precheck_did_jsonl_bounds(&jsonl)?;
            let witness_json = if did_log_requires_witness(&jsonl) {
                let witness_url = derive_sibling_witness_url(&target.url).ok_or_else(|| {
                    RelayError::Unauthorized(
                        "cannot derive sibling did-witness.json URL".to_string(),
                    )
                })?;
                let raw = fetch_did_witness_bounded(&client, &witness_url).await?;
                Some(raw)
            } else {
                None
            };
            (jsonl, witness_json)
        };

        // Acquire an OWNED verify permit with bounded timeout (R2-P2-D) and move it INTO
        // `spawn_blocking` (R2-P1-A) so client disconnect can NEVER release the permit while
        // the blocking cryptographic task is still running!
        let verify_permit = tokio::time::timeout(
            self.semaphore_acquire_timeout,
            Arc::clone(&self.verify_semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| {
            RelayError::ServiceUnavailable("DID verification busy; try again later".to_string())
        })?
        .map_err(|_| RelayError::Internal("verify semaphore closed".to_string()))?;

        let did_owned = did.to_string();
        let now_i64 = i64::try_from(self.clock.now_unix_secs()).unwrap_or(i64::MAX);
        let compact = tokio::task::spawn_blocking(move || {
            let _permit = verify_permit;
            precheck_did_jsonl_bounds(&jsonl)?;
            let verified = verify_did_log(&did_owned, &jsonl, witness_json.as_deref(), now_i64)
                .map_err(|e| {
                    tracing::debug!(did = %did_owned, error = %e, "did:webvh verification failed");
                    RelayError::Unauthorized(
                        "did:webvh cryptographic verification failed".to_string(),
                    )
                })?;
            Ok::<CachedDidIdentity, RelayError>(CachedDidIdentity::from_verified_log(&verified))
        })
        .await
        .map_err(|e| RelayError::Internal(format!("did verify task join: {e}")))??;

        Ok(Arc::new(compact))
    }
}

/// Fast structural DoS pre-check run BEFORE any cryptographic verification (P1-2, R2-P1-A, R3-P1-A).
///
/// Enforces:
/// - Total bytes `<= MAX_DID_LOG_BYTES` (`1 MiB`)
/// - Non-empty line count in `1..=MAX_DID_LOG_ENTRIES` (`100`)
/// - `versionId <= 128` bytes, `state.id <= 1_024` bytes (`MAX_DID_LEN`)
/// - Each line is a JSON object with `1..=MAX_PROOFS_PER_ENTRY` (`16`) proofs, NO
///   duplicate `proofValue` strings within an entry, `proofValue <= 4_800` bytes, and
///   `proof.verificationMethod <= 6_144` bytes
/// - `state.verificationMethod` AND every verification-relationship array (`assertionMethod`,
///   `authentication`, `keyAgreement`, `capabilityInvocation`, `capabilityDelegation`) has
///   `<= MAX_VERIFICATION_METHODS_PER_ENTRY` (`32`) entries with NO duplicate string refs,
///   duplicate embedded `id`s, or duplicate embedded `publicKeyMultibase` values, and all
///   refs/`id`/`publicKeyMultibase` strings `<= 4_096` bytes.
pub fn precheck_did_jsonl_bounds(jsonl: &str) -> Result<(), RelayError> {
    if jsonl.len() > MAX_DID_LOG_BYTES {
        return Err(RelayError::Forbidden(
            "did:webvh log exceeds maximum size".to_string(),
        ));
    }

    let mut entry_count = 0usize;
    for raw_line in jsonl.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        entry_count += 1;
        if entry_count > MAX_DID_LOG_ENTRIES {
            return Err(RelayError::Forbidden(
                "did:webvh log exceeds maximum entry count".to_string(),
            ));
        }

        let obj: Value = serde_json::from_str(line)
            .map_err(|_| RelayError::Unauthorized("malformed did:webvh log entry".to_string()))?;
        let Some(map) = obj.as_object() else {
            return Err(RelayError::Unauthorized(
                "did:webvh log entry must be a JSON object".to_string(),
            ));
        };

        let Some(version_id) = map.get("versionId").and_then(Value::as_str) else {
            return Err(RelayError::Unauthorized(
                "did:webvh log entry missing versionId".to_string(),
            ));
        };
        if version_id.len() > MAX_VERSION_ID_LEN {
            return Err(RelayError::Forbidden(
                "did:webvh versionId exceeds maximum length".to_string(),
            ));
        }

        let Some(proofs) = map.get("proof").and_then(Value::as_array) else {
            return Err(RelayError::Unauthorized(
                "did:webvh log entry missing proof array".to_string(),
            ));
        };
        if proofs.is_empty() || proofs.len() > MAX_PROOFS_PER_ENTRY {
            return Err(RelayError::Forbidden(
                "did:webvh log entry exceeds proof count limit".to_string(),
            ));
        }
        let mut seen_proof_values: HashSet<&str> = HashSet::with_capacity(proofs.len());
        for proof in proofs {
            let Some(pv) = proof.get("proofValue").and_then(Value::as_str) else {
                return Err(RelayError::Unauthorized(
                    "did:webvh proof missing proofValue".to_string(),
                ));
            };
            if pv.len() > MAX_PROOF_VALUE_LEN {
                return Err(RelayError::Forbidden(
                    "did:webvh proofValue exceeds maximum length".to_string(),
                ));
            }
            if !seen_proof_values.insert(pv) {
                return Err(RelayError::Forbidden(
                    "duplicate proofValue in did:webvh entry".to_string(),
                ));
            }
            let Some(vm) = proof.get("verificationMethod").and_then(Value::as_str) else {
                return Err(RelayError::Unauthorized(
                    "did:webvh proof missing verificationMethod".to_string(),
                ));
            };
            if vm.len() > MAX_PROOF_VERIFICATION_METHOD_LEN {
                return Err(RelayError::Forbidden(
                    "did:webvh proof verificationMethod exceeds maximum length".to_string(),
                ));
            }
        }

        if let Some(state_obj) = map.get("state").and_then(Value::as_object) {
            if let Some(id_val) = state_obj.get("id") {
                let Some(state_id) = id_val.as_str() else {
                    return Err(RelayError::Unauthorized(
                        "did:webvh state.id must be a string".to_string(),
                    ));
                };
                if state_id.len() > MAX_DID_LEN {
                    return Err(RelayError::Forbidden(
                        "did:webvh state.id exceeds maximum length".to_string(),
                    ));
                }
            }
            if let Some(vm_val) = state_obj.get("verificationMethod") {
                let Some(vms) = vm_val.as_array() else {
                    return Err(RelayError::Unauthorized(
                        "did:webvh state.verificationMethod must be an array".to_string(),
                    ));
                };
                validate_vm_or_relationship_array(vms, false)?;
            }

            for rel_field in VERIFICATION_RELATIONSHIP_FIELDS {
                if let Some(rel_val) = state_obj.get(rel_field) {
                    let Some(items) = rel_val.as_array() else {
                        return Err(RelayError::Unauthorized(format!(
                            "did:webvh state.{rel_field} must be an array"
                        )));
                    };
                    validate_vm_or_relationship_array(items, true)?;
                }
            }
        }
    }

    if entry_count == 0 {
        return Err(RelayError::Unauthorized(
            "did:webvh log is empty".to_string(),
        ));
    }
    Ok(())
}

fn validate_vm_or_relationship_array(
    items: &[Value],
    allow_string_refs: bool,
) -> Result<(), RelayError> {
    if items.len() > MAX_VERIFICATION_METHODS_PER_ENTRY {
        return Err(RelayError::Forbidden(
            "did:webvh state exceeds verification method/relationship limit".to_string(),
        ));
    }
    let mut seen_refs: HashSet<&str> = HashSet::with_capacity(items.len());
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(items.len());
    let mut seen_pks: HashSet<&str> = HashSet::with_capacity(items.len());

    for item in items {
        match item {
            Value::String(s) if allow_string_refs => {
                if s.len() > MAX_VERIFICATION_METHOD_LEN {
                    return Err(RelayError::Forbidden(
                        "did:webvh verification relationship reference exceeds maximum length"
                            .to_string(),
                    ));
                }
                if !seen_refs.insert(s.as_str()) {
                    return Err(RelayError::Forbidden(
                        "duplicate verification relationship reference in did:webvh entry"
                            .to_string(),
                    ));
                }
            }
            Value::Object(obj) => {
                if let Some(id) = obj.get("id").and_then(Value::as_str) {
                    if id.len() > MAX_VERIFICATION_METHOD_LEN {
                        return Err(RelayError::Forbidden(
                            "did:webvh verificationMethod id exceeds maximum length".to_string(),
                        ));
                    }
                    if !seen_ids.insert(id) || (allow_string_refs && !seen_refs.insert(id)) {
                        return Err(RelayError::Forbidden(
                            "duplicate verificationMethod id in did:webvh entry".to_string(),
                        ));
                    }
                }
                if let Some(pk) = obj.get("publicKeyMultibase").and_then(Value::as_str) {
                    if pk.len() > MAX_PUBLIC_KEY_MULTIBASE_LEN {
                        return Err(RelayError::Forbidden(
                            "did:webvh publicKeyMultibase exceeds maximum length".to_string(),
                        ));
                    }
                    if !seen_pks.insert(pk) {
                        return Err(RelayError::Forbidden(
                            "duplicate verificationMethod key in did:webvh entry".to_string(),
                        ));
                    }
                }
            }
            _ => {
                return Err(RelayError::Unauthorized(
                    "invalid item type in did:webvh verification array".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Validated fetch target derived from a `did:webvh` identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidFetchTarget {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub is_loopback_http: bool,
}

/// Derive and validate the `did.jsonl` URL for `did` under the configured SSRF policy.
/// Never reflects forbidden IP literals or internal hosts back in error messages (P2-6).
pub fn derive_did_fetch_target(
    did: &str,
    allow_insecure_local_did: bool,
) -> Result<DidFetchTarget, RelayError> {
    if did.len() > MAX_DID_LEN {
        return Err(RelayError::BadRequest(
            "invalid did:webvh identifier".to_string(),
        ));
    }

    let parsed = ParsedWebvhDid::parse(did)
        .map_err(|_| RelayError::BadRequest("invalid did:webvh identifier".to_string()))?;

    let https_url_str = parsed.to_https_log_url();
    let mut url = reqwest::Url::parse(&https_url_str)
        .map_err(|_| RelayError::BadRequest("invalid derived did:webvh URL".to_string()))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(RelayError::Forbidden(
            "DID host rejected by relay security policy".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(RelayError::Forbidden(
            "DID host rejected by relay security policy".to_string(),
        ));
    }

    let host_str = url
        .host_str()
        .ok_or_else(|| RelayError::BadRequest("did:webvh URL missing host".to_string()))?
        .to_string();
    let host_unbracketed = host_str.trim_start_matches('[').trim_end_matches(']');

    let is_explicit_loopback_host = is_loopback_hostname_or_ip(host_unbracketed);

    if allow_insecure_local_did && is_explicit_loopback_host {
        let _ = url.set_scheme("http");
        let port = url.port_or_known_default().unwrap_or(80);
        return Ok(DidFetchTarget {
            url: url.into(),
            host: host_unbracketed.to_string(),
            port,
            is_loopback_http: true,
        });
    }

    if url.scheme() != "https" {
        return Err(RelayError::Forbidden(
            "DID host rejected by relay security policy".to_string(),
        ));
    }

    if host_unbracketed.parse::<IpAddr>().is_ok() {
        tracing::warn!(host = %host_str, "SSRF guard rejected IP-literal did:webvh host");
        return Err(RelayError::Forbidden(
            "DID host rejected by relay security policy".to_string(),
        ));
    }

    if is_forbidden_hostname(&host_str) {
        tracing::warn!(host = %host_str, "SSRF guard rejected local/internal did:webvh host");
        return Err(RelayError::Forbidden(
            "DID host rejected by relay security policy".to_string(),
        ));
    }

    let port = url.port_or_known_default().unwrap_or(443);
    Ok(DidFetchTarget {
        url: url.into(),
        host: host_str,
        port,
        is_loopback_http: false,
    })
}

fn is_loopback_hostname_or_ip(host_unbracketed: &str) -> bool {
    if host_unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Return `true` iff `ip` is a globally routable public unicast address.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return false;
    }
    if a == 0 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a >= 240 {
        return false;
    }
    true
}

fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return false;
    }
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    if segs[0] == 0x2002 {
        return false;
    }
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    true
}

fn is_forbidden_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        return true;
    }
    matches!(
        lower.as_str(),
        "localhost" | "ip6-localhost" | "ip6-loopback" | "metadata.google.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".localdomain")
}

async fn resolve_and_validate_socket_addrs(
    target: &DidFetchTarget,
) -> Result<Vec<SocketAddr>, RelayError> {
    let lookup_res = tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await;

    let resolved: Vec<SocketAddr> = match lookup_res {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            tracing::warn!(host = %target.host, error = %e, "DNS resolution failed for did:webvh host");
            return Err(RelayError::DidResolutionUnavailable(
                "DID resolution unavailable".to_string(),
            ));
        }
        Err(_) => {
            tracing::warn!(host = %target.host, "DNS resolution timed out for did:webvh host");
            return Err(RelayError::DidResolutionUnavailable(
                "DID resolution unavailable".to_string(),
            ));
        }
    };

    if resolved.is_empty() {
        tracing::warn!(host = %target.host, "DNS returned no addresses for did:webvh host");
        return Err(RelayError::DidResolutionUnavailable(
            "DID resolution unavailable".to_string(),
        ));
    }

    for addr in &resolved {
        if target.is_loopback_http {
            if !addr.ip().is_loopback() {
                tracing::warn!(
                    host = %target.host,
                    ip = %addr.ip(),
                    "SSRF guard blocked non-loopback address in local DID mode"
                );
                return Err(RelayError::Forbidden(
                    "DID host rejected by relay security policy".to_string(),
                ));
            }
        } else if !is_globally_routable_ip(addr.ip()) {
            tracing::warn!(
                host = %target.host,
                ip = %addr.ip(),
                "SSRF guard blocked non-public resolved DID address"
            );
            return Err(RelayError::Forbidden(
                "DID host rejected by relay security policy".to_string(),
            ));
        }
    }
    Ok(resolved)
}

fn build_pinned_http_client(
    host: &str,
    addrs: &[SocketAddr],
    is_loopback_http: bool,
) -> Result<reqwest::Client, RelayError> {
    layr0_sdk::install_pq_tls_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, addrs)
        .connect_timeout(FETCH_TIMEOUT)
        .timeout(FETCH_TIMEOUT);
    if !is_loopback_http {
        builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
    }
    builder
        .build()
        .map_err(|e| RelayError::Internal(format!("build did:webvh HTTP client: {e}")))
}

/// Fetch a `did.jsonl` payload over HTTP(S), refusing redirects, non-200 statuses,
/// bodies exceeding [`MAX_DID_LOG_BYTES`] (`1 MiB`), and invalid UTF-8.
pub async fn fetch_did_jsonl_bounded(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, RelayError> {
    fetch_bounded_utf8_document(
        client,
        url,
        "application/jsonl+json, text/plain",
        "did.jsonl",
    )
    .await
}

/// Fetch a sibling `did-witness.json` payload over HTTP(S) under the exact same guards
/// (no redirects, exact HTTP 200 OK, [`MAX_DID_LOG_BYTES`] cap, valid UTF-8).
async fn fetch_did_witness_bounded(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, RelayError> {
    fetch_bounded_utf8_document(client, url, "application/json", "did-witness.json").await
}

async fn fetch_bounded_utf8_document(
    client: &reqwest::Client,
    url: &str,
    accept: &str,
    label: &str,
) -> Result<String, RelayError> {
    let mut resp = client
        .get(url)
        .header("Accept", accept)
        .send()
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, label = %label, "did:webvh HTTP fetch failed");
            RelayError::DidResolutionUnavailable("DID resolution unavailable".to_string())
        })?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(RelayError::Forbidden(
            "DID host redirect rejected by relay security policy".to_string(),
        ));
    }
    if status.is_client_error() {
        return Err(RelayError::Unauthorized(
            "DID document could not be retrieved".to_string(),
        ));
    }
    if status.is_server_error() {
        return Err(RelayError::DidResolutionUnavailable(
            "DID resolution unavailable".to_string(),
        ));
    }
    if status != reqwest::StatusCode::OK {
        return Err(RelayError::Unauthorized(
            "DID document could not be retrieved".to_string(),
        ));
    }

    if resp
        .content_length()
        .is_some_and(|len| len > MAX_DID_LOG_BYTES as u64)
    {
        return Err(RelayError::Forbidden(
            "did:webvh log exceeds maximum size".to_string(),
        ));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        tracing::warn!(error = %e, label = %label, "error reading did:webvh body");
        RelayError::DidResolutionUnavailable("DID resolution unavailable".to_string())
    })? {
        if chunk.len() > MAX_DID_LOG_BYTES.saturating_sub(bytes.len()) {
            return Err(RelayError::Forbidden(
                "did:webvh log exceeds maximum size".to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    String::from_utf8(bytes)
        .map_err(|_| RelayError::Unauthorized("did:webvh log is not valid UTF-8".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_sdk::identity_v2::IdentityV2;
    use layr0_sdk::webvh::sha256_multihash_b58;

    /// A valid `did:key` for the fake proofs in malformed logs.
    fn fresh_did_key() -> String {
        layr0_core::identity::SigningIdentity::generate().to_did_key()
    }

    fn sample_scid() -> String {
        sha256_multihash_b58(b"test-scid-seed")
    }

    #[test]
    fn ip_ssrf_guard_blocks_all_non_public_and_special_ranges() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!is_globally_routable_ip(parsed), "{ip} must be blocked");
        }

        for ip in [
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
            "3fff:fff::1",
            "5f00::1",
            "100::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:10.0.0.1",
            "::127.0.0.1",
            "ff02::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!is_globally_routable_ip(parsed), "{ip} must be blocked");
        }

        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(is_globally_routable_ip(parsed), "{ip} must be allowed");
        }
    }

    #[test]
    fn derive_target_rejects_ssrf_hosts_and_oversized_dids_without_leaking_ips() {
        let scid = sample_scid();
        for host in [
            "127.0.0.1",
            "127.0.0.1%3A8080",
            "169.254.169.254",
            "10.0.0.1",
            "2130706433",
            "0x7f000001",
            "[::1]",
            "localhost",
            "localhost%3A8080",
            "foo.localhost",
            "printer.local",
            "metadata.google.internal",
            "intranet",
        ] {
            let did = format!("did:webvh:{scid}:{host}:agents:alice");
            let err = derive_did_fetch_target(&did, false).unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains("127.0.0.1")
                    && !msg.contains("10.0.0.1")
                    && !msg.contains("169.254.169.254")
                    && !msg.contains("localhost"),
                "error message must not leak host/IP literal: {msg}"
            );
        }

        // > MAX_DID_LEN rejected fail-closed (R2-P2-E).
        let huge_did = format!("did:webvh:{scid}:example.com:{}", "a".repeat(MAX_DID_LEN));
        assert!(matches!(
            derive_did_fetch_target(&huge_did, false),
            Err(RelayError::BadRequest(_))
        ));

        let ok_did = format!("did:webvh:{scid}:directory.layr0.dev:agents:alice");
        let target = derive_did_fetch_target(&ok_did, false).unwrap();
        assert_eq!(
            target.url,
            "https://directory.layr0.dev/agents/alice/did.jsonl"
        );
        assert!(!target.is_loopback_http);
    }

    #[test]
    fn derive_target_loopback_opt_in_allows_only_loopback_not_private_ips() {
        let scid = sample_scid();

        let local = derive_did_fetch_target(
            &format!("did:webvh:{scid}:127.0.0.1%3A9999:agents:alice"),
            true,
        )
        .unwrap();
        assert_eq!(local.url, "http://127.0.0.1:9999/agents/alice/did.jsonl");
        assert!(local.is_loopback_http);

        let meta =
            derive_did_fetch_target(&format!("did:webvh:{scid}:169.254.169.254:latest"), true);
        assert!(matches!(meta, Err(RelayError::Forbidden(_))));
    }

    #[test]
    fn did_lru_cache_evicts_by_count_bytes_and_ttl() {
        let id1 = IdentityV2::create(
            "example.com",
            &["agents", "a1"],
            None,
            "2026-12-09T12:00:00Z",
        )
        .unwrap();
        let id2 = IdentityV2::create(
            "example.com",
            &["agents", "a2"],
            None,
            "2026-12-09T12:00:00Z",
        )
        .unwrap();
        let id3 = IdentityV2::create(
            "example.com",
            &["agents", "a3"],
            None,
            "2026-12-09T12:00:00Z",
        )
        .unwrap();

        let c1 = Arc::new(CachedDidIdentity::from_verified_log(id1.verified_log()));
        let c2 = Arc::new(CachedDidIdentity::from_verified_log(id2.verified_log()));
        let c3 = Arc::new(CachedDidIdentity::from_verified_log(id3.verified_log()));

        assert!(c1.estimated_bytes() < 4_096);

        let mut cache = DidLruCache::new(2, 1024 * 1024, 60);
        cache.insert(Arc::clone(&c1), 1_000);
        cache.insert(Arc::clone(&c2), 1_001);

        assert!(cache.get(id1.did(), 1_002).is_some());
        cache.insert(Arc::clone(&c3), 1_003);

        assert!(cache.get(id1.did(), 1_004).is_some());
        assert!(cache.get(id3.did(), 1_004).is_some());
        assert!(cache.get(id2.did(), 1_004).is_none());

        assert!(cache.get(id1.did(), 1_060).is_none());
        assert!(cache.get(id3.did(), 1_063).is_none());

        let single_budget = c1.estimated_bytes() + c1.did.len() + 64;
        let mut byte_cache = DidLruCache::new(100, single_budget, 60);
        byte_cache.insert(Arc::clone(&c1), 2_000);
        assert_eq!(byte_cache.len(), 1);
        byte_cache.insert(Arc::clone(&c2), 2_001);
        assert_eq!(byte_cache.len(), 1);
        assert!(byte_cache.total_bytes() <= single_budget);
        assert!(byte_cache.get(id1.did(), 2_002).is_none());
        assert!(byte_cache.get(id2.did(), 2_002).is_some());
    }

    #[test]
    fn precheck_rejects_excessive_proofs_and_1000_duplicate_assertion_methods_fast() {
        // 500 proofs
        let mut proofs = Vec::with_capacity(500);
        for _ in 0..500 {
            proofs.push(serde_json::json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofValue": "zSameDuplicateProofValue"
            }));
        }
        let line = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": { "id": "did:webvh:test:example.com" },
            "proof": proofs
        })
        .to_string();
        let start = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&line),
            Err(RelayError::Forbidden(_))
        ));
        assert!(start.elapsed() < Duration::from_millis(50));

        // 1,000 duplicate assertionMethod refs (R2-P1-A)
        let dup_refs: Vec<&str> = vec!["did:webvh:test:example.com#pq-1"; 1_000];
        let dup_line = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": {
                "id": "did:webvh:test:example.com",
                "assertionMethod": dup_refs
            },
            "proof": [{
                "verificationMethod": "did:key:z6MkTest",
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        let start = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&dup_line),
            Err(RelayError::Forbidden(_))
        ));
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "1,000-ref assertionMethod log must be rejected in < 50ms"
        );

        // Even 2 duplicate refs in any verification relationship (e.g. keyAgreement) MUST fail!
        let small_dup = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": {
                "id": "did:webvh:test:example.com",
                "keyAgreement": ["did:webvh:test:example.com#x1", "did:webvh:test:example.com#x1"]
            },
            "proof": [{
                "verificationMethod": "did:key:z6MkTest",
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        assert!(matches!(
            precheck_did_jsonl_bounds(&small_dup),
            Err(RelayError::Forbidden(_))
        ));
    }

    #[test]
    fn oversized_base58_fields_fail_fast_in_precheck_and_decoders() {
        use layr0_core::identity::keypair::{decode_did_key, VerifyingKeyAny};
        use layr0_sdk::webvh::scid::validate_sha256_multihash_b58;
        use layr0_sdk::webvh::verify_eddsa_jcs_2022_proof;

        // 240 KiB base58 payload — would burn multiple seconds in O(N^2) bs58::decode if unguarded.
        let bomb = "z".repeat(240_000);

        // 1. versionId
        let bad_version_id = serde_json::json!({
            "versionId": format!("1-{bomb}"),
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": { "id": "did:webvh:test:example.com" },
            "proof": [{
                "verificationMethod": "did:key:z6MkTest",
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        let t = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&bad_version_id),
            Err(RelayError::Forbidden(_))
        ));
        assert!(validate_sha256_multihash_b58(&bomb).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "versionId bomb took {:?}",
            t.elapsed()
        );

        // 2. state.id SCID
        let bad_state_id = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": { "id": format!("did:webvh:{bomb}:example.com") },
            "proof": [{
                "verificationMethod": "did:key:z6MkTest",
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        let t = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&bad_state_id),
            Err(RelayError::Forbidden(_))
        ));
        assert!(ParsedWebvhDid::parse(&format!("did:webvh:{bomb}:example.com")).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "state.id SCID bomb took {:?}",
            t.elapsed()
        );

        // 3. proofValue
        let bad_proof_val = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": { "id": "did:webvh:test:example.com" },
            "proof": [{
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofPurpose": "assertionMethod",
                "verificationMethod": fresh_did_key(),
                "proofValue": format!("z{bomb}")
            }]
        })
        .to_string();
        let t = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&bad_proof_val),
            Err(RelayError::Forbidden(_))
        ));
        let proof_json = serde_json::json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "proofPurpose": "assertionMethod",
            "verificationMethod": fresh_did_key(),
            "proofValue": format!("z{bomb}")
        });
        assert!(verify_eddsa_jcs_2022_proof(&serde_json::json!({}), &proof_json).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "proofValue bomb took {:?}",
            t.elapsed()
        );

        // 4. publicKeyMultibase
        let bad_pk = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": {
                "id": "did:webvh:test:example.com",
                "verificationMethod": [{
                    "id": "did:webvh:test:example.com#pq-1",
                    "type": "Multikey",
                    "publicKeyMultibase": format!("z{bomb}")
                }]
            },
            "proof": [{
                "verificationMethod": "did:key:z6MkTest",
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        let t = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&bad_pk),
            Err(RelayError::Forbidden(_))
        ));
        assert!(VerifyingKeyAny::from_multibase(&format!("z{bomb}")).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "publicKeyMultibase bomb took {:?}",
            t.elapsed()
        );

        // 5. proof verificationMethod
        let bad_vm = serde_json::json!({
            "versionId": "1-abc",
            "versionTime": "2026-12-09T12:00:00Z",
            "parameters": {},
            "state": { "id": "did:webvh:test:example.com" },
            "proof": [{
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofPurpose": "assertionMethod",
                "verificationMethod": format!("did:key:z{bomb}"),
                "proofValue": "zValidLookingSingleProof"
            }]
        })
        .to_string();
        let t = std::time::Instant::now();
        assert!(matches!(
            precheck_did_jsonl_bounds(&bad_vm),
            Err(RelayError::Forbidden(_))
        ));
        assert!(decode_did_key(&format!("did:key:z{bomb}")).is_err());
        assert!(KeyIdMultihash::from_base58(&bomb).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "proof verificationMethod bomb took {:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn owned_verify_permit_remains_held_after_caller_drops() {
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let caller = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                let _ = started_tx.send(());
                let _ = release_rx.blocking_recv();
            })
            .await
        });

        started_rx.await.unwrap();
        // Simulate client disconnect by aborting the awaiting async caller!
        caller.abort();
        tokio::task::yield_now().await;

        // Permit MUST still be held by the running blocking thread (0 available permits).
        assert_eq!(sem.available_permits(), 0);

        // Once the blocking task finishes, the permit is released cleanly.
        let _ = release_tx.send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while sem.available_permits() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    async fn relay_did_resolver_lazily_fetches_sibling_witness_and_fails_closed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use layr0_core::identity::SigningIdentity;
        use layr0_sdk::webvh::{
            create_initial_entry, serialize_did_jsonl, sign_eddsa_jcs_2022, PreRotatedUpdateKey,
            WitnessDescriptor, WitnessFileEntry, WitnessParameter,
        };

        let spawn_did_host = |witness_param: Option<WitnessParameter>,
                              witness_status: &'static str,
                              witness_hdrs: &'static str,
                              witness_body_override: Option<Vec<u8>>,
                              signer: Option<SigningIdentity>| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let k1 = PreRotatedUpdateKey::generate();
            let k2 = PreRotatedUpdateKey::generate();
            let state = serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:relay-peer")
            });
            let (did, entry1, _) = create_initial_entry(
                &state,
                k1,
                &k2,
                "2026-12-08T10:00:00Z",
                false,
                witness_param,
            )
            .unwrap();
            let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry1)).unwrap();
            let witness_body = match witness_body_override {
                Some(b) => b,
                None => match signer {
                    Some(ref w) => {
                        let doc = serde_json::json!({ "versionId": entry1.version_id });
                        let proof = serde_json::to_value(
                            sign_eddsa_jcs_2022(w, &doc, "2026-12-08T10:00:01Z").unwrap(),
                        )
                        .unwrap();
                        serde_json::to_vec(&vec![WitnessFileEntry {
                            version_id: entry1.version_id.clone(),
                            proof: vec![proof],
                        }])
                        .unwrap()
                    }
                    None => Vec::new(),
                },
            };

            let log_hits = Arc::new(AtomicUsize::new(0));
            let wit_hits = Arc::new(AtomicUsize::new(0));
            let lh = Arc::clone(&log_hits);
            let wh = Arc::clone(&wit_hits);
            let lb = jsonl.into_bytes();

            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let lb = lb.clone();
                    let wb = witness_body.clone();
                    let lh = Arc::clone(&lh);
                    let wh = Arc::clone(&wh);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, hdrs, body) = match path {
                            "/agents/relay-peer/did.jsonl" => {
                                lh.fetch_add(1, Ordering::SeqCst);
                                ("200 OK", "", lb)
                            }
                            "/agents/relay-peer/did-witness.json" => {
                                wh.fetch_add(1, Ordering::SeqCst);
                                (witness_status, witness_hdrs, wb)
                            }
                            _ => ("404 Not Found", "", b"nope".to_vec()),
                        };
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{hdrs}Connection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.write_all(&body).await;
                        let _ = s.shutdown().await;
                    });
                }
            });

            (did, log_hits, wit_hits)
        };

        let resolver = DidResolver::new(
            64,
            1024 * 1024,
            60,
            Duration::from_secs(2),
            true,
            Arc::new(crate::config::SystemClock),
        );

        // 1. Unwitnessed DID makes 1 request and 0 witness requests.
        let (did_unwit, lh, wh) =
            spawn_did_host(None, "500 Internal Server Error", "", None, None).await;
        let resolved = resolver
            .resolve_without_caching(&did_unwit)
            .await
            .expect("unwitnessed DID should resolve in relay");
        assert_eq!(resolved.identity.did, did_unwit);
        assert_eq!(lh.load(Ordering::SeqCst), 1);
        assert_eq!(wh.load(Ordering::SeqCst), 0);

        // 2. Witnessed DID with valid sibling did-witness.json makes 2 requests and resolves.
        let w1 = SigningIdentity::generate();
        let wp = WitnessParameter {
            threshold: 1,
            witnesses: vec![WitnessDescriptor {
                id: w1.to_did_key(),
                weight: 1,
            }],
        };
        let (did_wit, lh, wh) =
            spawn_did_host(Some(wp.clone()), "200 OK", "", None, Some(w1)).await;
        let resolved = resolver
            .resolve_without_caching(&did_wit)
            .await
            .expect("witnessed DID with valid sibling should resolve in relay");
        assert_eq!(resolved.identity.did, did_wit);
        assert_eq!(lh.load(Ordering::SeqCst), 1);
        assert_eq!(wh.load(Ordering::SeqCst), 1);

        // 3. Witnessed DID with missing (404), redirected (302), or non-200 (201) fails closed.
        let (did_404, _, wh404) =
            spawn_did_host(Some(wp.clone()), "404 Not Found", "", Some(vec![]), None).await;
        assert!(resolver.resolve_without_caching(&did_404).await.is_err());
        assert_eq!(wh404.load(Ordering::SeqCst), 1);

        let (did_redir, _, wh_redir) = spawn_did_host(
            Some(wp.clone()),
            "302 Found",
            "Location: /other\r\n",
            Some(vec![]),
            None,
        )
        .await;
        assert!(matches!(
            resolver.resolve_without_caching(&did_redir).await,
            Err(RelayError::Forbidden(_))
        ));
        assert_eq!(wh_redir.load(Ordering::SeqCst), 1);

        let (did_201, _, _) =
            spawn_did_host(Some(wp), "201 Created", "", Some(b"[]".to_vec()), None).await;
        assert!(resolver.resolve_without_caching(&did_201).await.is_err());
    }

    #[test]
    fn precheck_accepts_mldsa65_webvh_log_and_rejects_oversized_proof_fields() {
        use layr0_core::identity::MlDsa65KeyPair;
        use layr0_sdk::webvh::{create_initial_entry, serialize_did_jsonl, PreRotatedUpdateKey};

        let assertion_kp = MlDsa65KeyPair::generate().unwrap();
        let state = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": "did:webvh:{SCID}:example.com:agents:pq-relay",
            "verificationMethod": [{
                "id": "did:webvh:{SCID}:example.com:agents:pq-relay#pq-1",
                "type": "Multikey",
                "controller": "did:webvh:{SCID}:example.com:agents:pq-relay",
                "publicKeyMultibase": assertion_kp.public_key().to_multibase(),
            }],
            "assertionMethod": ["did:webvh:{SCID}:example.com:agents:pq-relay#pq-1"],
        });
        let k1 = PreRotatedUpdateKey::generate_mldsa65().unwrap();
        let k2 = PreRotatedUpdateKey::generate_mldsa65().unwrap();
        let (did, entry, _) =
            create_initial_entry(&state, k1, &k2, "2026-12-31T00:00:00Z", true, None).unwrap();
        let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry)).unwrap();

        precheck_did_jsonl_bounds(&jsonl)
            .expect("pure ML-DSA-65 did:webvh log must pass relay structural precheck");
        let now = layr0_sdk::webvh::parse_utc_iso8601("2026-12-31T00:01:00Z").unwrap();
        let verified = verify_did_log(&did, &jsonl, None, now)
            .expect("pure ML-DSA-65 did:webvh log must verify cleanly");
        assert!(verified.uses_pq_update_keys());

        // Oversized proofValue (> MAX_PROOF_VALUE_LEN) must still fail closed with Forbidden.
        let mut oversized_pv = entry.clone();
        oversized_pv.proof[0]["proofValue"] =
            serde_json::json!(format!("z{}", "A".repeat(MAX_PROOF_VALUE_LEN)));
        let oversized_pv_jsonl = serialize_did_jsonl(&[oversized_pv]).unwrap();
        assert!(matches!(
            precheck_did_jsonl_bounds(&oversized_pv_jsonl),
            Err(RelayError::Forbidden(_))
        ));

        // Oversized proof.verificationMethod (> MAX_PROOF_VERIFICATION_METHOD_LEN) must fail closed.
        let mut oversized_vm = entry;
        oversized_vm.proof[0]["verificationMethod"] = serde_json::json!(format!(
            "did:key:z{}",
            "A".repeat(MAX_PROOF_VERIFICATION_METHOD_LEN)
        ));
        let oversized_vm_jsonl = serialize_did_jsonl(&[oversized_vm]).unwrap();
        assert!(matches!(
            precheck_did_jsonl_bounds(&oversized_vm_jsonl),
            Err(RelayError::Forbidden(_))
        ));
    }
}
