use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use parking_lot::{Mutex, RwLock};
use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::kdf::V2HybridSecrets;
use crate::crypto::pq::{self, MlKem768DecapsulationKey};
use crate::crypto::replay::ReplayWindow;
use crate::crypto::{aead, kdf, mac};
use crate::error::ProofNetError;
use crate::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, COOKIE_SIZE, HANDSHAKE_CONFIRM_BLOCK_SIZE,
    WIRE_FEATURE_MESSAGE_CONTRACT, WIRE_VERSION_1, WIRE_VERSION_2, WIRE_VERSION_BIT_V2,
};
use crate::types::{Counter, KeyPair, KeyPhase, ReceiverIndex, SessionState};

/// Maximum counter value before forced rekey (2^60).
pub const COUNTER_REKEY_LIMIT: u64 = 1u64 << 60;

/// Counter threshold for warning / force-rekey action (90% of limit).
const COUNTER_FORCE_REKEY_THRESHOLD: u64 = COUNTER_REKEY_LIMIT - (COUNTER_REKEY_LIMIT / 10);

/// Upgrade deadline: 10 seconds from session creation.
const UPGRADE_DEADLINE: Duration = Duration::from_secs(10);

/// Rekey deadline: 10 seconds from rekey initiation.
const REKEY_DEADLINE: Duration = Duration::from_secs(10);

/// Rekey interval: 120 seconds from last upgrade/rekey completion.
const REKEY_INTERVAL: Duration = Duration::from_secs(120);

/// Old key retention period: 5 seconds after rekey completes.
const OLD_KEY_RETENTION: Duration = Duration::from_secs(5);

/// Session lifetime: 180 seconds total.
const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// Maximum rekey retries before giving up.
const MAX_REKEY_RETRIES: u32 = 3;

/// Clock abstraction for deterministic simulation and testing.
///
/// Production code uses [`SystemClock`] (`Instant::now()` / `SystemTime::now()`).
pub trait SessionClock: Send + Sync {
    /// Monotonic instant used for session deadlines, rekey intervals, and old-key retention.
    fn monotonic_now(&self) -> Instant;
    /// Wall-clock microseconds since `UNIX_EPOCH` used to seed wire v2 handshake counters.
    fn unix_micros(&self) -> u64;
}

/// Default production clock backed by `Instant::now()` and `SystemTime::now()`.
#[derive(Debug, Default)]
pub struct SystemClock;

impl SessionClock for SystemClock {
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    fn unix_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros().min(u64::MAX as u128) as u64)
            .unwrap_or(1)
    }
}

/// Process-wide strictly monotonic counter for direct `Session` wire v2 `0x07` calls.
///
/// Seeded from wall-clock microseconds since `UNIX_EPOCH` so counters stay
/// strictly monotonic across back-to-back calls within the same microsecond.
static LAST_V2_HANDSHAKE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Diagnostic counter tracking how many times `expire_stale_unconfirmed_rekey`
/// dropped an unconfirmed responder rekey epoch (P2-A desync observability).
static UNCONFIRMED_REKEY_EXPIRED_COUNT: AtomicU64 = AtomicU64::new(0);

/// Total number of unconfirmed v2 rekey epochs expired by
/// [`Session::expire_stale_unconfirmed_rekey`].
pub fn unconfirmed_rekey_expired_count() -> u64 {
    UNCONFIRMED_REKEY_EXPIRED_COUNT.load(Ordering::Relaxed)
}

/// Allocate the next strictly monotonic wire v2 handshake counter from `slot`
/// seeded by `raw_now_us`.
///
/// Refuses to emit (`Err(ProofNetError::CounterExhausted)`) instead of silently
/// clamping at `COUNTER_REKEY_LIMIT - 1` (`2^60 - 1`, P2-E).
pub(crate) fn next_v2_handshake_counter_from(
    slot: &AtomicU64,
    raw_now_us: u64,
) -> Result<Counter, ProofNetError> {
    if raw_now_us >= COUNTER_REKEY_LIMIT {
        return Err(ProofNetError::CounterExhausted);
    }
    let now_us = raw_now_us.max(1);
    loop {
        let prev = slot.load(Ordering::Acquire);
        if prev >= COUNTER_REKEY_LIMIT - 1 {
            return Err(ProofNetError::CounterExhausted);
        }
        let next = now_us.max(prev + 1);
        debug_assert!(
            next > prev,
            "v2 handshake counter must strictly increase (prev={prev}, next={next})"
        );
        debug_assert!(next < COUNTER_REKEY_LIMIT);
        if slot
            .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(Counter(next));
        }
    }
}

pub(crate) fn next_v2_handshake_counter() -> Result<Counter, ProofNetError> {
    next_v2_handshake_counter_from(&LAST_V2_HANDSHAKE_COUNTER, SystemClock.unix_micros())
}

/// Validated session timing configuration.
///
/// Enforces the constraint graph at construction:
/// - `session_lifetime > rekey_interval + rekey_deadline * max_rekey_retries`
///   (rekey cycle must complete within session lifetime)
/// - `rekey_interval > upgrade_deadline`
///   (upgrade must complete before first scheduled rekey)
/// - All durations must be positive
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub upgrade_deadline: Duration,
    pub rekey_deadline: Duration,
    pub rekey_interval: Duration,
    pub old_key_retention: Duration,
    pub session_lifetime: Duration,
    pub max_rekey_retries: u32,
}

impl SessionConfig {
    /// Create a new session config, validating the constraint graph.
    pub fn new(
        upgrade_deadline: Duration,
        rekey_deadline: Duration,
        rekey_interval: Duration,
        old_key_retention: Duration,
        session_lifetime: Duration,
        max_rekey_retries: u32,
    ) -> crate::error::Result<Self> {
        // Sanity checks
        if session_lifetime.is_zero() {
            return Err(ProofNetError::InvalidSessionConfig(
                "session_lifetime must be > 0".into(),
            ));
        }
        if rekey_interval.is_zero() {
            return Err(ProofNetError::InvalidSessionConfig(
                "rekey_interval must be > 0".into(),
            ));
        }

        // Constraint: rekey_interval > upgrade_deadline
        if rekey_interval <= upgrade_deadline {
            return Err(ProofNetError::InvalidSessionConfig(format!(
                "rekey_interval ({:?}) must be > upgrade_deadline ({:?})",
                rekey_interval, upgrade_deadline
            )));
        }

        // Constraint: session_lifetime > rekey_interval + rekey_deadline * max_rekey_retries
        // Use checked arithmetic to avoid overflow with adversarial inputs.
        let rekey_cycle = rekey_deadline
            .checked_mul(max_rekey_retries)
            .and_then(|d| rekey_interval.checked_add(d))
            .ok_or_else(|| {
                ProofNetError::InvalidSessionConfig(
                    "rekey_deadline * max_rekey_retries overflows Duration".into(),
                )
            })?;
        if session_lifetime <= rekey_cycle {
            return Err(ProofNetError::InvalidSessionConfig(
                format!(
                    "session_lifetime ({:?}) must be > rekey_interval + rekey_deadline * max_rekey_retries ({:?})",
                    session_lifetime, rekey_cycle
                ),
            ));
        }

        Ok(Self {
            upgrade_deadline,
            rekey_deadline,
            rekey_interval,
            old_key_retention,
            session_lifetime,
            max_rekey_retries,
        })
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self::new(
            UPGRADE_DEADLINE,
            REKEY_DEADLINE,
            REKEY_INTERVAL,
            OLD_KEY_RETENTION,
            SESSION_LIFETIME,
            MAX_REKEY_RETRIES,
        )
        .expect("default SessionConfig constants must satisfy constraint graph")
    }
}

/// Keys + epoch + the send counter and the peer's receiver index that belong to them.
///
/// Counter allocation, key read and index read must draw from the SAME instance so a
/// rekey swap cannot straddle them. The three-separate-reads recipe
/// (read epoch, alloc counter, read keys) is forbidden.
pub struct EpochState {
    keys: KeyPair,
    phase: KeyPhase,
    counter: AtomicU64,
    replay: Mutex<ReplayWindow>,
    /// Where the peer looks up these keys, or `NONE` until it is learned.
    their_receiver_index: AtomicU32,
}

impl EpochState {
    fn new(keys: KeyPair, phase: KeyPhase, their_receiver_index: ReceiverIndex) -> Arc<Self> {
        Arc::new(Self {
            keys,
            phase,
            counter: AtomicU64::new(0),
            replay: Mutex::new(ReplayWindow::new(phase)),
            their_receiver_index: AtomicU32::new(their_receiver_index.0),
        })
    }

    fn their_receiver_index(&self) -> ReceiverIndex {
        ReceiverIndex(self.their_receiver_index.load(Ordering::Acquire))
    }

    fn next_counter(&self) -> Option<Counter> {
        loop {
            let current = self.counter.load(Ordering::Acquire);
            if current >= COUNTER_REKEY_LIMIT {
                return None;
            }
            match self.counter.compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(val) => return Some(Counter(val)),
                Err(_) => continue,
            }
        }
    }
}

/// A send counter bound to the key epoch it was allocated under.
pub struct SendToken {
    pub keys: KeyPair,
    pub phase: KeyPhase,
    pub counter: Counter,
    /// The peer's receiver index for `keys`, or [`ReceiverIndex::NONE`] until it is learned.
    pub their_receiver_index: ReceiverIndex,
}

/// Guard that derefs to the current epoch's `KeyPair`.
pub struct KeysGuard {
    epoch: Arc<EpochState>,
}

impl Deref for KeysGuard {
    type Target = KeyPair;
    fn deref(&self) -> &KeyPair {
        &self.epoch.keys
    }
}

/// Action the caller should take based on deadline checks.
#[derive(Debug, Eq, PartialEq)]
pub enum SessionAction {
    None,
    UpgradeDeadlineExpired,
    /// A rekey attempt timed out while retries remain; caller should emit a
    /// fresh rekey retry. `retries_remaining` is the number of additional
    /// retries left after this retry (`0` on the final retry attempt). Once
    /// that final retry also times out, [`Self::SessionExpired`] is returned.
    RekeyDeadlineExpired {
        retries_remaining: u32,
    },
    ForceRekey,
    CleanupOldKeys {
        old_receiver_index: Option<ReceiverIndex>,
    },
    SessionExpired,
}

/// Pending initiator-side state for an in-flight wire v2 handshake or rekey.
///
/// Dropped as soon as `0x08 HandshakeRespPQ` confirms (or fails), zeroizing
/// the ephemeral X25519 secret and freeing the ML-KEM-768 decapsulation key.
struct PendingV2Handshake {
    eph_secret: StaticSecret,
    mlkem_dk: MlKem768DecapsulationKey,
    init: HandshakeInitPQ,
    is_rekey: bool,
}

/// Responder-side unconfirmed v2 rekey epoch held in receive-only limbo until
/// the initiator sends its first AEAD-authenticated packet under the new keys.
struct PendingResponderEpoch {
    epoch: Arc<EpochState>,
    our_receiver_index: ReceiverIndex,
    their_ephemeral: PublicKey,
    created_at: Instant,
    warned_stale: bool,
}

/// Result of [`Session::complete_v2_initiator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompleteV2InitiatorResult {
    /// Peer's receiver index for outbound packets under the active epoch.
    pub their_receiver_index: ReceiverIndex,
    /// Previously retained `old_receiver_index` displaced by a back-to-back
    /// rekey promotion; caller MUST remove it from `index_table` (P2-H).
    pub displaced_old_index: Option<ReceiverIndex>,
}

/// Result of [`Session::promote_next_unconfirmed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromoteNextUnconfirmedResult {
    /// Peer's receiver index for outbound packets under the promoted epoch.
    pub their_receiver_index: ReceiverIndex,
    /// Previously retained `old_receiver_index` displaced by a back-to-back
    /// promotion; caller MUST remove it from `index_table` (P2-H).
    pub displaced_old_index: Option<ReceiverIndex>,
    /// Any aborted outgoing `pending_receiver_index` cleared when promotion
    /// superseded an in-flight local rekey; caller MUST remove it from `index_table`.
    pub aborted_pending_index: Option<ReceiverIndex>,
}

/// Result of [`Session::respond_v2_rekey`].
pub struct RespondV2RekeyResult {
    pub resp: HandshakeRespPQ,
    pub their_new_receiver_index: ReceiverIndex,
    /// Previous unconfirmed rekey receiver index superseded by this rekey.
    pub replaced_unconfirmed_index: Option<ReceiverIndex>,
    /// Our own aborted outgoing rekey receiver index when losing a glare tiebreak.
    pub aborted_pending_index: Option<ReceiverIndex>,
    /// If the inbound rekey `0x07` targeted our `next_unconfirmed` index (Probe E1:
    /// rekey 2 initiated before any app data confirmed rekey 1), we promoted
    /// `next_unconfirmed` to `current` first; this carries its peer receiver
    /// index so `SessionManager` updates outbound routing to the promoted epoch.
    pub promoted_their_receiver_index: Option<ReceiverIndex>,
    /// Any previously retained `old_receiver_index` displaced when promoting
    /// `next_unconfirmed` during Probe E1; caller MUST remove it from `index_table`.
    pub displaced_old_index: Option<ReceiverIndex>,
}

/// Session state machine for a single peer.
///
/// Tracks key material, counters, replay windows, ephemeral keys, and
/// timer deadlines for a session lifecycle:
/// - Wire v1: Initial -> Upgraded -> Rekeying -> Upgraded -> ...
/// - Wire v2: AwaitingConfirm -> Upgraded -> Rekeying -> Upgraded -> ...
///
/// All mutable fields are wrapped in `RwLock` for interior mutability, allowing
/// the session to be shared behind `Arc<Session>` across async tasks.
///
/// Lock order: `state` is outermost. A method that needs `state` together with
/// any other field takes `state` first, and never acquires it while holding
/// another field's guard.
pub struct Session {
    // Immutable fields set at construction
    config: SessionConfig,
    clock: Arc<dyn SessionClock>,
    wire_version: u16,
    /// Both sides understand [`crate::message::contract`]. Set when the session is made, or for
    /// an initiator when the `0x08` verifies, and then kept across rekeys.
    message_contract: AtomicBool,
    peer_static_public: PublicKey,
    our_static_bytes: Zeroizing<[u8; 32]>,
    our_static_public: PublicKey,
    static_shared: Zeroizing<[u8; 32]>,
    hint_key: Zeroizing<[u8; 32]>,
    created_at: Instant,

    // Mutable state behind RwLock
    state: RwLock<SessionState>,
    our_receiver_index: RwLock<ReceiverIndex>,

    // Current key material: keys + phase + counter travel together
    current: RwLock<Arc<EpochState>>,
    /// False after an initiator completes a wire v2 rekey (`0x08`) until the
    /// responder sends at least one AEAD-valid packet under the new epoch
    /// (P2-A). Prevents dropping `old` while the responder is still sending on
    /// the previous epoch.
    current_epoch_confirmed_by_peer: AtomicBool,

    // Ephemeral state
    our_ephemeral_secret: RwLock<Option<StaticSecret>>,
    our_ephemeral_public: RwLock<Option<PublicKey>>,
    their_ephemeral_public: RwLock<Option<PublicKey>>,
    recent_ephemerals: RwLock<[Option<PublicKey>; 4]>,

    // Wire v2 handshake/rekey state
    pending_v2: RwLock<Option<PendingV2Handshake>>,
    next_unconfirmed: RwLock<Option<PendingResponderEpoch>>,
    /// Strictly monotonic counter for OUR OWN outbound wire v2 `0x07`s on this
    /// session. Never mutated by peer-supplied counters so a peer sending a
    /// near-saturation counter cannot poison our local rekey capability.
    handshake_counter: AtomicU64,
    /// Sliding replay window for inbound peer `0x07` rekey counters.
    handshake_replay: Mutex<ReplayWindow>,
    /// Highest inbound peer `0x07` counter accepted on this session.
    last_inbound_handshake_counter: RwLock<Option<u64>>,
    /// Highest outbound `0x07` counter whose `0x08` response we confirmed.
    last_confirmed_0x08_counter: RwLock<Option<u64>>,

    // Timers
    last_received: RwLock<Instant>,
    upgrade_deadline: RwLock<Option<Instant>>,
    rekey_deadline: RwLock<Option<Instant>>,
    rekey_at: RwLock<Option<Instant>>,
    rekey_retries: RwLock<u32>,

    // Rekey: pre-allocated receiver index for the next rekey completion
    pending_receiver_index: RwLock<Option<ReceiverIndex>>,

    // Old epoch during rekey overlap (5 second retention)
    old: RwLock<Option<(Arc<EpochState>, Instant)>>,
    old_receiver_index: RwLock<Option<ReceiverIndex>>,

    /// Test hook: run once between counter allocation and key/phase read.
    alloc_yield: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Session {
    /// Create a new session in Initial state with pre-derived initial keys.
    ///
    /// The upgrade deadline is set to 10 seconds from now. If the session is
    /// not upgraded before then, `check_deadlines` returns `UpgradeDeadlineExpired`.
    ///
    /// Generates an ephemeral keypair immediately so the first outbound Type 0x01
    /// packet can piggyback a real ephemeral public key and compute a valid sender MAC.
    pub fn new_initial(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        initial_keys: KeyPair,
        our_receiver_index: ReceiverIndex,
        config: &SessionConfig,
    ) -> Result<Self, ProofNetError> {
        Self::new_initial_with_clock(
            our_static,
            our_static_public,
            peer_static_public,
            initial_keys,
            our_receiver_index,
            config,
            Arc::new(SystemClock),
        )
    }

    /// Create a new v1 session in Initial state with an explicit [`SessionClock`].
    pub fn new_initial_with_clock(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        initial_keys: KeyPair,
        our_receiver_index: ReceiverIndex,
        config: &SessionConfig,
        clock: Arc<dyn SessionClock>,
    ) -> Result<Self, ProofNetError> {
        let static_shared =
            Zeroizing::new(kdf::compute_static_shared(our_static, &peer_static_public)?);
        let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
        let our_static_bytes = Zeroizing::new(*our_static.as_bytes());

        // Generate ephemeral keypair for the initial exchange
        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_public = PublicKey::from(&eph_secret);

        let now = clock.monotonic_now();
        Ok(Self {
            config: config.clone(),
            clock,
            wire_version: WIRE_VERSION_1,
            message_contract: AtomicBool::new(false),
            peer_static_public,
            our_static_bytes,
            our_static_public,
            static_shared,
            hint_key,
            created_at: now,

            state: RwLock::new(SessionState::Initial),
            our_receiver_index: RwLock::new(our_receiver_index),
            current: RwLock::new(EpochState::new(
                initial_keys,
                KeyPhase(0),
                ReceiverIndex::NONE,
            )),
            current_epoch_confirmed_by_peer: AtomicBool::new(true),
            our_ephemeral_secret: RwLock::new(Some(eph_secret)),
            our_ephemeral_public: RwLock::new(Some(eph_public)),
            their_ephemeral_public: RwLock::new(None),
            recent_ephemerals: RwLock::new([None; 4]),
            pending_v2: RwLock::new(None),
            next_unconfirmed: RwLock::new(None),
            handshake_counter: AtomicU64::new(0),
            handshake_replay: Mutex::new(ReplayWindow::new(KeyPhase(0))),
            last_inbound_handshake_counter: RwLock::new(None),
            last_confirmed_0x08_counter: RwLock::new(None),
            last_received: RwLock::new(now),
            upgrade_deadline: RwLock::new(Some(now + config.upgrade_deadline)),
            rekey_deadline: RwLock::new(None),
            rekey_at: RwLock::new(None),
            rekey_retries: RwLock::new(0),
            pending_receiver_index: RwLock::new(None),
            old: RwLock::new(None),
            old_receiver_index: RwLock::new(None),
            alloc_yield: Mutex::new(None),
        })
    }

    /// Install the next wire v1 epoch and return the previous one. The peer keeps its receiver
    /// index, which [`Self::set_their_receiver_index`] may be setting at the same time.
    fn replace_v1_epoch(&self, keys: KeyPair) -> Arc<EpochState> {
        let mut current = self.current.write();
        let phase = KeyPhase(current.phase.0 + 1);
        let next = EpochState::new(keys, phase, current.their_receiver_index());
        std::mem::replace(&mut *current, next)
    }

    /// Transition Initial -> Upgraded after ephemeral key exchange completes.
    ///
    /// Installs upgraded keys derived from all four DH shared secrets,
    /// cancels the upgrade deadline, and starts the 120-second rekey timer.
    pub fn upgrade(&self, upgraded_keys: KeyPair) -> Result<(), ProofNetError> {
        let mut state = self.state.write();
        if *state != SessionState::Initial {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Upgraded".into(),
            });
        }

        self.replace_v1_epoch(upgraded_keys);
        *state = SessionState::Upgraded;
        *self.upgrade_deadline.write() = None;

        let now = self.clock.monotonic_now();
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);

        Ok(())
    }

    /// Transition Upgraded -> Rekeying. Stores the new ephemeral keypair
    /// and starts the 10-second rekey deadline.
    pub fn start_rekey(
        &self,
        new_ephemeral_secret: StaticSecret,
        new_ephemeral_public: PublicKey,
    ) -> Result<(), ProofNetError> {
        let mut state = self.state.write();
        if *state != SessionState::Upgraded {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Rekeying".into(),
            });
        }

        *self.our_ephemeral_secret.write() = Some(new_ephemeral_secret);
        *self.our_ephemeral_public.write() = Some(new_ephemeral_public);
        *state = SessionState::Rekeying;

        let now = self.clock.monotonic_now();
        *self.rekey_deadline.write() = Some(now + self.config.rekey_deadline);

        Ok(())
    }

    /// Complete a rekey: Rekeying -> Upgraded.
    ///
    /// Moves current keys to old_keys with a 5-second TTL, installs new keys,
    /// resets the counter and replay window, and starts a new 120-second rekey timer.
    pub fn complete_rekey(
        &self,
        new_keys: KeyPair,
        new_receiver_index: ReceiverIndex,
    ) -> Result<(), ProofNetError> {
        let mut state = self.state.write();
        if *state != SessionState::Rekeying {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Upgraded".into(),
            });
        }

        let now = self.clock.monotonic_now();

        // Swap a new EpochState in as one object. The old Arc stays alive
        // for in-flight allocate_send tokens and for the 5-second overlap.
        let old_epoch = self.replace_v1_epoch(new_keys);
        *self.old.write() = Some((old_epoch, now));
        *self.old_receiver_index.write() = Some(*self.our_receiver_index.read());
        *self.our_receiver_index.write() = new_receiver_index;

        // Record ephemeral in ring buffer for freshness checking
        if let Some(eph) = self.their_ephemeral_public.write().take() {
            self.push_recent_ephemeral(eph);
        }

        // Clear ephemeral state
        *self.our_ephemeral_secret.write() = None;
        *self.our_ephemeral_public.write() = None;

        // Reset timers
        *state = SessionState::Upgraded;
        *self.rekey_deadline.write() = None;
        *self.rekey_retries.write() = 0;
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);

        Ok(())
    }

    /// Check all deadlines and return the most urgent action needed.
    pub fn check_deadlines(&self) -> SessionAction {
        self.check_deadlines_at(self.clock.monotonic_now())
    }

    /// Check all deadlines at an explicit monotonic instant `now`.
    ///
    /// Holds `state` throughout, so a deadline cannot be acted on after a
    /// concurrent upgrade or rekey has already cleared it.
    pub fn check_deadlines_at(&self, now: Instant) -> SessionAction {
        let mut state = self.state.write();

        // Session lifetime check
        if now.duration_since(self.created_at) >= self.config.session_lifetime {
            *state = SessionState::Expired;
            return SessionAction::SessionExpired;
        }

        // Upgrade deadline (Initial / AwaitingConfirm / ResponderUnconfirmed)
        let upgrade_deadline = *self.upgrade_deadline.read();
        if let Some(deadline) = upgrade_deadline {
            if now >= deadline {
                *state = SessionState::Expired;
                return SessionAction::UpgradeDeadlineExpired;
            }
        }

        // Rekey deadline (Rekeying state only).
        // Copy out before the `if let` so the read guard is released before
        // taking the write lock to extend `rekey_deadline` (prevents RwLock
        // self-deadlock on rekey timeout).
        let rekey_deadline = *self.rekey_deadline.read();
        if let Some(deadline) = rekey_deadline {
            if now >= deadline {
                let mut retries = self.rekey_retries.write();
                if *retries < self.config.max_rekey_retries {
                    *retries += 1;
                    *self.rekey_deadline.write() = Some(now + self.config.rekey_deadline);
                    return SessionAction::RekeyDeadlineExpired {
                        retries_remaining: self.config.max_rekey_retries - *retries,
                    };
                } else {
                    *state = SessionState::Expired;
                    *self.rekey_deadline.write() = None;
                    return SessionAction::SessionExpired;
                }
            }
        }

        // Old key cleanup (P2-A):
        // On a wire v2 initiator rekey, retain `old` until the peer has proved
        // promotion by sending an AEAD-valid packet on the new `current` epoch.
        if self.current_epoch_confirmed_by_peer.load(Ordering::Acquire) {
            let needs_cleanup = self.old.read().as_ref().is_some_and(|(_, stored_at)| {
                now.duration_since(*stored_at) >= self.config.old_key_retention
            });
            if needs_cleanup {
                let old_idx = *self.old_receiver_index.read();
                *self.old.write() = None;
                *self.old_receiver_index.write() = None;
                return SessionAction::CleanupOldKeys {
                    old_receiver_index: old_idx,
                };
            }
        }

        // Counter approaching limit — force rekey
        let current_counter = self.current.read().counter.load(Ordering::Acquire);
        if current_counter >= COUNTER_FORCE_REKEY_THRESHOLD && *state == SessionState::Upgraded {
            return SessionAction::ForceRekey;
        }

        // Time-based rekey: suppress while an inbound v2 rekey epoch is
        // awaiting initiator confirmation (`next_unconfirmed`), because our
        // peer already owns the active epoch index and our `their_receiver_index`
        // still points to the previous epoch until confirmation promotes it
        // (or the peer drives a subsequent rekey targeting `next_unconfirmed`).
        if let Some(rekey_time) = *self.rekey_at.read() {
            if now >= rekey_time
                && *state == SessionState::Upgraded
                && self.next_unconfirmed.read().is_none()
            {
                return SessionAction::ForceRekey;
            }
        }

        SessionAction::None
    }

    /// Bind a send counter to the keys it was drawn under.
    ///
    /// Callers must encrypt with `token.keys`, never with a later `keys()` read.
    /// Returns `None` while a wire v1 session is in `Initial` (its static-only
    /// keys repeat across sessions, so a counter restarting at 0 would reuse
    /// nonces), while a wire v2 session is in `AwaitingConfirm` (R4: no
    /// application data before `0x08` key confirmation), `ResponderUnconfirmed`
    /// (responder must not send until initiator confirms with its first valid
    /// AEAD packet), or after `Expired`.
    pub fn allocate_send(&self) -> Option<SendToken> {
        if matches!(
            *self.state.read(),
            SessionState::Initial
                | SessionState::AwaitingConfirm
                | SessionState::ResponderUnconfirmed
                | SessionState::Expired
        ) {
            return None;
        }
        // Snapshot the EpochState first. Counter allocation, key material and
        // the peer's receiver index then come from that same Arc — a concurrent
        // rekey cannot change which keys this counter belongs to.
        let epoch = self.current.read().clone();
        let counter = epoch.next_counter()?;
        if let Some(hook) = self.alloc_yield.lock().take() {
            hook();
        }
        Some(SendToken {
            keys: epoch.keys.clone(),
            phase: epoch.phase,
            counter,
            their_receiver_index: epoch.their_receiver_index(),
        })
    }

    /// Atomically increment and return the next counter value.
    /// Returns `None` if the counter has reached the rekey limit (2^60).
    ///
    /// Uses compare_exchange loop to avoid the TOCTOU race that fetch_add/fetch_sub
    /// would create near the rekey limit under high concurrency.
    pub fn next_counter(&self) -> Option<Counter> {
        self.current.read().next_counter()
    }

    /// Returns true if the session should piggyback its ephemeral public key
    /// on outbound data packets (Initial or Rekeying state).
    pub fn should_retransmit_ephemeral(&self) -> bool {
        matches!(
            *self.state.read(),
            SessionState::Initial | SessionState::Rekeying
        )
    }

    /// Check a received counter against the replay window.
    /// If `use_old_keys` is true, checks against the old replay window instead.
    pub fn process_received_counter(&self, counter: Counter, use_old_keys: bool) -> bool {
        *self.last_received.write() = self.clock.monotonic_now();
        if use_old_keys {
            let guard = self.old.read();
            if let Some((ref epoch, _)) = *guard {
                return epoch.replay.lock().check_and_update(counter);
            }
            false
        } else {
            self.current.read().replay.lock().check_and_update(counter)
        }
    }

    /// Validate a received counter via the replay window.
    /// Updates the replay window and last_received timestamp.
    pub fn validate_counter(&self, counter: Counter, use_old_keys: bool) -> bool {
        *self.last_received.write() = self.clock.monotonic_now();
        if use_old_keys {
            let guard = self.old.read();
            if let Some((ref epoch, _)) = *guard {
                epoch.replay.lock().check_and_update(counter)
            } else {
                false
            }
        } else {
            self.current.read().replay.lock().check_and_update(counter)
        }
    }

    /// Record that an AEAD-authenticated inbound packet arrived on the active
    /// `current` epoch, proving the responder has promoted our rekey epoch
    /// (P2-A). Starts the `old_key_retention` grace window from the confirmation
    /// instant if this is the first packet on the epoch.
    pub fn mark_current_epoch_confirmed(&self) {
        if self.current_epoch_confirmed_by_peer.load(Ordering::Acquire) {
            return;
        }
        if !self
            .current_epoch_confirmed_by_peer
            .swap(true, Ordering::AcqRel)
        {
            let now = self.clock.monotonic_now();
            if let Some((_, ref mut stored_at)) = *self.old.write() {
                *stored_at = now;
            }
        }
    }

    /// Returns `true` after a wire v2 initiator completes a rekey until the
    /// responder has sent at least one AEAD-valid packet on the new epoch.
    pub fn needs_rekey_confirmation(&self) -> bool {
        !self.current_epoch_confirmed_by_peer.load(Ordering::Acquire)
    }

    /// Set the peer's receiver index (learned from their first packet).
    pub fn set_their_receiver_index(&self, index: ReceiverIndex) {
        self.current
            .read()
            .their_receiver_index
            .store(index.0, Ordering::Release);
    }

    /// Set the peer's ephemeral public key (received in a DataWithEphemeral packet).
    pub fn set_their_ephemeral_public(&self, key: PublicKey) {
        *self.their_ephemeral_public.write() = Some(key);
    }

    /// Push an ephemeral key into the ring buffer for freshness tracking.
    fn push_recent_ephemeral(&self, key: PublicKey) {
        let mut ring = self.recent_ephemerals.write();
        ring.rotate_right(1);
        ring[0] = Some(key);
    }

    /// Check if an ephemeral key has been seen recently (replay protection).
    pub fn is_ephemeral_fresh(&self, key: &PublicKey) -> bool {
        !self
            .recent_ephemerals
            .read()
            .iter()
            .any(|slot| slot.as_ref() == Some(key))
    }

    /// Perform the full 4-way DH upgrade using a received ephemeral public key.
    ///
    /// Only valid in Initial state. Computes ee, se, es shared secrets and derives
    /// upgraded keys via `kdf::derive_upgraded_keys`. Non-fatal if it fails — the
    /// decrypted payload from the triggering packet is still valid.
    pub fn upgrade_with_ephemeral(&self, their_eph: PublicKey) -> Result<(), ProofNetError> {
        let mut state = self.state.write();

        match *state {
            SessionState::Expired => {
                return Err(ProofNetError::InvalidStateTransition {
                    from: "Expired".into(),
                    to: "Upgraded".into(),
                });
            }
            SessionState::AwaitingConfirm | SessionState::ResponderUnconfirmed => {
                return Err(ProofNetError::InvalidStateTransition {
                    from: format!("{:?}", *state),
                    to: "Upgraded (v1 upgrade forbidden on v2 session)".into(),
                });
            }
            SessionState::Upgraded | SessionState::Rekeying => {
                // Same ephemeral = duplicate message, safe no-op
                let stored = self.their_ephemeral_public.read();
                if let Some(existing) = stored.as_ref() {
                    if existing.as_bytes() == their_eph.as_bytes() {
                        return Ok(());
                    }
                } else {
                    // No stored ephemeral (upgraded via non-ephemeral path) — can't compare, no-op
                    return Ok(());
                }
                drop(stored);
                // Different ephemeral — peer reconnected, session needs rebuild
                return Err(ProofNetError::InvalidStateTransition {
                    from: format!("{:?}", *state),
                    to: "Upgraded (peer sent new ephemeral — rebuild session via add_peer)".into(),
                });
            }
            SessionState::Initial => {
                // Normal first-time upgrade — fall through
            }
        }

        if *state == SessionState::Initial && !self.is_ephemeral_fresh(&their_eph) {
            return Err(ProofNetError::InvalidStateTransition {
                from: "Initial".into(),
                to: "Upgraded (stale ephemeral)".into(),
            });
        }

        // Reconstruct our static secret for DH (zeroized after use via drop scope)
        let mut static_bytes_copy = *self.our_static_bytes;
        let our_static = StaticSecret::from(static_bytes_copy);
        static_bytes_copy.zeroize();

        // Read our ephemeral secret
        let our_eph_secret = self.our_ephemeral_secret.read();
        let our_eph = match our_eph_secret.as_ref() {
            Some(s) => s,
            None => {
                return Err(ProofNetError::InvalidStateTransition {
                    from: "Initial".into(),
                    to: "Upgraded (no ephemeral secret)".into(),
                });
            }
        };
        let our_eph_public = self
            .our_ephemeral_public
            .read()
            .unwrap_or_else(|| PublicKey::from(our_eph));

        // Compute shared secrets — every DH goes through dh_or_reject
        let mut ee = kdf::dh_or_reject(our_eph, &their_eph)?;

        // Determine initiator role: lexicographically smaller static public key
        let i_am_initiator = self.our_static_public.as_bytes() < self.peer_static_public.as_bytes();

        let (mut se, mut es) = if i_am_initiator {
            // se = initiator_static x responder_ephemeral
            // es = initiator_ephemeral x responder_static
            let se = kdf::dh_or_reject(&our_static, &their_eph)?;
            let es = kdf::dh_or_reject(our_eph, &self.peer_static_public)?;
            (se, es)
        } else {
            // se = initiator_static x responder_ephemeral (we're responder)
            // es = initiator_ephemeral x responder_static
            let se = kdf::dh_or_reject(our_eph, &self.peer_static_public)?;
            let es = kdf::dh_or_reject(&our_static, &their_eph)?;
            (se, es)
        };
        // Drop our_static so its internal bytes are freed (StaticSecret doesn't impl Zeroize,
        // but we zeroized the source copy above)
        drop(our_static);

        let (initiator_static, responder_static) = if i_am_initiator {
            (&self.our_static_public, &self.peer_static_public)
        } else {
            (&self.peer_static_public, &self.our_static_public)
        };
        let (initiator_eph, responder_eph) = if i_am_initiator {
            (&our_eph_public, &their_eph)
        } else {
            (&their_eph, &our_eph_public)
        };

        let (upgraded_keys, _) = kdf::derive_upgraded_keys(
            &self.static_shared,
            &ee,
            &se,
            &es,
            initiator_static,
            responder_static,
            initiator_eph,
            responder_eph,
            i_am_initiator,
        );

        // Zeroize DH intermediates
        ee.zeroize();
        se.zeroize();
        es.zeroize();

        // Install upgraded keys as one EpochState (keys+phase+counter).
        self.replace_v1_epoch(upgraded_keys);
        *state = SessionState::Upgraded;
        *self.upgrade_deadline.write() = None;
        *self.their_ephemeral_public.write() = Some(their_eph);

        let now = self.clock.monotonic_now();
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);

        Ok(())
    }

    /// Initiate a rekey: generate a new ephemeral keypair and transition to Rekeying.
    ///
    /// The caller must pre-allocate a `pending_receiver_index` (and register it in
    /// the index table) before calling this. The pending index will be consumed
    /// when `rekey_with_ephemeral` completes the rekey.
    pub fn initiate_rekey(
        &self,
        pending_receiver_index: ReceiverIndex,
    ) -> Result<(), ProofNetError> {
        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_public = PublicKey::from(&eph_secret);
        *self.pending_receiver_index.write() = Some(pending_receiver_index);
        self.start_rekey(eph_secret, eph_public)
    }

    /// Complete a rekey using a received ephemeral public key from the peer.
    ///
    /// Only valid in Rekeying state (after `initiate_rekey` or `start_rekey`).
    /// Computes the 4-way DH with both new ephemeral keypairs, derives rekeyed
    /// keys via `kdf::derive_rekey`, and calls `complete_rekey` internally.
    pub fn rekey_with_ephemeral(&self, their_eph: PublicKey) -> Result<(), ProofNetError> {
        // Read state without holding the write lock (complete_rekey needs it)
        {
            let state = *self.state.read();
            if state != SessionState::Rekeying {
                return Err(ProofNetError::InvalidStateTransition {
                    from: format!("{:?}", state),
                    to: "Upgraded (rekey)".into(),
                });
            }
        }

        if !self.is_ephemeral_fresh(&their_eph) {
            return Err(ProofNetError::InvalidStateTransition {
                from: "Rekeying".into(),
                to: "Upgraded (stale ephemeral)".into(),
            });
        }

        let pending_idx =
            self.pending_receiver_index
                .read()
                .ok_or(ProofNetError::InvalidStateTransition {
                    from: "Rekeying".into(),
                    to: "Upgraded (no pending receiver index)".into(),
                })?;

        // Compute DH shared secrets while holding the ephemeral read lock
        let mut static_bytes_copy = *self.our_static_bytes;
        let our_static = StaticSecret::from(static_bytes_copy);
        static_bytes_copy.zeroize();
        let i_am_initiator = self.our_static_public.as_bytes() < self.peer_static_public.as_bytes();

        let (mut ee, mut se, mut es, our_eph_public) = {
            let guard = self.our_ephemeral_secret.read();
            let our_eph = guard
                .as_ref()
                .ok_or(ProofNetError::InvalidStateTransition {
                    from: "Rekeying".into(),
                    to: "Upgraded (no ephemeral secret)".into(),
                })?;
            let our_eph_pub = self
                .our_ephemeral_public
                .read()
                .unwrap_or_else(|| PublicKey::from(our_eph));

            let ee = kdf::dh_or_reject(our_eph, &their_eph)?;
            let (se, es) = if i_am_initiator {
                (
                    kdf::dh_or_reject(&our_static, &their_eph)?,
                    kdf::dh_or_reject(our_eph, &self.peer_static_public)?,
                )
            } else {
                (
                    kdf::dh_or_reject(our_eph, &self.peer_static_public)?,
                    kdf::dh_or_reject(&our_static, &their_eph)?,
                )
            };

            (ee, se, es, our_eph_pub)
        };
        // Drop our_static so its internal bytes are freed
        drop(our_static);

        let (initiator_static, responder_static) = if i_am_initiator {
            (&self.our_static_public, &self.peer_static_public)
        } else {
            (&self.peer_static_public, &self.our_static_public)
        };
        let (initiator_eph, responder_eph) = if i_am_initiator {
            (&our_eph_public, &their_eph)
        } else {
            (&their_eph, &our_eph_public)
        };

        let key_phase = self.key_phase();
        let (new_keys, _) = kdf::derive_rekey(
            &self.static_shared,
            &ee,
            &se,
            &es,
            initiator_static,
            responder_static,
            initiator_eph,
            responder_eph,
            i_am_initiator,
            key_phase,
        );

        // Zeroize DH intermediates
        ee.zeroize();
        se.zeroize();
        es.zeroize();

        self.complete_rekey(new_keys, pending_idx)?;
        *self.pending_receiver_index.write() = None;

        Ok(())
    }

    // --- Wire v2 Hybrid X25519 + ML-KEM-768 Lifecycle (U3) ---

    /// Create a wire v2 initiator session in [`SessionState::AwaitingConfirm`].
    ///
    /// Generates fresh ephemeral X25519 and ML-KEM-768 keys and returns the
    /// `0x07 HandshakeInitPQ` packet. No v1 static-only phase-0 keys are
    /// derived; [`Self::allocate_send`] returns `None` until `0x08` verifies.
    #[allow(clippy::too_many_arguments)]
    pub fn new_v2_initiator(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        our_receiver_index: ReceiverIndex,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
        config: &SessionConfig,
    ) -> Result<(Self, HandshakeInitPQ), ProofNetError> {
        let counter = next_v2_handshake_counter()?;
        Self::new_v2_initiator_with_clock(
            our_static,
            our_static_public,
            peer_static_public,
            our_receiver_index,
            offered_versions,
            cookie,
            counter,
            config,
            Arc::new(SystemClock),
        )
    }

    /// Create a wire v2 initiator session with an explicit monotonic handshake
    /// `counter` and [`SessionClock`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_v2_initiator_with_clock(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        our_receiver_index: ReceiverIndex,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
        counter: Counter,
        config: &SessionConfig,
        clock: Arc<dyn SessionClock>,
    ) -> Result<(Self, HandshakeInitPQ), ProofNetError> {
        if offered_versions & WIRE_VERSION_BIT_V2 == 0 {
            return Err(ProofNetError::DowngradeRejected(
                "v2 initiator must offer wire version 2".into(),
            ));
        }
        if counter.0 == 0 || counter.0 >= COUNTER_REKEY_LIMIT {
            return Err(ProofNetError::CounterExhausted);
        }
        let static_shared =
            Zeroizing::new(kdf::compute_static_shared(our_static, &peer_static_public)?);
        let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
        let our_static_bytes = Zeroizing::new(*our_static.as_bytes());

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_public = PublicKey::from(&eph_secret);
        let (mlkem_dk, mlkem_ek) = MlKem768DecapsulationKey::generate()?;

        let signal = crate::types::SignalByte {
            cookie_present: cookie.is_some(),
            ..Default::default()
        };
        let mut init = HandshakeInitPQ {
            signal,
            receiver_index_hint: 0,
            receiver_index: ReceiverIndex::NONE,
            sender_index: our_receiver_index,
            counter,
            offered_versions,
            sender_ephemeral: eph_public.to_bytes(),
            mlkem_ek,
            sender_mac: [0u8; 16],
            cookie,
        };
        init.sender_mac = init.compute_mac(&hint_key);

        // Unreachable random placeholder epoch (never all-zeros); never
        // accessed because state is AwaitingConfirm (allocate_send returns
        // None and inbound data traffic is rejected until 0x08 confirms).
        let mut placeholder_raw = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *placeholder_raw);
        let mut p_send = Zeroizing::new([0u8; 32]);
        let mut p_recv = Zeroizing::new([0u8; 32]);
        p_send.copy_from_slice(&placeholder_raw[..32]);
        p_recv.copy_from_slice(&placeholder_raw[32..]);
        let placeholder_keys = KeyPair {
            send: crate::types::SessionKey::new(*p_send),
            recv: crate::types::SessionKey::new(*p_recv),
        };

        let now = clock.monotonic_now();
        let session = Self {
            config: config.clone(),
            clock,
            wire_version: WIRE_VERSION_2,
            message_contract: AtomicBool::new(false),
            peer_static_public,
            our_static_bytes,
            our_static_public,
            static_shared,
            hint_key,
            created_at: now,

            state: RwLock::new(SessionState::AwaitingConfirm),
            our_receiver_index: RwLock::new(our_receiver_index),
            current: RwLock::new(EpochState::new(
                placeholder_keys,
                KeyPhase(0),
                ReceiverIndex::NONE,
            )),
            current_epoch_confirmed_by_peer: AtomicBool::new(true),
            our_ephemeral_secret: RwLock::new(None),
            our_ephemeral_public: RwLock::new(Some(eph_public)),
            their_ephemeral_public: RwLock::new(None),
            recent_ephemerals: RwLock::new([None; 4]),
            pending_v2: RwLock::new(Some(PendingV2Handshake {
                eph_secret,
                mlkem_dk,
                init: init.clone(),
                is_rekey: false,
            })),
            next_unconfirmed: RwLock::new(None),
            handshake_counter: AtomicU64::new(counter.0.saturating_add(1)),
            handshake_replay: Mutex::new(ReplayWindow::new(KeyPhase(0))),
            last_inbound_handshake_counter: RwLock::new(None),
            last_confirmed_0x08_counter: RwLock::new(None),
            last_received: RwLock::new(now),
            upgrade_deadline: RwLock::new(Some(now + config.upgrade_deadline)),
            rekey_deadline: RwLock::new(None),
            rekey_at: RwLock::new(None),
            rekey_retries: RwLock::new(0),
            pending_receiver_index: RwLock::new(None),
            old: RwLock::new(None),
            old_receiver_index: RwLock::new(None),
            alloc_yield: Mutex::new(None),
        };

        Ok((session, init))
    }

    /// Re-emit the pending `0x07 HandshakeInitPQ` with a `0x05 CookieChallenge`
    /// cookie attached, preserving the exact same ephemeral keys, MAC, and transcript.
    ///
    /// Note: [`HandshakeInitPQ::mac_prefix`] clears the transient
    /// `signal.cookie_present` flag before hashing, so `sender_mac` and
    /// `transcript_prefix` remain byte-identical whether or not a cookie is
    /// attached.
    pub fn retry_v2_init_with_cookie(
        &self,
        cookie: [u8; COOKIE_SIZE],
    ) -> Result<HandshakeInitPQ, ProofNetError> {
        let state = self.state.read();
        let mut guard = self.pending_v2.write();
        let pending = guard
            .as_mut()
            .ok_or_else(|| ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "retry_v2_init_with_cookie (no pending v2 handshake)".into(),
            })?;
        pending.init.signal.cookie_present = true;
        pending.init.cookie = Some(cookie);
        debug_assert_eq!(
            pending.init.sender_mac,
            pending.init.compute_mac(&self.hint_key),
            "cookie_present is cleared in mac_prefix so sender_mac must remain identical"
        );
        Ok(pending.init.clone())
    }

    /// Accept an initial `0x07 HandshakeInitPQ` on the responder, encapsulate
    /// to the initiator's ML-KEM-768 key, derive hybrid keys + confirmation
    /// block, and return the `ResponderUnconfirmed` session plus `0x08`.
    pub fn new_v2_responder(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        our_receiver_index: ReceiverIndex,
        init: &HandshakeInitPQ,
        config: &SessionConfig,
    ) -> Result<(Self, HandshakeRespPQ), ProofNetError> {
        Self::new_v2_responder_with_clock(
            our_static,
            our_static_public,
            peer_static_public,
            our_receiver_index,
            init,
            config,
            Arc::new(SystemClock),
        )
    }

    /// Accept an initial `0x07 HandshakeInitPQ` on the responder using an
    /// explicit [`SessionClock`].
    pub fn new_v2_responder_with_clock(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        our_receiver_index: ReceiverIndex,
        init: &HandshakeInitPQ,
        config: &SessionConfig,
        clock: Arc<dyn SessionClock>,
    ) -> Result<(Self, HandshakeRespPQ), ProofNetError> {
        Self::new_v2_responder_with_contract(
            our_static,
            our_static_public,
            peer_static_public,
            our_receiver_index,
            init,
            config,
            clock,
            false,
        )
    }

    /// [`Self::new_v2_responder_with_clock`], accepting an offered message contract if
    /// `message_contract` is set.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_v2_responder_with_contract(
        our_static: &StaticSecret,
        our_static_public: PublicKey,
        peer_static_public: PublicKey,
        our_receiver_index: ReceiverIndex,
        init: &HandshakeInitPQ,
        config: &SessionConfig,
        clock: Arc<dyn SessionClock>,
        message_contract: bool,
    ) -> Result<(Self, HandshakeRespPQ), ProofNetError> {
        if init.offered_versions & WIRE_VERSION_BIT_V2 == 0 {
            return Err(ProofNetError::DowngradeRejected(
                "0x07 HandshakeInitPQ does not offer wire version 2".into(),
            ));
        }
        if init.sender_index == ReceiverIndex::NONE {
            return Err(ProofNetError::InvalidReceiverIndex(0));
        }
        if init.counter.0 == 0 || init.counter.0 >= COUNTER_REKEY_LIMIT {
            return Err(ProofNetError::ReplayDetected(init.counter.0));
        }

        let static_shared =
            Zeroizing::new(kdf::compute_static_shared(our_static, &peer_static_public)?);
        let hint_key = Zeroizing::new(mac::compute_hint_key(&static_shared));
        if !init.verify_mac(&hint_key) {
            return Err(ProofNetError::InvalidSetupMac(init.sender_index.0));
        }

        let their_eph = PublicKey::from(init.sender_ephemeral);
        let our_eph_sk = StaticSecret::random_from_rng(OsRng);
        let our_eph_pk = PublicKey::from(&our_eph_sk);

        // All X25519 DH outputs reject low-order points and zeroize on drop.
        let ee = Zeroizing::new(kdf::dh_or_reject(&our_eph_sk, &their_eph)?);
        let es = Zeroizing::new(kdf::dh_or_reject(our_static, &their_eph)?);
        let se = Zeroizing::new(kdf::dh_or_reject(&our_eph_sk, &peer_static_public)?);

        // Fresh ML-KEM-768 encapsulation (validates ek before encapsulating).
        let (mlkem_ct, mlkem_ss) = pq::encapsulate(&init.mlkem_ek)?;

        // An initiator that did not make the offer refuses any other version than 2.
        let selected_version =
            if message_contract && init.offered_versions & WIRE_FEATURE_MESSAGE_CONTRACT != 0 {
                WIRE_VERSION_2 | WIRE_FEATURE_MESSAGE_CONTRACT
            } else {
                WIRE_VERSION_2
            };
        let mut resp = HandshakeRespPQ {
            signal: crate::types::SignalByte::default(),
            selected_version,
            receiver_index: init.sender_index,
            sender_index: our_receiver_index,
            counter: init.counter,
            sender_ephemeral: our_eph_pk.to_bytes(),
            mlkem_ct,
            confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
        };

        let resp_aad = resp.aad_bytes();
        let transcript_hash = kdf::compute_v2_transcript_hash(
            &peer_static_public,
            &our_static_public,
            &init.transcript_prefix(),
            &resp_aad,
            init.offered_versions,
            resp.selected_version,
        );

        let hybrid = V2HybridSecrets {
            ss: &static_shared,
            ee: &ee,
            es: &es,
            se: &se,
            mlkem_ss: &mlkem_ss,
        };
        let (confirm_key, confirm_tag) = kdf::derive_v2_confirm(&hybrid, &transcript_hash);
        let mut confirm_buf = BytesMut::from(confirm_tag.as_slice());
        aead::encrypt_in_place(&confirm_key, resp.counter, &resp_aad, &mut confirm_buf)?;
        resp.confirm_block.copy_from_slice(&confirm_buf);

        let (session_keys, phase) = kdf::derive_v2_handshake(&hybrid, &transcript_hash, false);

        let our_static_bytes = Zeroizing::new(*our_static.as_bytes());
        let mut replay = ReplayWindow::new(KeyPhase(0));
        replay.check_and_update(init.counter);

        let now = clock.monotonic_now();
        let session = Self {
            config: config.clone(),
            clock,
            wire_version: WIRE_VERSION_2,
            message_contract: AtomicBool::new(selected_version != WIRE_VERSION_2),
            peer_static_public,
            our_static_bytes,
            our_static_public,
            static_shared,
            hint_key,
            created_at: now,

            state: RwLock::new(SessionState::ResponderUnconfirmed),
            our_receiver_index: RwLock::new(our_receiver_index),
            current: RwLock::new(EpochState::new(session_keys, phase, init.sender_index)),
            current_epoch_confirmed_by_peer: AtomicBool::new(true),
            our_ephemeral_secret: RwLock::new(None),
            our_ephemeral_public: RwLock::new(Some(our_eph_pk)),
            their_ephemeral_public: RwLock::new(Some(their_eph)),
            recent_ephemerals: RwLock::new([None; 4]),
            pending_v2: RwLock::new(None),
            next_unconfirmed: RwLock::new(None),
            handshake_counter: AtomicU64::new(0),
            handshake_replay: Mutex::new(replay),
            last_inbound_handshake_counter: RwLock::new(Some(init.counter.0)),
            last_confirmed_0x08_counter: RwLock::new(None),
            last_received: RwLock::new(now),
            upgrade_deadline: RwLock::new(Some(now + config.upgrade_deadline)),
            rekey_deadline: RwLock::new(None),
            rekey_at: RwLock::new(None),
            rekey_retries: RwLock::new(0),
            pending_receiver_index: RwLock::new(None),
            old: RwLock::new(None),
            old_receiver_index: RwLock::new(None),
            alloc_yield: Mutex::new(None),
        };

        Ok((session, resp))
    }

    /// Complete an initiator-side wire v2 handshake (`AwaitingConfirm -> Upgraded`)
    /// or v2 rekey (`Rekeying -> Upgraded`) upon receiving `0x08 HandshakeRespPQ`.
    ///
    /// Verifies the AEAD-sealed confirmation block with constant-time tag
    /// comparison before installing any keys. Rejects replays of completed `0x08`
    /// responses via the handshake replay counter.
    pub fn complete_v2_initiator(
        &self,
        resp: &HandshakeRespPQ,
    ) -> Result<CompleteV2InitiatorResult, ProofNetError> {
        let mut state = self.state.write();

        // Already completed: check read-only replay counter without mutating
        // the replay window on an unauthenticated packet.
        if *state == SessionState::Upgraded {
            if self
                .last_confirmed_0x08_counter
                .read()
                .is_some_and(|last| resp.counter.0 <= last)
            {
                return Err(ProofNetError::ReplayDetected(resp.counter.0));
            }
            return Err(ProofNetError::InvalidStateTransition {
                from: "Upgraded".into(),
                to: "Upgraded (unexpected 0x08)".into(),
            });
        }

        if !matches!(
            *state,
            SessionState::AwaitingConfirm | SessionState::Rekeying
        ) {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Upgraded (v2 confirm)".into(),
            });
        }

        if resp.sender_index == ReceiverIndex::NONE {
            return Err(ProofNetError::InvalidReceiverIndex(0));
        }

        let pending_guard = self.pending_v2.read();
        let pending = pending_guard
            .as_ref()
            .ok_or(ProofNetError::HandshakeConfirmFailed)?;
        let offered_contract = pending.init.offered_versions & WIRE_FEATURE_MESSAGE_CONTRACT != 0;
        let has_contract = match resp.selected_version {
            WIRE_VERSION_2 => false,
            v if offered_contract && v == WIRE_VERSION_2 | WIRE_FEATURE_MESSAGE_CONTRACT => true,
            _ => return Err(ProofNetError::HandshakeConfirmFailed),
        };

        let expected_recv_idx = if pending.is_rekey {
            self.pending_receiver_index
                .read()
                .ok_or(ProofNetError::HandshakeConfirmFailed)?
        } else {
            *self.our_receiver_index.read()
        };
        if resp.receiver_index != expected_recv_idx || resp.counter != pending.init.counter {
            return Err(ProofNetError::HandshakeConfirmFailed);
        }

        let their_eph = PublicKey::from(resp.sender_ephemeral);
        if pending.is_rekey && !self.is_ephemeral_fresh(&their_eph) {
            return Err(ProofNetError::HandshakeConfirmFailed);
        }

        let mut static_bytes_copy = *self.our_static_bytes;
        let our_static = StaticSecret::from(static_bytes_copy);
        static_bytes_copy.zeroize();

        let ee = Zeroizing::new(
            kdf::dh_or_reject(&pending.eph_secret, &their_eph)
                .map_err(|_| ProofNetError::HandshakeConfirmFailed)?,
        );
        let es = Zeroizing::new(
            kdf::dh_or_reject(&pending.eph_secret, &self.peer_static_public)
                .map_err(|_| ProofNetError::HandshakeConfirmFailed)?,
        );
        let se = Zeroizing::new(
            kdf::dh_or_reject(&our_static, &their_eph)
                .map_err(|_| ProofNetError::HandshakeConfirmFailed)?,
        );
        drop(our_static);

        // Decapsulate ML-KEM-768 ciphertext (implicit rejection yields wrong ss on tamper).
        let mlkem_ss = pending
            .mlkem_dk
            .decapsulate(&resp.mlkem_ct)
            .map_err(|_| ProofNetError::HandshakeConfirmFailed)?;

        // Initiator computes transcript using its OWN originally offered versions
        // and original 0x07 prefix — any in-flight version rewrite breaks confirm.
        let resp_aad = resp.aad_bytes();
        let transcript_hash = kdf::compute_v2_transcript_hash(
            &self.our_static_public,
            &self.peer_static_public,
            &pending.init.transcript_prefix(),
            &resp_aad,
            pending.init.offered_versions,
            resp.selected_version,
        );

        let hybrid = V2HybridSecrets {
            ss: &self.static_shared,
            ee: &ee,
            es: &es,
            se: &se,
            mlkem_ss: &mlkem_ss,
        };
        let (confirm_key, expected_confirm_tag) = kdf::derive_v2_confirm(&hybrid, &transcript_hash);

        let mut confirm_buf = BytesMut::from(resp.confirm_block.as_slice());
        aead::decrypt_in_place(&confirm_key, resp.counter, &resp_aad, &mut confirm_buf)
            .map_err(|_| ProofNetError::HandshakeConfirmFailed)?;

        let decrypted_tag = Zeroizing::new(confirm_buf.to_vec());
        if decrypted_tag.len() != 32
            || !bool::from(
                decrypted_tag
                    .as_slice()
                    .ct_eq(expected_confirm_tag.as_slice()),
            )
        {
            return Err(ProofNetError::HandshakeConfirmFailed);
        }

        // Confirmation verified! Record in our outbound 0x08 confirmation high-water
        // mark without touching `handshake_counter` (already monotonically advanced
        // when we emitted `0x07`) or inbound `handshake_replay`.
        if self
            .last_confirmed_0x08_counter
            .read()
            .is_some_and(|last| resp.counter.0 <= last)
        {
            return Err(ProofNetError::ReplayDetected(resp.counter.0));
        }
        *self.last_confirmed_0x08_counter.write() = Some(resp.counter.0);

        let now = self.clock.monotonic_now();
        let is_rekey = pending.is_rekey;
        drop(pending_guard);

        let displaced_old_index = if is_rekey {
            let current_phase = self.current.read().phase;
            let (new_keys, new_phase) =
                kdf::derive_v2_rekey(&hybrid, &transcript_hash, true, current_phase);
            let old_epoch = {
                let mut current = self.current.write();
                std::mem::replace(
                    &mut *current,
                    EpochState::new(new_keys, new_phase, resp.sender_index),
                )
            };
            // Retain `old` until peer sends traffic on the new `current` epoch
            // (P2-A) and return any overwritten old index so `index_table` never
            // leaks on back-to-back promotions (P2-H).
            self.current_epoch_confirmed_by_peer
                .store(false, Ordering::Release);
            let prev_our_idx = *self.our_receiver_index.read();
            let displaced = self.old_receiver_index.write().replace(prev_our_idx);
            *self.old.write() = Some((old_epoch, now));
            *self.our_receiver_index.write() = expected_recv_idx;
            *self.pending_receiver_index.write() = None;
            if let Some(prev_eph) = self.their_ephemeral_public.write().replace(their_eph) {
                self.push_recent_ephemeral(prev_eph);
            }
            *self.rekey_deadline.write() = None;
            *self.rekey_retries.write() = 0;
            displaced
        } else {
            let (session_keys, phase) = kdf::derive_v2_handshake(&hybrid, &transcript_hash, true);
            *self.current.write() = EpochState::new(session_keys, phase, resp.sender_index);
            self.current_epoch_confirmed_by_peer
                .store(true, Ordering::Release);
            *self.upgrade_deadline.write() = None;
            *self.their_ephemeral_public.write() = Some(their_eph);
            self.message_contract.store(has_contract, Ordering::Release);
            None
        };

        // Drop pending handshake (zeroizes ephemeral X25519 + frees ML-KEM dk).
        *self.pending_v2.write() = None;
        *self.last_received.write() = now;
        *state = SessionState::Upgraded;
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);

        Ok(CompleteV2InitiatorResult {
            their_receiver_index: resp.sender_index,
            displaced_old_index,
        })
    }

    /// Initiate a wire v2 rekey (`Upgraded -> Rekeying`), generating fresh
    /// ephemeral X25519 and ML-KEM-768 keys and returning `0x07 HandshakeInitPQ`
    /// addressed to the peer's live `receiver_index`.
    pub fn initiate_v2_rekey(
        &self,
        pending_receiver_index: ReceiverIndex,
        their_live_receiver_index: ReceiverIndex,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
    ) -> Result<HandshakeInitPQ, ProofNetError> {
        let counter =
            next_v2_handshake_counter_from(&LAST_V2_HANDSHAKE_COUNTER, self.clock.unix_micros())?;
        self.initiate_v2_rekey_with_counter(
            pending_receiver_index,
            their_live_receiver_index,
            offered_versions,
            cookie,
            counter,
        )
    }

    /// Initiate a wire v2 rekey using an explicit monotonic counter allocated
    /// by the owning [`SessionManager`].
    pub fn initiate_v2_rekey_with_counter(
        &self,
        pending_receiver_index: ReceiverIndex,
        their_live_receiver_index: ReceiverIndex,
        offered_versions: u16,
        cookie: Option<[u8; COOKIE_SIZE]>,
        base_counter: Counter,
    ) -> Result<HandshakeInitPQ, ProofNetError> {
        if self.wire_version != WIRE_VERSION_2 {
            return Err(ProofNetError::DowngradeRejected(
                "initiate_v2_rekey requires a wire v2 session".into(),
            ));
        }
        if offered_versions & WIRE_VERSION_BIT_V2 == 0 {
            return Err(ProofNetError::DowngradeRejected(
                "v2 rekey must offer wire version 2".into(),
            ));
        }
        if their_live_receiver_index == ReceiverIndex::NONE
            || pending_receiver_index == ReceiverIndex::NONE
        {
            return Err(ProofNetError::InvalidReceiverIndex(0));
        }

        let mut state = self.state.write();
        if *state != SessionState::Upgraded {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Rekeying (v2)".into(),
            });
        }

        let session_floor = self.handshake_counter.load(Ordering::Acquire);
        let counter_val = base_counter.0.max(session_floor);
        if counter_val == 0 || counter_val >= COUNTER_REKEY_LIMIT {
            return Err(ProofNetError::CounterExhausted);
        }
        self.handshake_counter
            .fetch_max(counter_val.saturating_add(1), Ordering::AcqRel);
        let counter = Counter(counter_val);

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_public = PublicKey::from(&eph_secret);
        let (mlkem_dk, mlkem_ek) = MlKem768DecapsulationKey::generate()?;

        let signal = crate::types::SignalByte {
            cookie_present: cookie.is_some(),
            ..Default::default()
        };
        let mut init = HandshakeInitPQ {
            signal,
            receiver_index_hint: (their_live_receiver_index.0 & 0xFFFF) as u16,
            receiver_index: their_live_receiver_index,
            sender_index: pending_receiver_index,
            counter,
            offered_versions,
            sender_ephemeral: eph_public.to_bytes(),
            mlkem_ek,
            sender_mac: [0u8; 16],
            cookie,
        };
        init.sender_mac = init.compute_mac(&self.hint_key);

        *self.pending_receiver_index.write() = Some(pending_receiver_index);
        *self.pending_v2.write() = Some(PendingV2Handshake {
            eph_secret,
            mlkem_dk,
            init: init.clone(),
            is_rekey: true,
        });
        *state = SessionState::Rekeying;
        *self.rekey_deadline.write() =
            Some(self.clock.monotonic_now() + self.config.rekey_deadline);

        Ok(init)
    }

    /// Regenerate the in-flight wire v2 rekey `0x07 HandshakeInitPQ` with a
    /// fresh strictly increasing counter and fresh X25519 + ML-KEM-768
    /// ephemerals after a lost `0x08` / `RekeyDeadlineExpired` (P2-C).
    ///
    /// Returns `(fresh_init, replaced_pending_receiver_index)` so the owning
    /// `SessionManager` can retire the superseded pending index from its
    /// `index_table`.
    pub fn retry_v2_rekey(
        &self,
        new_pending_receiver_index: ReceiverIndex,
        their_live_receiver_index: ReceiverIndex,
        base_counter: Counter,
        cookie: Option<[u8; COOKIE_SIZE]>,
    ) -> Result<(HandshakeInitPQ, Option<ReceiverIndex>), ProofNetError> {
        if self.wire_version != WIRE_VERSION_2 {
            return Err(ProofNetError::DowngradeRejected(
                "retry_v2_rekey requires a wire v2 session".into(),
            ));
        }
        if their_live_receiver_index == ReceiverIndex::NONE
            || new_pending_receiver_index == ReceiverIndex::NONE
        {
            return Err(ProofNetError::InvalidReceiverIndex(0));
        }

        let state = self.state.write();
        if *state != SessionState::Rekeying {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "retry_v2_rekey (must be Rekeying)".into(),
            });
        }

        let (offered_versions, prev_counter) = {
            let guard = self.pending_v2.read();
            let pending = guard.as_ref().filter(|p| p.is_rekey).ok_or_else(|| {
                ProofNetError::InvalidStateTransition {
                    from: "Rekeying".into(),
                    to: "retry_v2_rekey (no pending v2 rekey)".into(),
                }
            })?;
            (pending.init.offered_versions, pending.init.counter.0)
        };

        let session_floor = self
            .handshake_counter
            .load(Ordering::Acquire)
            .max(prev_counter.saturating_add(1));
        let counter_val = base_counter.0.max(session_floor);
        if counter_val == 0 || counter_val >= COUNTER_REKEY_LIMIT {
            return Err(ProofNetError::CounterExhausted);
        }
        debug_assert!(
            counter_val > prev_counter,
            "regenerated rekey 0x07 counter must strictly exceed previous pending counter"
        );
        self.handshake_counter
            .fetch_max(counter_val.saturating_add(1), Ordering::AcqRel);
        let counter = Counter(counter_val);

        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_public = PublicKey::from(&eph_secret);
        let (mlkem_dk, mlkem_ek) = MlKem768DecapsulationKey::generate()?;

        let signal = crate::types::SignalByte {
            cookie_present: cookie.is_some(),
            ..Default::default()
        };
        let mut init = HandshakeInitPQ {
            signal,
            receiver_index_hint: (their_live_receiver_index.0 & 0xFFFF) as u16,
            receiver_index: their_live_receiver_index,
            sender_index: new_pending_receiver_index,
            counter,
            offered_versions,
            sender_ephemeral: eph_public.to_bytes(),
            mlkem_ek,
            sender_mac: [0u8; 16],
            cookie,
        };
        init.sender_mac = init.compute_mac(&self.hint_key);

        let replaced_pending_index = self
            .pending_receiver_index
            .write()
            .replace(new_pending_receiver_index);
        *self.pending_v2.write() = Some(PendingV2Handshake {
            eph_secret,
            mlkem_dk,
            init: init.clone(),
            is_rekey: true,
        });
        *self.rekey_deadline.write() =
            Some(self.clock.monotonic_now() + self.config.rekey_deadline);

        Ok((init, replaced_pending_index))
    }

    /// Process an inbound `0x07 HandshakeInitPQ` rekey addressed to this live v2
    /// session, encapsulating a fresh ML-KEM-768 secret and returning `0x08`.
    ///
    /// Security invariants:
    /// - Full-prefix MAC authentication before any DH/KEM work.
    /// - Deterministic glare tiebreak when both peers simultaneously enter
    ///   `Rekeying`: lower static public key wins initiator role and ignores
    ///   the peer's `0x07` (`Err(RekeyGlareIgnored)`); higher static public
    ///   key aborts its own outgoing rekey (only after authenticating the
    ///   peer's `0x07`) and responds.
    /// - Responder confirmation rule: the new epoch is installed in a
    ///   receive-only `next_unconfirmed` slot rather than becoming the active
    ///   send epoch immediately. The responder continues sending under its
    ///   current confirmed keys until the initiator sends its first AEAD-valid
    ///   packet under `new_our_receiver_index`.
    pub fn respond_v2_rekey(
        &self,
        init: &HandshakeInitPQ,
        new_our_receiver_index: ReceiverIndex,
    ) -> Result<RespondV2RekeyResult, ProofNetError> {
        if self.wire_version != WIRE_VERSION_2 {
            return Err(ProofNetError::DowngradeRejected(
                "v2 rekey received on non-v2 session".into(),
            ));
        }
        if init.offered_versions & WIRE_VERSION_BIT_V2 == 0 {
            return Err(ProofNetError::DowngradeRejected(
                "0x07 rekey does not offer wire version 2".into(),
            ));
        }
        if init.receiver_index == ReceiverIndex::NONE
            || init.sender_index == ReceiverIndex::NONE
            || new_our_receiver_index == ReceiverIndex::NONE
        {
            return Err(ProofNetError::InvalidReceiverIndex(0));
        }

        let mut state = self.state.write();
        if !matches!(*state, SessionState::Upgraded | SessionState::Rekeying) {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Upgraded (v2 rekey respond)".into(),
            });
        }
        if !init.verify_mac(&self.hint_key) {
            return Err(ProofNetError::InvalidSetupMac(init.sender_index.0));
        }

        let targets_current = init.receiver_index == *self.our_receiver_index.read();
        let targets_next_unconfirmed =
            !targets_current && self.is_next_unconfirmed_index(init.receiver_index);
        if !targets_current && !targets_next_unconfirmed {
            return Err(ProofNetError::StaleRekeyReceiverIndex(
                init.receiver_index.0,
            ));
        }

        // Strictly monotonic inbound peer rekey counter check BEFORE DH + ML-KEM work.
        if init.counter.0 == 0
            || init.counter.0 >= COUNTER_REKEY_LIMIT
            || self
                .last_inbound_handshake_counter
                .read()
                .is_some_and(|last| init.counter.0 <= last)
        {
            return Err(ProofNetError::ReplayDetected(init.counter.0));
        }

        // Deterministic simultaneous-rekey glare tiebreak (matches v1):
        // lower static public key retains the initiator role and ignores the
        // peer's rekey 0x07; higher static public key yields and responds.
        let lost_glare = if *state == SessionState::Rekeying {
            if self.our_static_public.as_bytes() < self.peer_static_public.as_bytes() {
                return Err(ProofNetError::RekeyGlareIgnored);
            }
            true
        } else {
            false
        };

        let their_eph = PublicKey::from(init.sender_ephemeral);
        let matches_unconfirmed_eph = self
            .next_unconfirmed
            .read()
            .as_ref()
            .is_some_and(|p| p.their_ephemeral.as_bytes() == their_eph.as_bytes());
        if !self.is_ephemeral_fresh(&their_eph)
            || self
                .their_ephemeral_public
                .read()
                .is_some_and(|cur| cur.as_bytes() == their_eph.as_bytes())
            || matches_unconfirmed_eph
        {
            return Err(ProofNetError::InvalidStateTransition {
                from: format!("{:?}", *state),
                to: "Upgraded (stale v2 rekey ephemeral)".into(),
            });
        }

        let mut static_bytes_copy = *self.our_static_bytes;
        let our_static = StaticSecret::from(static_bytes_copy);
        static_bytes_copy.zeroize();

        let our_eph_sk = StaticSecret::random_from_rng(OsRng);
        let our_eph_pk = PublicKey::from(&our_eph_sk);

        let ee = Zeroizing::new(kdf::dh_or_reject(&our_eph_sk, &their_eph)?);
        let es = Zeroizing::new(kdf::dh_or_reject(&our_static, &their_eph)?);
        let se = Zeroizing::new(kdf::dh_or_reject(&our_eph_sk, &self.peer_static_public)?);
        drop(our_static);

        // Fresh ML-KEM-768 encapsulation for this rekey epoch.
        let (mlkem_ct, mlkem_ss) = pq::encapsulate(&init.mlkem_ek)?;

        // Check inbound replay window only after MAC + DH + KEM succeed.
        // Never mutate `self.handshake_counter` (our outbound counter) from peer input.
        if !self.handshake_replay.lock().check_and_update(init.counter) {
            return Err(ProofNetError::ReplayDetected(init.counter.0));
        }
        *self.last_inbound_handshake_counter.write() = Some(init.counter.0);

        let mut resp = HandshakeRespPQ {
            signal: crate::types::SignalByte::default(),
            selected_version: WIRE_VERSION_2,
            receiver_index: init.sender_index,
            sender_index: new_our_receiver_index,
            counter: init.counter,
            sender_ephemeral: our_eph_pk.to_bytes(),
            mlkem_ct,
            confirm_block: [0u8; HANDSHAKE_CONFIRM_BLOCK_SIZE],
        };

        let resp_aad = resp.aad_bytes();
        let transcript_hash = kdf::compute_v2_transcript_hash(
            &self.peer_static_public,
            &self.our_static_public,
            &init.transcript_prefix(),
            &resp_aad,
            init.offered_versions,
            resp.selected_version,
        );

        let hybrid = V2HybridSecrets {
            ss: &self.static_shared,
            ee: &ee,
            es: &es,
            se: &se,
            mlkem_ss: &mlkem_ss,
        };
        let (confirm_key, confirm_tag) = kdf::derive_v2_confirm(&hybrid, &transcript_hash);
        let mut confirm_buf = BytesMut::from(confirm_tag.as_slice());
        aead::encrypt_in_place(&confirm_key, resp.counter, &resp_aad, &mut confirm_buf)?;
        resp.confirm_block.copy_from_slice(&confirm_buf);

        let now = self.clock.monotonic_now();
        let aborted_pending_index = if lost_glare {
            *self.pending_v2.write() = None;
            *self.rekey_deadline.write() = None;
            *self.rekey_retries.write() = 0;
            *state = SessionState::Upgraded;
            self.pending_receiver_index.write().take()
        } else {
            None
        };

        // Probe E1 (P2-A): if the initiator sent rekey 2 addressed to our
        // unconfirmed rekey-1 index (no app data arrived between rekey 1 and
        // rekey 2), promote `next_unconfirmed` to `current` first so `current`
        // and `KeyPhase` stay synchronized with the initiator before deriving
        // rekey 2 keys.
        let (promoted_their_receiver_index, displaced_old_index, promoted_aborted_pending) =
            if targets_next_unconfirmed {
                if let Some(promoted) = self.promote_next_unconfirmed_locked(&mut state, now) {
                    (
                        Some(promoted.their_receiver_index),
                        promoted.displaced_old_index,
                        promoted.aborted_pending_index,
                    )
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };
        let aborted_pending_index = aborted_pending_index.or(promoted_aborted_pending);

        let current_phase = self.current.read().phase;
        let (new_keys, new_phase) =
            kdf::derive_v2_rekey(&hybrid, &transcript_hash, false, current_phase);

        let replaced_unconfirmed_index = self
            .next_unconfirmed
            .write()
            .replace(PendingResponderEpoch {
                epoch: EpochState::new(new_keys, new_phase, init.sender_index),
                our_receiver_index: new_our_receiver_index,
                their_ephemeral: their_eph,
                created_at: now,
                warned_stale: false,
            })
            .map(|prev| prev.our_receiver_index);

        *self.last_received.write() = now;
        // Advance `rekey_at` so a responder that just answered an inbound rekey
        // (including after losing simultaneous rekey glare when `rekey_at` is
        // already in the past) does not immediately fire a spurious `ForceRekey`
        // targeting the initiator's retired receiver index on the next tick.
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);

        Ok(RespondV2RekeyResult {
            resp,
            their_new_receiver_index: init.sender_index,
            replaced_unconfirmed_index,
            aborted_pending_index,
            promoted_their_receiver_index,
            displaced_old_index,
        })
    }

    /// Transition an initial wire v2 responder session from
    /// `ResponderUnconfirmed -> Upgraded` after authenticating the initiator's
    /// first AEAD packet under the new hybrid keys.
    ///
    /// Returns `true` if the transition occurred.
    pub fn confirm_responder_from_initiator(&self) -> bool {
        let mut state = self.state.write();
        if *state != SessionState::ResponderUnconfirmed {
            return false;
        }
        let now = self.clock.monotonic_now();
        *state = SessionState::Upgraded;
        *self.upgrade_deadline.write() = None;
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);
        *self.last_received.write() = now;
        true
    }

    /// Returns `true` if `index` matches a receive-only unconfirmed v2 rekey
    /// epoch waiting for the initiator's first packet.
    pub fn is_next_unconfirmed_index(&self, index: ReceiverIndex) -> bool {
        self.next_unconfirmed
            .read()
            .as_ref()
            .is_some_and(|p| p.our_receiver_index == index)
    }

    /// Return the unconfirmed responder rekey epoch's keys for decryption.
    pub fn next_unconfirmed_keys(&self) -> Option<KeysGuard> {
        self.next_unconfirmed.read().as_ref().map(|p| KeysGuard {
            epoch: p.epoch.clone(),
        })
    }

    /// Validate a received counter against the unconfirmed responder rekey
    /// epoch's replay window.
    pub fn validate_next_unconfirmed_counter(&self, counter: Counter) -> bool {
        let guard = self.next_unconfirmed.read();
        if let Some(ref pending) = *guard {
            pending.epoch.replay.lock().check_and_update(counter)
        } else {
            false
        }
    }

    /// Promote the receive-only `next_unconfirmed` rekey epoch to `current`
    /// after authenticating the initiator's first AEAD packet under it.
    ///
    /// Moves the previous `current` epoch to `old` (retained for
    /// `OLD_KEY_RETENTION`) and returns `Some(PromoteNextUnconfirmedResult)` if
    /// promotion occurred, including any displaced `old_receiver_index` so the
    /// caller can remove it from `index_table` immediately (P2-H).
    pub fn promote_next_unconfirmed(&self) -> Option<PromoteNextUnconfirmedResult> {
        let mut state = self.state.write();
        let now = self.clock.monotonic_now();
        self.promote_next_unconfirmed_locked(&mut state, now)
    }

    fn promote_next_unconfirmed_locked(
        &self,
        state: &mut SessionState,
        now: Instant,
    ) -> Option<PromoteNextUnconfirmedResult> {
        let pending = self.next_unconfirmed.write().take()?;
        let their_receiver_index = pending.epoch.their_receiver_index();
        let old_epoch = {
            let mut current = self.current.write();
            std::mem::replace(&mut *current, pending.epoch)
        };
        let prev_our_idx = *self.our_receiver_index.read();
        let displaced_old_index = self.old_receiver_index.write().replace(prev_our_idx);
        *self.old.write() = Some((old_epoch, now));
        self.current_epoch_confirmed_by_peer
            .store(true, Ordering::Release);
        *self.our_receiver_index.write() = pending.our_receiver_index;
        if let Some(prev_eph) = self
            .their_ephemeral_public
            .write()
            .replace(pending.their_ephemeral)
        {
            self.push_recent_ephemeral(prev_eph);
        }
        *self.pending_v2.write() = None;
        let aborted_pending_index = self.pending_receiver_index.write().take();
        *self.rekey_deadline.write() = None;
        *self.rekey_retries.write() = 0;
        *self.last_received.write() = now;
        *state = SessionState::Upgraded;
        *self.rekey_at.write() = Some(now + self.config.rekey_interval);
        Some(PromoteNextUnconfirmedResult {
            their_receiver_index,
            displaced_old_index,
            aborted_pending_index,
        })
    }

    /// Clean up an unconfirmed responder rekey epoch when the session expires,
    /// returning its receiver index for `index_table` cleanup.
    ///
    /// P2-A: an unconfirmed rekey epoch is retained while the session is live
    /// (until promoted by the initiator's first packet, superseded by a newer rekey `0x07`, or
    /// the session hits `session_lifetime`), preventing permanent bidirectional
    /// desync when an initiator goes idle after `complete_v2_initiator`.
    pub fn expire_stale_unconfirmed_rekey(&self) -> Option<ReceiverIndex> {
        self.expire_stale_unconfirmed_rekey_at(self.clock.monotonic_now())
    }

    /// Clean up an unconfirmed responder rekey epoch at an explicit instant `now`.
    pub fn expire_stale_unconfirmed_rekey_at(&self, now: Instant) -> Option<ReceiverIndex> {
        let session_expired = now.duration_since(self.created_at) >= self.config.session_lifetime
            || *self.state.read() == SessionState::Expired;
        let mut guard = self.next_unconfirmed.write();
        if session_expired {
            if let Some(pending) = guard.take() {
                let count = UNCONFIRMED_REKEY_EXPIRED_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    our_receiver_index = pending.our_receiver_index.0,
                    age_secs = now.duration_since(pending.created_at).as_secs(),
                    total_unconfirmed_rekey_expirations = count,
                    "expired unconfirmed v2 rekey epoch at session lifetime boundary"
                );
                return Some(pending.our_receiver_index);
            }
            return None;
        }
        if let Some(pending) = guard.as_mut() {
            if now.duration_since(pending.created_at) >= self.config.rekey_deadline
                && !pending.warned_stale
            {
                pending.warned_stale = true;
                tracing::warn!(
                    our_receiver_index = pending.our_receiver_index.0,
                    age_secs = now.duration_since(pending.created_at).as_secs(),
                    "v2 rekey epoch awaiting initiator confirmation past rekey_deadline; retaining until promoted, superseded, or session expiry"
                );
            }
        }
        None
    }

    /// Return the currently registered unconfirmed rekey receiver index, if any.
    pub fn next_unconfirmed_receiver_index(&self) -> Option<ReceiverIndex> {
        self.next_unconfirmed
            .read()
            .as_ref()
            .map(|p| p.our_receiver_index)
    }

    // --- Getters ---

    /// Whether both sides of this session understand [`crate::message::contract`].
    pub fn has_message_contract(&self) -> bool {
        self.message_contract.load(Ordering::Acquire)
    }

    pub fn wire_version(&self) -> u16 {
        self.wire_version
    }

    pub fn state(&self) -> SessionState {
        *self.state.read()
    }

    pub fn key_phase(&self) -> KeyPhase {
        self.current.read().phase
    }

    pub fn our_receiver_index(&self) -> ReceiverIndex {
        *self.our_receiver_index.read()
    }

    /// The peer's receiver index for the current epoch, if learned.
    pub fn their_receiver_index(&self) -> Option<ReceiverIndex> {
        let index = self.current.read().their_receiver_index();
        (index != ReceiverIndex::NONE).then_some(index)
    }

    pub fn peer_static_public(&self) -> &PublicKey {
        &self.peer_static_public
    }

    pub fn our_static_public(&self) -> &PublicKey {
        &self.our_static_public
    }

    /// Return a copy of the static DH shared secret for MAC computation.
    /// Used by SessionManager for session_setup authentication.
    pub fn static_shared_bytes(&self) -> [u8; 32] {
        *self.static_shared
    }

    pub fn hint_key(&self) -> &[u8; 32] {
        &self.hint_key
    }

    pub fn keys(&self) -> KeysGuard {
        KeysGuard {
            epoch: self.current.read().clone(),
        }
    }

    /// Return the retained previous epoch's keys during the `OLD_KEY_RETENTION`
    /// overlap window after a rekey, if present.
    pub fn old_keys(&self) -> Option<KeysGuard> {
        self.old.read().as_ref().map(|(epoch, _)| KeysGuard {
            epoch: epoch.clone(),
        })
    }

    /// Check whether old keys are present (for rekey overlap period).
    pub fn has_old_keys(&self) -> bool {
        self.old.read().is_some()
    }

    pub fn old_receiver_index(&self) -> Option<ReceiverIndex> {
        *self.old_receiver_index.read()
    }

    pub fn our_ephemeral_public(&self) -> Option<PublicKey> {
        *self.our_ephemeral_public.read()
    }

    pub fn their_ephemeral_public(&self) -> Option<PublicKey> {
        *self.their_ephemeral_public.read()
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    pub fn last_received(&self) -> Instant {
        *self.last_received.read()
    }

    pub fn current_counter(&self) -> u64 {
        self.current.read().counter.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn set_alloc_yield(&self, f: impl FnOnce() + Send + 'static) {
        *self.alloc_yield.lock() = Some(Box::new(f));
    }

    #[cfg(test)]
    pub fn force_state_for_test(&self, state: SessionState) {
        *self.state.write() = state;
    }

    #[cfg(test)]
    pub fn store_counter(&self, n: u64) {
        self.current.read().counter.store(n, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub fn backdate_old_keys(&self) {
        if let Some((_, ref mut stored_at)) = *self.old.write() {
            *stored_at = Instant::now() - OLD_KEY_RETENTION - Duration::from_millis(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::derive_initial_keys;

    fn test_keypair(seed: u8) -> (StaticSecret, PublicKey) {
        let mut key_bytes = [0u8; 32];
        key_bytes[0] = seed;
        for (i, byte) in key_bytes.iter_mut().enumerate().skip(1) {
            *byte = seed.wrapping_mul(i as u8).wrapping_add(seed);
        }
        let secret = StaticSecret::from(key_bytes);
        let public = PublicKey::from(&secret);
        (secret, public)
    }

    fn alice() -> (StaticSecret, PublicKey) {
        test_keypair(1)
    }

    fn bob() -> (StaticSecret, PublicKey) {
        test_keypair(2)
    }

    fn make_initial_session() -> Session {
        let (alice_sk, alice_pk) = alice();
        let (_bob_sk, bob_pk) = bob();
        let (keys, _phase) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let idx = ReceiverIndex(42);
        Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            keys,
            idx,
            &SessionConfig::default(),
        )
        .unwrap()
    }

    fn make_upgraded_keys() -> KeyPair {
        // Just derive different keys for testing upgrade
        let (alice_sk, alice_pk) = test_keypair(10);
        let (_bob_sk, bob_pk) = test_keypair(20);
        let (keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        keys
    }

    fn make_rekey_keys() -> KeyPair {
        let (sk, pk) = test_keypair(30);
        let (_, pk2) = test_keypair(40);
        let (keys, _) = derive_initial_keys(&sk, &pk, &pk2).unwrap();
        keys
    }

    #[test]
    fn new_initial_creates_correct_state() {
        let session = make_initial_session();

        assert_eq!(session.state(), SessionState::Initial);
        assert_eq!(session.key_phase(), KeyPhase(0));
        assert_eq!(session.our_receiver_index(), ReceiverIndex(42));
        assert!(session.their_receiver_index().is_none());
        assert!(session.upgrade_deadline.read().is_some());
        assert!(session.rekey_deadline.read().is_none());
        assert!(session.rekey_at.read().is_none());
        // Ephemeral keypair is now generated at construction
        assert!(session.our_ephemeral_public().is_some());
        assert!(session.their_ephemeral_public().is_none());
        assert!(!session.has_old_keys());
    }

    #[test]
    fn new_initial_generates_ephemeral_keypair() {
        let session = make_initial_session();
        let eph_pub = session.our_ephemeral_public();
        assert!(
            eph_pub.is_some(),
            "ephemeral public key should be generated at construction"
        );
        // Verify hint_key is populated
        assert_ne!(session.hint_key(), &[0u8; 32]);
    }

    #[test]
    fn upgrade_transitions_to_upgraded() {
        let session = make_initial_session();
        let upgraded_keys = make_upgraded_keys();

        session.upgrade(upgraded_keys).unwrap();

        assert_eq!(session.state(), SessionState::Upgraded);
        assert_eq!(session.key_phase(), KeyPhase(1));
        assert!(session.upgrade_deadline.read().is_none());
        assert!(session.rekey_at.read().is_some());
        assert_eq!(session.current_counter(), 0);
    }

    #[test]
    fn upgrade_from_wrong_state_fails() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        // Already Upgraded, cannot upgrade again
        let result = session.upgrade(make_upgraded_keys());
        assert!(result.is_err());
    }

    #[test]
    fn start_rekey_transitions_to_rekeying() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();

        assert_eq!(session.state(), SessionState::Rekeying);
        assert!(session.rekey_deadline.read().is_some());
        assert!(session.our_ephemeral_public().is_some());
    }

    #[test]
    fn start_rekey_from_wrong_state_fails() {
        let session = make_initial_session();

        let (eph_sk, eph_pk) = test_keypair(50);
        let result = session.start_rekey(eph_sk, eph_pk);
        assert!(result.is_err());
    }

    #[test]
    fn complete_rekey_transitions_back_to_upgraded() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();

        let new_keys = make_rekey_keys();
        let new_idx = ReceiverIndex(99);
        session.complete_rekey(new_keys, new_idx).unwrap();

        assert_eq!(session.state(), SessionState::Upgraded);
        assert_eq!(session.key_phase(), KeyPhase(2));
        assert_eq!(session.our_receiver_index(), ReceiverIndex(99));
        assert!(session.has_old_keys());
        assert_eq!(session.old_receiver_index(), Some(ReceiverIndex(42)));
        assert!(session.rekey_deadline.read().is_none());
        assert!(session.rekey_at.read().is_some());
        assert_eq!(session.current_counter(), 0);
        assert!(session.our_ephemeral_public().is_none());
    }

    #[test]
    fn complete_rekey_from_wrong_state_fails() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let result = session.complete_rekey(make_rekey_keys(), ReceiverIndex(99));
        assert!(result.is_err());
    }

    #[test]
    fn next_counter_increments_atomically() {
        let session = make_initial_session();

        assert_eq!(session.next_counter(), Some(Counter(0)));
        assert_eq!(session.next_counter(), Some(Counter(1)));
        assert_eq!(session.next_counter(), Some(Counter(2)));
        assert_eq!(session.current_counter(), 3);
    }

    #[test]
    fn next_counter_returns_none_at_limit() {
        let session = make_initial_session();
        session.store_counter(COUNTER_REKEY_LIMIT);

        assert_eq!(session.next_counter(), None);
        // Counter should not have advanced
        assert_eq!(session.current_counter(), COUNTER_REKEY_LIMIT);
    }

    fn upgraded_session_ready_to_rekey() -> Session {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();
        session
    }

    #[test]
    fn publish_before_reset_no_key_nonce_reuse() {
        // Sender allocates+binds, THEN writer rekeys (publish-before-reset).
        let session = upgraded_session_ready_to_rekey();
        let token = session.allocate_send().unwrap();
        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();
        let token2 = session.allocate_send().unwrap();
        let a = (token.phase.0, token.counter.0);
        let b = (token2.phase.0, token2.counter.0);
        assert_ne!(
            a, b,
            "publish-before-reset must not repeat (phase, nonce): {a:?}"
        );
    }

    #[test]
    fn reset_before_publish_no_key_nonce_reuse() {
        // Writer rekeys BETWEEN next_counter and keys() (reset-before-publish).
        // The falsifying schedule: allocate N under epoch p, rekey, then
        // encrypt under p+1 keys with N — after rekey, p+1 also starts at 0
        // so (p+1, 0) is issued twice.
        use std::sync::{Arc as StdArc, Barrier};
        use std::thread;

        let session = StdArc::new(upgraded_session_ready_to_rekey());
        let allocated = StdArc::new(Barrier::new(2));
        let rekeyed = StdArc::new(Barrier::new(2));
        let allocated_h = StdArc::clone(&allocated);
        let rekeyed_h = StdArc::clone(&rekeyed);
        session.set_alloc_yield(move || {
            allocated_h.wait();
            rekeyed_h.wait();
        });

        let sender = {
            let session = StdArc::clone(&session);
            thread::spawn(move || session.allocate_send().unwrap())
        };

        allocated.wait();
        let (eph_sk, eph_pk) = test_keypair(51);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();
        rekeyed.wait();

        let token = sender.join().unwrap();
        let token2 = session.allocate_send().unwrap();
        let pairs = [
            (token.phase.0, token.counter.0),
            (token2.phase.0, token2.counter.0),
        ];
        assert_ne!(
            pairs[0], pairs[1],
            "reset-before-publish reused (phase, nonce) {:?}",
            pairs[0]
        );
        assert_ne!(
            token.phase,
            session.key_phase(),
            "in-flight send must stay on the pre-rekey epoch, got phase {:?}",
            token.phase
        );
    }

    #[test]
    fn concurrent_senders_across_rekey_unique_pairs() {
        use std::collections::HashSet;
        use std::sync::{Arc as StdArc, Mutex};
        use std::thread;

        let session = StdArc::new(upgraded_session_ready_to_rekey());
        let pairs = StdArc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let session = StdArc::clone(&session);
            let pairs = StdArc::clone(&pairs);
            handles.push(thread::spawn(move || {
                for _ in 0..32 {
                    if let Some(t) = session.allocate_send() {
                        pairs.lock().unwrap().push((t.phase.0, t.counter.0));
                    }
                }
            }));
        }
        let (eph_sk, eph_pk) = test_keypair(52);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();
        for h in handles {
            h.join().unwrap();
        }
        let collected = pairs.lock().unwrap();
        let unique: HashSet<_> = collected.iter().copied().collect();
        assert_eq!(
            unique.len(),
            collected.len(),
            "duplicate (phase, nonce) under concurrent send+rekey"
        );
    }

    #[test]
    fn should_retransmit_ephemeral_in_initial_and_rekeying() {
        let session = make_initial_session();
        assert!(session.should_retransmit_ephemeral());

        session.upgrade(make_upgraded_keys()).unwrap();
        assert!(!session.should_retransmit_ephemeral());

        // Start rekey — should retransmit again
        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        assert!(session.should_retransmit_ephemeral());
    }

    #[test]
    fn process_received_counter_replay_check() {
        let session = make_initial_session();

        assert!(session.process_received_counter(Counter(0), false));
        assert!(session.process_received_counter(Counter(1), false));
        // Replay of counter 0 should fail
        assert!(!session.process_received_counter(Counter(0), false));
    }

    #[test]
    fn process_received_counter_old_keys() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();

        // Old keys replay window should work
        assert!(session.process_received_counter(Counter(0), true));
        assert!(!session.process_received_counter(Counter(0), true));

        // New keys replay window is independent
        assert!(session.process_received_counter(Counter(0), false));
    }

    #[test]
    fn check_deadlines_none_when_fresh() {
        let session = make_initial_session();
        assert_eq!(session.check_deadlines(), SessionAction::None);
    }

    #[test]
    fn check_deadlines_cleanup_old_keys() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();

        session.backdate_old_keys();

        assert!(matches!(
            session.check_deadlines(),
            SessionAction::CleanupOldKeys { .. }
        ));
        assert!(!session.has_old_keys());
        assert!(session.old_receiver_index().is_none());
    }

    #[test]
    fn check_deadlines_force_rekey_on_counter() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        session.store_counter(COUNTER_FORCE_REKEY_THRESHOLD);

        assert_eq!(session.check_deadlines(), SessionAction::ForceRekey);
    }

    #[test]
    fn check_deadlines_force_rekey_on_timer() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        // Backdate rekey_at to trigger time-based rekey
        *session.rekey_at.write() = Some(Instant::now() - Duration::from_millis(1));

        assert_eq!(session.check_deadlines(), SessionAction::ForceRekey);
    }

    /// Run `op` on another thread while this thread holds `state`, and assert
    /// `op` never holds the lock `is_free` probes while it waits for `state`.
    /// `settle` then mutates the session before `state` is released.
    fn assert_waits_for_state_first<T: Send + 'static>(
        session: &Arc<Session>,
        op: impl FnOnce(&Session) -> T + Send + 'static,
        is_free: impl Fn(&Session) -> bool,
        settle: impl FnOnce(&Session, &mut SessionState),
    ) -> T {
        let mut state = session.state.write();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = Arc::clone(session);
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let _ = done_tx.send(op(&worker));
        });
        started_rx.recv().unwrap();
        for _ in 0..100 {
            assert!(
                is_free(session),
                "lock-order inversion: a field lock is held while waiting for `state`"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        settle(session, &mut state);
        drop(state);
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("session operation deadlocked")
    }

    #[test]
    fn rekey_deadline_retries_then_expires_without_deadlock() {
        let session = Arc::new(upgraded_session_ready_to_rekey());
        let (eph_sk, eph_pk) = test_keypair(53);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        let mut now = session.rekey_deadline.read().unwrap();

        // Run on a worker so a self-deadlock fails the test instead of hanging it.
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = Arc::clone(&session);
        std::thread::spawn(move || {
            for _ in 0..=MAX_REKEY_RETRIES {
                let before = worker.check_deadlines_at(now - Duration::from_millis(1));
                let at = worker.check_deadlines_at(now);
                let _ = tx.send((before, at, worker.state()));
                now += REKEY_DEADLINE;
            }
        });
        let next = || {
            rx.recv_timeout(Duration::from_secs(10))
                .expect("check_deadlines_at deadlocked on rekey timeout")
        };

        for retries_remaining in (0..MAX_REKEY_RETRIES).rev() {
            assert_eq!(
                next(),
                (
                    SessionAction::None,
                    SessionAction::RekeyDeadlineExpired { retries_remaining },
                    SessionState::Rekeying,
                )
            );
        }
        assert_eq!(
            next(),
            (
                SessionAction::None,
                SessionAction::SessionExpired,
                SessionState::Expired,
            )
        );
        assert_eq!(*session.rekey_retries.read(), MAX_REKEY_RETRIES);
        assert!(session.rekey_deadline.read().is_none());
    }

    /// The final rekey timeout moves the session to `Expired`, so it needs
    /// `state` as well as `rekey_retries`; rekey completion takes them in the
    /// order `state`, `rekey_retries`.
    #[test]
    fn final_rekey_timeout_racing_completion_neither_deadlocks_nor_expires() {
        let session = Arc::new(upgraded_session_ready_to_rekey());
        let (eph_sk, eph_pk) = test_keypair(54);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        *session.rekey_retries.write() = MAX_REKEY_RETRIES;
        let past_deadline = session.rekey_deadline.read().unwrap();

        let action = assert_waits_for_state_first(
            &session,
            move |s| s.check_deadlines_at(past_deadline),
            |s| s.rekey_retries.try_write().is_some(),
            |s, state| {
                // The same writes a completing rekey makes under `state`.
                *s.rekey_deadline.write() = None;
                *s.rekey_retries.write() = 0;
                *state = SessionState::Upgraded;
            },
        );
        assert_eq!(action, SessionAction::None);
        assert_eq!(session.state(), SessionState::Upgraded);
    }

    /// A late cookie challenge on a session with no pending handshake reads
    /// `state` for its error; starting a rekey takes `state`, then `pending_v2`.
    #[test]
    fn cookie_retry_without_pending_handshake_takes_state_first() {
        let session = Arc::new(upgraded_session_ready_to_rekey());
        let result = assert_waits_for_state_first(
            &session,
            |s| s.retry_v2_init_with_cookie([0u8; COOKIE_SIZE]).map(|_| ()),
            |s| s.pending_v2.try_write().is_some(),
            |_, _| {},
        );
        assert!(matches!(
            result,
            Err(ProofNetError::InvalidStateTransition { ref from, .. }) if from == "Upgraded"
        ));
    }

    /// Static-only keys repeat for every session between the same identities
    /// while the counter restarts at 0, so `Initial` must not issue a token.
    #[test]
    fn allocate_send_refused_until_upgraded() {
        let session = make_initial_session();
        assert!(session.allocate_send().is_none());
        assert_eq!(session.current_counter(), 0);

        session.upgrade(make_upgraded_keys()).unwrap();
        let token = session.allocate_send().unwrap();
        assert_eq!((token.phase, token.counter), (KeyPhase(1), Counter(0)));
    }

    #[test]
    fn set_their_receiver_index() {
        let session = make_initial_session();
        assert!(session.their_receiver_index().is_none());

        session.set_their_receiver_index(ReceiverIndex(77));
        assert_eq!(session.their_receiver_index(), Some(ReceiverIndex(77)));
    }

    #[test]
    fn set_their_ephemeral_public() {
        let session = make_initial_session();
        let (_, eph_pk) = test_keypair(60);

        session.set_their_ephemeral_public(eph_pk);
        assert_eq!(session.their_ephemeral_public(), Some(eph_pk));
    }

    #[test]
    fn ephemeral_freshness_check() {
        let session = make_initial_session();
        let (_, eph1) = test_keypair(70);
        let (_, eph2) = test_keypair(71);

        // New ephemeral is fresh
        assert!(session.is_ephemeral_fresh(&eph1));

        // After recording it, it's no longer fresh
        session.set_their_ephemeral_public(eph1);
        session.upgrade(make_upgraded_keys()).unwrap();
        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();

        assert!(!session.is_ephemeral_fresh(&eph1));
        assert!(session.is_ephemeral_fresh(&eph2));
    }

    #[test]
    fn peer_static_public_accessor() {
        let session = make_initial_session();
        let (_, bob_pk) = bob();
        assert_eq!(session.peer_static_public().as_bytes(), bob_pk.as_bytes());
    }

    #[test]
    fn validate_counter_accepts_and_rejects_via_shared_ref() {
        let session = make_initial_session();
        assert!(session.validate_counter(Counter(0), false));
        assert!(session.validate_counter(Counter(1), false));
        // Replay should be rejected
        assert!(!session.validate_counter(Counter(0), false));
    }

    #[test]
    fn validate_counter_old_keys_via_shared_ref() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();

        // Old keys replay window via shared ref
        assert!(session.validate_counter(Counter(0), true));
        assert!(!session.validate_counter(Counter(0), true));
        // New keys independent
        assert!(session.validate_counter(Counter(0), false));
    }

    #[test]
    fn upgrade_with_ephemeral_rejects_zero_peer_key() {
        let session = make_initial_session();
        let err = session
            .upgrade_with_ephemeral(PublicKey::from([0u8; 32]))
            .unwrap_err();
        assert!(
            matches!(err, ProofNetError::NonContributoryKey),
            "zero ephemeral must be NonContributoryKey, got {err:?}"
        );
    }

    #[test]
    fn rekey_with_ephemeral_rejects_zero_peer_key() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();
        session.initiate_rekey(ReceiverIndex(99)).unwrap();
        let err = session
            .rekey_with_ephemeral(PublicKey::from([0u8; 32]))
            .unwrap_err();
        assert!(
            matches!(err, ProofNetError::NonContributoryKey),
            "zero rekey ephemeral must be NonContributoryKey, got {err:?}"
        );
    }

    #[test]
    fn upgrade_with_ephemeral_full_dh() {
        // Create sessions for Alice and Bob, then test upgrade_with_ephemeral
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();

        let (alice_keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let alice_session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            alice_keys,
            ReceiverIndex(1),
            &SessionConfig::default(),
        )
        .unwrap();

        let (bob_keys, _) = derive_initial_keys(&bob_sk, &bob_pk, &alice_pk).unwrap();
        let bob_session = Session::new_initial(
            &bob_sk,
            bob_pk,
            alice_pk,
            bob_keys,
            ReceiverIndex(2),
            &SessionConfig::default(),
        )
        .unwrap();

        // Get each other's ephemeral public keys
        let alice_eph = alice_session.our_ephemeral_public().unwrap();
        let bob_eph = bob_session.our_ephemeral_public().unwrap();

        // Each side upgrades with the other's ephemeral
        alice_session.upgrade_with_ephemeral(bob_eph).unwrap();
        bob_session.upgrade_with_ephemeral(alice_eph).unwrap();

        assert_eq!(alice_session.state(), SessionState::Upgraded);
        assert_eq!(bob_session.state(), SessionState::Upgraded);

        // Verify they derived the same keys (Alice's send = Bob's recv, Alice's recv = Bob's send)
        let alice_keys = alice_session.keys();
        let bob_keys = bob_session.keys();
        assert_eq!(alice_keys.send.as_bytes(), bob_keys.recv.as_bytes());
        assert_eq!(alice_keys.recv.as_bytes(), bob_keys.send.as_bytes());
    }

    #[test]
    fn upgrade_with_ephemeral_expired_state_fails() {
        // Expired sessions reject upgrade — caller must rebuild via add_peer
        let (alice_sk, alice_pk) = alice();
        let (_bob_sk, bob_pk) = bob();
        let (keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            keys,
            ReceiverIndex(42),
            &SessionConfig::default(),
        )
        .unwrap();
        session.upgrade(make_upgraded_keys()).unwrap();
        *session.state.write() = SessionState::Expired;

        let (_, eph_pk) = test_keypair(60);
        let result = session.upgrade_with_ephemeral(eph_pk);
        assert!(result.is_err());
    }

    #[test]
    fn upgrade_with_ephemeral_idempotent_same_key() {
        // Full two-party setup so their_ephemeral_public is stored
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();
        let (alice_keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let (bob_keys, _) = derive_initial_keys(&bob_sk, &bob_pk, &alice_pk).unwrap();
        let alice_session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            alice_keys,
            ReceiverIndex(1),
            &SessionConfig::default(),
        )
        .unwrap();
        let bob_session = Session::new_initial(
            &bob_sk,
            bob_pk,
            alice_pk,
            bob_keys,
            ReceiverIndex(2),
            &SessionConfig::default(),
        )
        .unwrap();

        let bob_eph = bob_session.our_ephemeral_public().unwrap();

        // First upgrade — normal
        alice_session.upgrade_with_ephemeral(bob_eph).unwrap();
        assert_eq!(alice_session.state(), SessionState::Upgraded);
        let keys_after_first = alice_session.keys();

        // Second upgrade with same ephemeral — should be idempotent no-op
        alice_session.upgrade_with_ephemeral(bob_eph).unwrap();
        assert_eq!(alice_session.state(), SessionState::Upgraded);
        let keys_after_second = alice_session.keys();

        // Keys should be unchanged
        assert_eq!(
            keys_after_first.send.as_bytes(),
            keys_after_second.send.as_bytes()
        );
        assert_eq!(
            keys_after_first.recv.as_bytes(),
            keys_after_second.recv.as_bytes()
        );
    }

    #[test]
    fn upgrade_with_ephemeral_different_key_signals_rebuild() {
        // Full two-party setup
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();
        let (alice_keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let (bob_keys, _) = derive_initial_keys(&bob_sk, &bob_pk, &alice_pk).unwrap();
        let alice_session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            alice_keys,
            ReceiverIndex(1),
            &SessionConfig::default(),
        )
        .unwrap();
        let bob_session = Session::new_initial(
            &bob_sk,
            bob_pk,
            alice_pk,
            bob_keys,
            ReceiverIndex(2),
            &SessionConfig::default(),
        )
        .unwrap();

        let bob_eph = bob_session.our_ephemeral_public().unwrap();

        // First upgrade
        alice_session.upgrade_with_ephemeral(bob_eph).unwrap();
        assert_eq!(alice_session.state(), SessionState::Upgraded);

        // Second upgrade with DIFFERENT ephemeral — should signal rebuild
        let (_, new_eph) = test_keypair(99);
        let result = alice_session.upgrade_with_ephemeral(new_eph);
        assert!(result.is_err());
    }

    #[test]
    fn hint_key_getter() {
        let session = make_initial_session();
        let (alice_sk, _) = alice();
        let (_, bob_pk) = bob();
        let static_shared = kdf::compute_static_shared(&alice_sk, &bob_pk).unwrap();
        let expected = mac::compute_hint_key(&static_shared);
        assert_eq!(session.hint_key(), &expected);
    }

    #[test]
    fn initiate_rekey_transitions_to_rekeying() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        session.initiate_rekey(ReceiverIndex(100)).unwrap();

        assert_eq!(session.state(), SessionState::Rekeying);
        assert!(session.our_ephemeral_public().is_some());
        assert!(session.should_retransmit_ephemeral());
    }

    #[test]
    fn initiate_rekey_from_wrong_state_fails() {
        let session = make_initial_session();
        // Still in Initial, not Upgraded
        let result = session.initiate_rekey(ReceiverIndex(100));
        assert!(result.is_err());
    }

    #[test]
    fn rekey_with_ephemeral_full_cycle() {
        // Create Alice and Bob sessions, upgrade them, then rekey
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();

        let (alice_keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let alice_session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            alice_keys,
            ReceiverIndex(1),
            &SessionConfig::default(),
        )
        .unwrap();

        let (bob_keys, _) = derive_initial_keys(&bob_sk, &bob_pk, &alice_pk).unwrap();
        let bob_session = Session::new_initial(
            &bob_sk,
            bob_pk,
            alice_pk,
            bob_keys,
            ReceiverIndex(2),
            &SessionConfig::default(),
        )
        .unwrap();

        // Initial upgrade
        let alice_eph = alice_session.our_ephemeral_public().unwrap();
        let bob_eph = bob_session.our_ephemeral_public().unwrap();
        alice_session.upgrade_with_ephemeral(bob_eph).unwrap();
        bob_session.upgrade_with_ephemeral(alice_eph).unwrap();

        assert_eq!(alice_session.key_phase(), KeyPhase(1));
        assert_eq!(bob_session.key_phase(), KeyPhase(1));

        // Now rekey: both sides initiate
        alice_session.initiate_rekey(ReceiverIndex(10)).unwrap();
        bob_session.initiate_rekey(ReceiverIndex(20)).unwrap();

        // Exchange new ephemerals
        let alice_new_eph = alice_session.our_ephemeral_public().unwrap();
        let bob_new_eph = bob_session.our_ephemeral_public().unwrap();

        alice_session.rekey_with_ephemeral(bob_new_eph).unwrap();
        bob_session.rekey_with_ephemeral(alice_new_eph).unwrap();

        // Both should be Upgraded with key_phase 2
        assert_eq!(alice_session.state(), SessionState::Upgraded);
        assert_eq!(bob_session.state(), SessionState::Upgraded);
        assert_eq!(alice_session.key_phase(), KeyPhase(2));
        assert_eq!(bob_session.key_phase(), KeyPhase(2));

        // Keys should agree (Alice's send = Bob's recv)
        let alice_keys = alice_session.keys();
        let bob_keys = bob_session.keys();
        assert_eq!(alice_keys.send.as_bytes(), bob_keys.recv.as_bytes());
        assert_eq!(alice_keys.recv.as_bytes(), bob_keys.send.as_bytes());

        // Old keys should be retained
        assert!(alice_session.has_old_keys());
        assert!(bob_session.has_old_keys());
        assert_eq!(alice_session.our_receiver_index(), ReceiverIndex(10));
        assert_eq!(bob_session.our_receiver_index(), ReceiverIndex(20));
    }

    #[test]
    fn rekey_with_ephemeral_wrong_state_fails() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        // Not in Rekeying state
        let (_, eph_pk) = test_keypair(60);
        let result = session.rekey_with_ephemeral(eph_pk);
        assert!(result.is_err());
    }

    #[test]
    fn cleanup_old_keys_returns_old_receiver_index() {
        let session = make_initial_session();
        session.upgrade(make_upgraded_keys()).unwrap();

        let (eph_sk, eph_pk) = test_keypair(50);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();

        session.backdate_old_keys();

        match session.check_deadlines() {
            SessionAction::CleanupOldKeys { old_receiver_index } => {
                assert_eq!(old_receiver_index, Some(ReceiverIndex(42)));
            }
            other => panic!("expected CleanupOldKeys, got {:?}", other),
        }
    }

    #[test]
    fn session_config_default_validates() {
        let config = SessionConfig::default();
        assert_eq!(config.session_lifetime, SESSION_LIFETIME);
        assert_eq!(config.rekey_interval, REKEY_INTERVAL);
        assert_eq!(config.upgrade_deadline, UPGRADE_DEADLINE);
        assert_eq!(config.rekey_deadline, REKEY_DEADLINE);
        assert_eq!(config.old_key_retention, OLD_KEY_RETENTION);
        assert_eq!(config.max_rekey_retries, MAX_REKEY_RETRIES);
    }

    #[test]
    fn session_config_invalid_lifetime_too_short() {
        let result = SessionConfig::new(
            Duration::from_secs(10),  // upgrade_deadline
            Duration::from_secs(10),  // rekey_deadline
            Duration::from_secs(120), // rekey_interval
            Duration::from_secs(5),   // old_key_retention
            Duration::from_secs(150), // session_lifetime (too short: 150 <= 120 + 10*3 = 150)
            3,
        );
        assert!(matches!(
            result,
            Err(ProofNetError::InvalidSessionConfig(_))
        ));
    }

    #[test]
    fn session_config_invalid_rekey_shorter_than_upgrade() {
        let result = SessionConfig::new(
            Duration::from_secs(120), // upgrade_deadline (larger than rekey_interval!)
            Duration::from_secs(10),
            Duration::from_secs(60), // rekey_interval < upgrade_deadline
            Duration::from_secs(5),
            Duration::from_secs(600),
            3,
        );
        assert!(matches!(
            result,
            Err(ProofNetError::InvalidSessionConfig(_))
        ));
    }

    #[test]
    fn session_config_zero_lifetime_fails() {
        let result = SessionConfig::new(
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(120),
            Duration::from_secs(5),
            Duration::ZERO,
            3,
        );
        assert!(matches!(
            result,
            Err(ProofNetError::InvalidSessionConfig(_))
        ));
    }

    #[test]
    fn session_config_custom_valid() {
        // Longer lifetime for relay-mediated sessions
        let config = SessionConfig::new(
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(120),
            Duration::from_secs(5),
            Duration::from_secs(600), // 10 minutes
            3,
        )
        .unwrap();
        assert_eq!(config.session_lifetime, Duration::from_secs(600));
    }

    #[test]
    fn session_with_custom_config_uses_config_values() {
        let config = SessionConfig::new(
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(120),
            Duration::from_secs(5),
            Duration::from_secs(600),
            3,
        )
        .unwrap();

        let (alice_sk, alice_pk) = alice();
        let (_, bob_pk) = bob();
        let (keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let session = Session::new_initial(
            &alice_sk,
            alice_pk,
            bob_pk,
            keys,
            ReceiverIndex(42),
            &config,
        )
        .unwrap();

        assert_eq!(session.state(), SessionState::Initial);
        // Session should use the custom config, not the hardcoded constants
    }

    #[test]
    fn session_config_overflow_rekey_cycle_rejected() {
        // rekey_deadline * max_rekey_retries would overflow Duration
        let result = SessionConfig::new(
            Duration::from_secs(10),
            Duration::from_secs(5),
            Duration::from_secs(120),
            Duration::from_secs(5),
            Duration::from_secs(600),
            u32::MAX, // overflow trigger
        );
        assert!(matches!(
            result,
            Err(ProofNetError::InvalidSessionConfig(_))
        ));
    }

    #[test]
    fn respond_v2_rekey_advances_rekey_at_and_rejects_stale_index_accurately() {
        use crate::protocol::wire::WIRE_VERSIONS_V1_V2;
        struct StepClock {
            base: Instant,
            offset_secs: AtomicU64,
            unix_us: AtomicU64,
        }
        impl SessionClock for StepClock {
            fn monotonic_now(&self) -> Instant {
                self.base + Duration::from_secs(self.offset_secs.load(Ordering::Acquire))
            }
            fn unix_micros(&self) -> u64 {
                self.unix_us.fetch_add(1, Ordering::AcqRel)
            }
        }

        let clock = Arc::new(StepClock {
            base: Instant::now(),
            offset_secs: AtomicU64::new(0),
            unix_us: AtomicU64::new(1_700_000_000_000_000),
        });
        let (a_sk, a_pk) = alice();
        let (b_sk, b_pk) = bob();
        let (win_sk, win_pk, lose_sk, lose_pk) = if a_pk.as_bytes() < b_pk.as_bytes() {
            (a_sk, a_pk, b_sk, b_pk)
        } else {
            (b_sk, b_pk, a_sk, a_pk)
        };
        let cfg = SessionConfig::default();

        // Initial handshake: winner initiates, loser responds and confirms.
        let (winner, init) = Session::new_v2_initiator_with_clock(
            &win_sk,
            win_pk,
            lose_pk,
            ReceiverIndex(100),
            WIRE_VERSIONS_V1_V2,
            None,
            Counter(1),
            &cfg,
            clock.clone(),
        )
        .unwrap();
        let (loser, resp) = Session::new_v2_responder_with_clock(
            &lose_sk,
            lose_pk,
            win_pk,
            ReceiverIndex(200),
            &init,
            &cfg,
            clock.clone(),
        )
        .unwrap();
        winner.complete_v2_initiator(&resp).unwrap();
        assert!(loser.confirm_responder_from_initiator());

        // Advance to 120s rekey interval: both trigger ForceRekey simultaneously.
        clock.offset_secs.store(120, Ordering::Release);
        assert_eq!(winner.check_deadlines(), SessionAction::ForceRekey);
        assert_eq!(loser.check_deadlines(), SessionAction::ForceRekey);

        let win_rk = winner
            .initiate_v2_rekey(
                ReceiverIndex(101),
                ReceiverIndex(200),
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let lose_rk = loser
            .initiate_v2_rekey(
                ReceiverIndex(201),
                ReceiverIndex(100),
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();

        // Winner ignores loser's concurrent rekey 0x07.
        assert!(matches!(
            winner.respond_v2_rekey(&lose_rk, ReceiverIndex(102)),
            Err(ProofNetError::RekeyGlareIgnored)
        ));

        // Loser yields to winner's rekey 0x07: `rekey_at` must advance by rekey_interval
        // (from t=120s to t=240s) and immediate ticks must NOT re-emit ForceRekey.
        assert_eq!(
            *loser.rekey_at.read(),
            Some(clock.base + Duration::from_secs(120))
        );
        let lose_res = loser.respond_v2_rekey(&win_rk, ReceiverIndex(202)).unwrap();
        assert_eq!(lose_res.aborted_pending_index, Some(ReceiverIndex(201)));
        assert_eq!(loser.state(), SessionState::Upgraded);
        assert_eq!(
            *loser.rekey_at.read(),
            Some(clock.base + Duration::from_secs(240)),
            "respond_v2_rekey at t=120s must directly advance rekey_at to t=240s"
        );
        assert_eq!(loser.check_deadlines(), SessionAction::None);

        clock.offset_secs.store(125, Ordering::Release);
        assert_eq!(loser.check_deadlines(), SessionAction::None);

        // Winner completes 0x08 -> ReceiverIndex(100) is now retired (`old_receiver_index`).
        winner.complete_v2_initiator(&lose_res.resp).unwrap();

        // A MAC-valid rekey 0x07 targeting retired ReceiverIndex(100) must report
        // `StaleRekeyReceiverIndex(100)`, NOT `InvalidReceiverIndex` ("reserved NONE sentinel").
        let stale_err = winner
            .respond_v2_rekey(&lose_rk, ReceiverIndex(103))
            .err()
            .expect("stale rekey index must fail");
        assert!(
            matches!(stale_err, ProofNetError::StaleRekeyReceiverIndex(100)),
            "expected StaleRekeyReceiverIndex(100), got {stale_err:?}"
        );
        assert!(
            !stale_err.to_string().contains("reserved NONE sentinel"),
            "non-zero stale receiver index error must not claim reserved NONE sentinel: {stale_err}"
        );

        // Tampered MAC targeting retired ReceiverIndex(100) must fail with InvalidSetupMac
        // (does not leak epoch state to unauthenticated senders).
        let mut forged = lose_rk.clone();
        forged.sender_mac[0] ^= 0xFF;
        assert!(matches!(
            winner.respond_v2_rekey(&forged, ReceiverIndex(103)),
            Err(ProofNetError::InvalidSetupMac(_))
        ));

        // Reserved ReceiverIndex::NONE (0) still returns InvalidReceiverIndex(0).
        let mut zero_idx = lose_rk;
        zero_idx.receiver_index = ReceiverIndex::NONE;
        let zero_err = winner
            .respond_v2_rekey(&zero_idx, ReceiverIndex(103))
            .err()
            .expect("NONE sentinel must fail");
        assert!(matches!(zero_err, ProofNetError::InvalidReceiverIndex(0)));
        assert!(zero_err.to_string().contains("reserved NONE sentinel"));
    }

    #[test]
    fn promote_next_unconfirmed_returns_aborted_pending_receiver_index() {
        use crate::protocol::wire::WIRE_VERSIONS_V1_V2;
        let (a_sk, a_pk) = alice();
        let (b_sk, b_pk) = bob();
        let cfg = SessionConfig::default();

        let (init_sess, init) = Session::new_v2_initiator(
            &a_sk,
            a_pk,
            b_pk,
            ReceiverIndex(300),
            WIRE_VERSIONS_V1_V2,
            None,
            &cfg,
        )
        .unwrap();
        let (resp_sess, resp) =
            Session::new_v2_responder(&b_sk, b_pk, a_pk, ReceiverIndex(400), &init, &cfg).unwrap();
        init_sess.complete_v2_initiator(&resp).unwrap();
        assert!(resp_sess.confirm_responder_from_initiator());

        let rk = init_sess
            .initiate_v2_rekey(
                ReceiverIndex(301),
                ReceiverIndex(400),
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let rk_res = resp_sess.respond_v2_rekey(&rk, ReceiverIndex(401)).unwrap();
        init_sess.complete_v2_initiator(&rk_res.resp).unwrap();

        // Simulate a manual local rekey initiated while `next_unconfirmed` is pending.
        let _ = resp_sess
            .initiate_v2_rekey(
                ReceiverIndex(402),
                ReceiverIndex(300),
                WIRE_VERSIONS_V1_V2,
                None,
            )
            .unwrap();
        let promoted = resp_sess.promote_next_unconfirmed().unwrap();
        assert_eq!(promoted.aborted_pending_index, Some(ReceiverIndex(402)));
        assert_eq!(promoted.their_receiver_index, ReceiverIndex(301));
    }

    /// A send that a rekey overtakes keeps the receiver index of its own keys, on both sides, and
    /// the next send has the new one.
    #[test]
    fn send_token_carries_the_receiver_index_of_its_epoch() {
        use crate::protocol::wire::WIRE_VERSIONS_V1_V2;
        let (a_sk, a_pk) = alice();
        let (b_sk, b_pk) = bob();
        let cfg = SessionConfig::default();
        let (a, init) = Session::new_v2_initiator(
            &a_sk,
            a_pk,
            b_pk,
            ReceiverIndex(300),
            WIRE_VERSIONS_V1_V2,
            None,
            &cfg,
        )
        .unwrap();
        let (b, resp) =
            Session::new_v2_responder(&b_sk, b_pk, a_pk, ReceiverIndex(400), &init, &cfg).unwrap();
        a.complete_v2_initiator(&resp).unwrap();
        assert!(b.confirm_responder_from_initiator());
        let (a, b) = (Arc::new(a), Arc::new(b));
        let rekey = |ours, theirs, new_theirs| {
            let init = a
                .initiate_v2_rekey(
                    ReceiverIndex(ours),
                    ReceiverIndex(theirs),
                    WIRE_VERSIONS_V1_V2,
                    None,
                )
                .unwrap();
            b.respond_v2_rekey(&init, ReceiverIndex(new_theirs))
                .unwrap()
        };
        let sent = |session: &Session| {
            let token = session.allocate_send().unwrap();
            (token.phase.0, token.counter.0, token.their_receiver_index.0)
        };

        let resp = rekey(301, 400, 401).resp;
        let session = Arc::clone(&a);
        a.set_alloc_yield(move || {
            session.complete_v2_initiator(&resp).unwrap();
        });
        let phase = a.key_phase().0;
        assert_eq!(sent(&a), (phase, 0, 400));
        assert_eq!(sent(&a), (phase + 1, 0, 401));

        let session = Arc::clone(&b);
        b.set_alloc_yield(move || {
            session.promote_next_unconfirmed().unwrap();
        });
        assert_eq!(sent(&b), (phase, 0, 300));
        assert_eq!(sent(&b), (phase + 1, 0, 301));

        // The next two rekeys come without a message between them, so the second one also
        // promotes the first.
        let resp = rekey(302, 401, 402).resp;
        a.complete_v2_initiator(&resp).unwrap();
        assert_eq!(sent(&b), (phase + 1, 1, 301));
        rekey(303, 402, 403);
        assert_eq!(sent(&b), (phase + 2, 0, 302));
    }

    /// Wire v1 learns the index apart from the keys, and keeps it across a rekey.
    #[test]
    fn v1_epochs_keep_the_receiver_index() {
        let session = make_initial_session();
        session.set_their_receiver_index(ReceiverIndex(7));
        session.upgrade(make_upgraded_keys()).unwrap();
        assert_eq!(
            session.allocate_send().unwrap().their_receiver_index,
            ReceiverIndex(7)
        );
        session.set_their_receiver_index(ReceiverIndex(8));
        let (eph_sk, eph_pk) = test_keypair(52);
        session.start_rekey(eph_sk, eph_pk).unwrap();
        session
            .complete_rekey(make_rekey_keys(), ReceiverIndex(99))
            .unwrap();
        assert_eq!(
            session.allocate_send().unwrap().their_receiver_index,
            ReceiverIndex(8)
        );
    }
}
