use thiserror::Error;

#[derive(Error, Debug)]
pub enum ProofNetError {
    // --- Hot path errors (zero-alloc, no String) ---
    #[error("AEAD decryption failed")]
    DecryptionFailed,

    #[error("replay detected: counter {0}")]
    ReplayDetected(u64),

    #[error("peer not found for receiver index {0}")]
    PeerNotFound(u32),

    #[error("no route for destination")]
    NoRoute,

    #[error("source IP not in peer's allowed_ips")]
    SourceNotAllowed,

    #[error("packet too short: need {expected}, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    #[error("unknown packet type: {0:#04x}")]
    UnknownPacketType(u8),

    #[error("malformed packet header")]
    MalformedPacket,

    #[error("buffer pool exhausted")]
    BufferPoolExhausted,

    #[error("counter exhausted: rekey required")]
    CounterExhausted,

    #[error("non-contributory X25519 key: Diffie-Hellman shared secret is zero")]
    NonContributoryKey,

    #[error("ML-KEM-768 error: {0}")]
    KemError(&'static str),

    #[error("ML-DSA-65 error: {0}")]
    MlDsaError(&'static str),

    #[error("unsupported multicodec 0x{code:x}: {detail}")]
    UnsupportedMulticodec { code: u64, detail: &'static str },

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("v2 handshake key confirmation failed")]
    HandshakeConfirmFailed,

    #[error("cookie challenge required under load")]
    CookieChallengeRequired,

    #[error("concurrent v2 rekey glare ignored (local static key wins initiator role)")]
    RekeyGlareIgnored,

    #[error("stale rekey receiver index {0}: does not match active or pending-unconfirmed epoch")]
    StaleRekeyReceiverIndex(u32),

    #[error(
        "concurrent v2 initial handshake glare ignored (local static key wins initiator role)"
    )]
    HandshakeGlareIgnored,

    #[error("v2 handshake counter regression: received {received} <= high-water {high_water} (possible initiator clock step-back)")]
    HandshakeCounterRegression { received: u64, high_water: u64 },

    #[error("packet too large for path: attempted {attempted} bytes")]
    PacketTooLarge { attempted: usize },

    // --- Cold path errors (descriptive strings allowed) ---
    #[error("wire protocol downgrade rejected: {0}")]
    DowngradeRejected(String),
    #[error("session expired for peer {peer_fingerprint}")]
    SessionExpired { peer_fingerprint: String },

    #[error("invalid session transition: {from} -> {to}")]
    InvalidStateTransition { from: String, to: String },

    #[error("upgrade deadline exceeded: session stuck in Initial for {elapsed_secs}s")]
    UpgradeDeadlineExceeded { elapsed_secs: u64 },

    #[error("rekey failed after {attempts} attempts")]
    RekeyFailed { attempts: u32 },

    #[error("receiver index collision: {0}")]
    IndexCollision(u32),

    #[error("invalid receiver index {0}: reserved NONE sentinel")]
    InvalidReceiverIndex(u32),

    /// Traffic was attempted on a session that has not completed the
    /// ephemeral upgrade. Static-static (phase-0) keys never carry
    /// application data (GHST-1393): there is no forward secrecy under them
    /// and they repeat across sessions of the same peer pair.
    #[error("session with peer {0} not established: ephemeral upgrade incomplete")]
    SessionNotEstablished(u32),

    #[error("invalid session_setup payload: {0}")]
    InvalidSetupPayload(String),

    /// A Responder-role setup arrived for a session already bound to a
    /// different ephemeral (a reply to an earlier session of ours).
    #[error(
        "stale session_setup: responder setup for a session already bound to another ephemeral"
    )]
    StaleSessionSetup,

    /// A `session_setup` MAC did not verify against the peer's current
    /// session at accept time (e.g. the session was replaced after the
    /// caller's early check).
    #[error("session_setup MAC does not verify against peer {0}'s current session")]
    InvalidSetupMac(u32),

    // --- Config/IO errors ---
    #[error("invalid session config: {0}")]
    InvalidSessionConfig(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("control socket error: {0}")]
    ControlSocket(String),

    // --- Message layer errors ---
    #[error("CBOR serialization error: {0}")]
    CborEncode(String),

    #[error("CBOR deserialization error: {0}")]
    CborDecode(String),

    #[error("fragment reassembly failed: {0}")]
    FragmentReassembly(String),

    #[error("fragment assembler at capacity: {current} in-progress assemblies (max {max})")]
    FragmentCapExceeded { current: usize, max: usize },

    #[error("fragment assembler byte budget exceeded: {retained} retained + {incoming} incoming exceeds maximum {max}")]
    FragmentBytesExceeded {
        retained: usize,
        incoming: usize,
        max: usize,
    },

    #[error("message too large: {size} bytes exceeds maximum {max}")]
    MessageTooLarge { size: usize, max: usize },

    // --- Sealed PQ envelope errors ---
    #[error("sealed envelope invalid: {0}")]
    SealedEnvelopeInvalid(&'static str),

    #[error("sealed envelope expired (exp={exp}, now={now})")]
    SealedEnvelopeExpired { exp: u64, now: u64 },

    #[error("sealed envelope issued in the future (iat={iat}, now={now})")]
    SealedEnvelopeNotYetValid { iat: u64, now: u64 },

    #[error("sealed envelope replay detected")]
    SealedEnvelopeReplay,
}

pub type Result<T> = std::result::Result<T, ProofNetError>;
