pub mod did;
pub mod fingerprint;
pub mod keypair;
pub mod mldsa;

pub use did::{resolve_did_key, resolve_did_key_any, DidDocument};
pub use fingerprint::Fingerprint;
pub use keypair::{IdentityKeypair, KeyAlgorithm, SigningIdentity, VerifyingKeyAny};
pub use mldsa::{
    KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, ML_DSA_65_PK_LEN,
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SPKI_LEN,
};
