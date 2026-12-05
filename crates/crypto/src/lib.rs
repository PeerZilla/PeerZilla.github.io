//! PeerZilla cryptographic suite wrapper (candidate profile; independent review required).
//!
//! No custom primitives: SPAKE2 (RustCrypto `spake2`), HKDF-SHA-256, HMAC-SHA-256
//! and AES-256-GCM from maintained RustCrypto crates.

pub mod aead;
pub mod keys;
pub mod manual;
pub mod pake;
pub mod resume;
pub mod secret;

pub use keys::{DataKeys, Role, SessionKeys};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    Random,
    Aead,
    Replay,
    StaleGeneration,
    KeyExhausted,
    TooLarge,
    Malformed,
    Context,
    Confirmation,
    Expired,
    Closed,
    Protocol(peerzilla_protocol::ProtocolError),
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for CryptoError {}
