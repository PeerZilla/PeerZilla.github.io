//! Canonical PeerZilla wire format. Pure Rust, native-testable.

pub mod cbor;
pub mod control;
pub mod credit;
pub mod frame;
pub mod manifest;
pub mod signal;

/// Typed protocol failures. Any of these closes the affected session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Malformed,
    NonCanonical,
    TooLarge,
    BadLength,
    Version,
    UnknownType,
    Sequence,
    Credit,
    StaleAck,
    Limit,
    State,
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for ProtocolError {}
