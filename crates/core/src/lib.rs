//! Pure deterministic PeerZilla policy. No web API dependency; native-testable.

pub mod admission;
pub mod clock;
pub mod error;
pub mod eta;
pub mod invite;
pub mod limits;
pub mod model;
pub mod scheduler;
pub mod state;

pub use error::CoreError;
