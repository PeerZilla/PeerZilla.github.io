//! PeerZilla browser application. The engine, store and i18n are pure Rust and
//! native-testable; the DOM layer compiles only for wasm32.

pub mod engine;
pub mod i18n;
pub mod pairing;
#[cfg(target_arch = "wasm32")]
pub mod web;
