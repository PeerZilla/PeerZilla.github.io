//! Broker control messages (JSON over WSS). No file metadata types appear here.
//!
//! Receiver-facing messages carry only per-invitation routes and per-attempt
//! IDs, never the stable share ID. Payloads are opaque base64url strings:
//! PAKE public values and AEAD ciphertext.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const BROKER_VERSION: u32 = 1;
pub const MAX_BROKER_MESSAGE: usize = 64 * 1024;
pub const LEASE_HEARTBEAT_S: u64 = 10;
pub const LEASE_EXPIRY_S: u64 = 45;
pub const MAX_INVITE_TTL_S: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayKind {
    /// Sender → receiver: sender nonce, opaque invitation ID, SPAKE2 message.
    Pake1,
    /// Receiver → sender: SPAKE2 message and receiver confirmation.
    Pake2,
    /// Sender → receiver: sender confirmation. Marks the attempt authenticated.
    Confirm,
    /// Either direction after confirmation: AEAD-sealed signaling record.
    Signal,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "value")]
pub enum JoinRoute {
    /// Four public routing digits.
    Alias(u16),
    /// 128-bit QR route, base64url.
    Qr(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailReason {
    Collision,
    Capacity,
    RateLimited,
    Unavailable,
    Busy,
    Expired,
    Protocol,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "t", deny_unknown_fields)]
pub enum ClientMsg {
    Hello {
        v: u32,
    },
    /// Atomically registers one invitation's numeric alias and QR route.
    Register {
        share: String,
        epoch: u64,
        alias: u16,
        qr: String,
        ttl_s: u64,
    },
    Renew {},
    Revoke {
        epoch: Option<u64>,
    },
    Join {
        route: JoinRoute,
        attempt: String,
        payload: String,
    },
    Relay {
        attempt: String,
        kind: RelayKind,
        payload: String,
    },
    Close {
        attempt: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "t", deny_unknown_fields)]
pub enum ServerMsg {
    Welcome {
        v: u32,
    },
    Registered {
        epoch: u64,
    },
    RegisterFailed {
        epoch: u64,
        reason: FailReason,
    },
    /// To the receiver: join forwarded, awaiting the owner (JOIN_PENDING).
    JoinPending {
        attempt: String,
    },
    /// To the share owner.
    Incoming {
        attempt: String,
        route: JoinRoute,
        payload: String,
    },
    Relay {
        attempt: String,
        kind: RelayKind,
        payload: String,
    },
    Closed {
        attempt: String,
        reason: FailReason,
    },
    Error {
        reason: FailReason,
    },
}

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// Decodes base64url with an explicit decoded-length cap before allocation.
pub fn unb64(s: &str, max: usize) -> Option<Vec<u8>> {
    if s.len() > max.div_ceil(3) * 4 + 4 {
        return None;
    }
    let v = B64.decode(s).ok()?;
    (v.len() <= max).then_some(v)
}

pub fn unb64_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    unb64(s, N)?.try_into().ok()
}

impl ClientMsg {
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_BROKER_MESSAGE {
            return None;
        }
        serde_json::from_str(text).ok()
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serializable")
    }
}

impl ServerMsg {
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_BROKER_MESSAGE {
            return None;
        }
        serde_json::from_str(text).ok()
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serializable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let m = ClientMsg::Join {
            route: JoinRoute::Alias(42),
            attempt: b64(&[1; 16]),
            payload: b64(&[2; 32]),
        };
        assert_eq!(ClientMsg::parse(&m.to_json()), Some(m));
        let s = ServerMsg::Closed {
            attempt: "x".into(),
            reason: FailReason::Unavailable,
        };
        assert_eq!(ServerMsg::parse(&s.to_json()), Some(s));
    }

    #[test]
    fn rejects_unknown_kinds_and_fields() {
        assert!(ClientMsg::parse(r#"{"t":"upload","data":"x"}"#).is_none());
        assert!(ClientMsg::parse(r#"{"t":"renew","extra":1}"#).is_none());
        assert!(ClientMsg::parse(&" ".repeat(MAX_BROKER_MESSAGE + 1)).is_none());
    }

    #[test]
    fn base64_caps() {
        assert_eq!(unb64_fixed::<16>(&b64(&[9; 16])), Some([9; 16]));
        assert!(unb64_fixed::<16>(&b64(&[9; 17])).is_none());
        assert!(unb64(&"A".repeat(1000), 16).is_none());
    }

    #[test]
    fn receiver_messages_have_no_share_field() {
        let j = ServerMsg::JoinPending {
            attempt: "a".into(),
        }
        .to_json();
        assert!(!j.contains("share"));
    }
}
