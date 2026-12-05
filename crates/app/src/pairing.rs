//! Automatic pairing over the broker (sans-IO). Payload layouts:
//! - JOIN: receiver_nonce (32)
//! - PAKE_1: sender_nonce (32) || invitation_id (16) || spake_msg
//! - PAKE_2: spake_msg || receiver_confirm (32)
//! - CONFIRM: sender_confirm (32)
//! - SIGNAL: one AEAD record (doc 04 envelope) with a signaling frame type
//!
//! Stable share/session IDs travel only inside SIGNAL after mutual confirmation.

use peerzilla_crypto::aead::{Opener, Sealer};
use peerzilla_crypto::pake::{PakeContext, PakeFinished, PakePassword, PakeStart, RouteRef};
use peerzilla_crypto::secret::random;
use peerzilla_crypto::{CryptoError, Role, SessionKeys};
use peerzilla_protocol::control::Control;
use peerzilla_protocol::frame::{HEADER_LEN, MAX_SIGNAL_PLAINTEXT, TAG_LEN};

const SPAKE_MSG_LEN: usize = 33;
const MAX_SIGNAL_RECORD: usize = HEADER_LEN + TAG_LEN + MAX_SIGNAL_PLAINTEXT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairError {
    Crypto(CryptoError),
    Malformed,
    State,
}

impl From<CryptoError> for PairError {
    fn from(e: CryptoError) -> Self {
        PairError::Crypto(e)
    }
}

/// Encrypted signaling channel; rekeys once after SESSION_BIND is acknowledged.
pub struct Signaling {
    sealer: Sealer,
    opener: Opener,
}

impl Signaling {
    fn new(keys: &SessionKeys, role: Role) -> Self {
        let (sealer, opener) = keys.signaling(role);
        Self { sealer, opener }
    }

    pub fn seal(&mut self, c: &Control) -> Result<Vec<u8>, PairError> {
        Ok(self.sealer.seal(c.frame_type(), &c.encode())?)
    }

    pub fn open(&mut self, rec: &[u8]) -> Result<Control, PairError> {
        let (h, pt) = self.opener.open(rec, MAX_SIGNAL_RECORD)?;
        if !h.ftype.is_signaling() {
            return Err(PairError::Malformed);
        }
        Control::decode(h.ftype, &pt).map_err(|_| PairError::Malformed)
    }
}

/// Sender side of one attempt.
pub enum SenderPairing {
    AwaitPake2 {
        pake: PakeStart,
    },
    AwaitBindAck {
        keys: SessionKeys,
        sig: Signaling,
        share_id: [u8; 16],
        session_id: [u8; 16],
    },
    Bound {
        keys: SessionKeys,
        sig: Signaling,
    },
    Done,
}

/// Owned secret material the sender needs to answer one route.
pub enum InviteSecret {
    Numeric { alias: u16, digits: String },
    Qr { route: [u8; 16], secret: [u8; 32] },
}

impl SenderPairing {
    /// Handles JOIN: returns the PAKE_1 payload.
    pub fn on_join(
        invite: &InviteSecret,
        invitation_id: [u8; 16],
        attempt_id: [u8; 16],
        join_payload: &[u8],
    ) -> Result<(Self, Vec<u8>), PairError> {
        let receiver_nonce: [u8; 32] = join_payload.try_into().map_err(|_| PairError::Malformed)?;
        let sender_nonce: [u8; 32] = random()?;
        let (route, pw) = match invite {
            InviteSecret::Numeric { alias, digits } => {
                (RouteRef::Numeric(*alias), PakePassword::Numeric(digits))
            }
            InviteSecret::Qr { route, secret } => (RouteRef::Qr(*route), PakePassword::Qr(secret)),
        };
        let ctx = PakeContext {
            route,
            invitation_id,
            attempt_id,
            receiver_nonce,
            sender_nonce,
        };
        let (pake, msg) = PakeStart::start(Role::Sender, pw, &ctx)?;
        let mut payload = Vec::with_capacity(48 + msg.len());
        payload.extend_from_slice(&sender_nonce);
        payload.extend_from_slice(&invitation_id);
        payload.extend_from_slice(&msg);
        Ok((SenderPairing::AwaitPake2 { pake }, payload))
    }

    /// Handles PAKE_2: verifies the receiver confirmation; returns CONFIRM and the
    /// first SIGNAL (SESSION_BIND carrying the stable share ID and a fresh session ID).
    pub fn on_pake2(
        self,
        payload: &[u8],
        share_id: [u8; 16],
    ) -> Result<(Self, Vec<u8>, Vec<u8>), PairError> {
        let SenderPairing::AwaitPake2 { pake } = self else {
            return Err(PairError::State);
        };
        if payload.len() != SPAKE_MSG_LEN + 32 {
            return Err(PairError::Malformed);
        }
        let (msg, tag) = payload.split_at(SPAKE_MSG_LEN);
        let fin: PakeFinished = pake.finish(msg)?;
        let confirm = fin.confirm_tag();
        let keys = fin.verify_peer(tag)?;
        let mut sig = Signaling::new(&keys, Role::Sender);
        let session_id: [u8; 16] = random()?;
        let bind = sig.seal(&Control::SessionBind {
            share_id,
            session_id,
        })?;
        Ok((
            SenderPairing::AwaitBindAck {
                keys,
                sig,
                share_id,
                session_id,
            },
            confirm.to_vec(),
            bind,
        ))
    }

    /// Handles a SIGNAL record. Returns the decoded message once bound.
    pub fn on_signal(self, rec: &[u8]) -> Result<(Self, Option<Control>), PairError> {
        match self {
            SenderPairing::AwaitBindAck {
                keys,
                mut sig,
                share_id,
                session_id,
            } => match sig.open(rec)? {
                Control::SessionBindAck {
                    share_id: s,
                    session_id: i,
                } if s == share_id && i == session_id => {
                    let keys = keys.bind_session(&share_id, &session_id);
                    let sig = Signaling::new(&keys, Role::Sender);
                    Ok((SenderPairing::Bound { keys, sig }, None))
                }
                _ => Err(PairError::Malformed),
            },
            SenderPairing::Bound { keys, mut sig } => {
                let c = sig.open(rec)?;
                Ok((SenderPairing::Bound { keys, sig }, Some(c)))
            }
            _ => Err(PairError::State),
        }
    }
}

/// Next receiver state, an optional reply record, and a decoded message once bound.
pub type ReceiverStep = (ReceiverPairing, Option<Vec<u8>>, Option<Control>);

/// Receiver side of one explicit attempt.
pub enum ReceiverPairing {
    AwaitPake1 {
        secret: ReceiverSecret,
        attempt_id: [u8; 16],
        receiver_nonce: [u8; 32],
    },
    AwaitConfirm {
        fin: PakeFinished,
    },
    AwaitBind {
        keys: SessionKeys,
        sig: Signaling,
    },
    Bound {
        keys: SessionKeys,
        sig: Signaling,
        share_id: [u8; 16],
        session_id: [u8; 16],
    },
}

pub enum ReceiverSecret {
    Numeric { alias: u16, digits: String },
    Qr { route: [u8; 16], secret: [u8; 32] },
}

impl ReceiverPairing {
    /// Starts an attempt: returns (state, attempt_id, JOIN payload).
    pub fn start(secret: ReceiverSecret) -> Result<(Self, [u8; 16], Vec<u8>), PairError> {
        let attempt_id: [u8; 16] = random()?;
        let receiver_nonce: [u8; 32] = random()?;
        Ok((
            ReceiverPairing::AwaitPake1 {
                secret,
                attempt_id,
                receiver_nonce,
            },
            attempt_id,
            receiver_nonce.to_vec(),
        ))
    }

    /// Handles PAKE_1: returns the PAKE_2 payload.
    pub fn on_pake1(self, payload: &[u8]) -> Result<(Self, Vec<u8>), PairError> {
        let ReceiverPairing::AwaitPake1 {
            secret,
            attempt_id,
            receiver_nonce,
        } = self
        else {
            return Err(PairError::State);
        };
        if payload.len() != 48 + SPAKE_MSG_LEN {
            return Err(PairError::Malformed);
        }
        let sender_nonce: [u8; 32] = payload[..32].try_into().expect("len");
        let invitation_id: [u8; 16] = payload[32..48].try_into().expect("len");
        let (route, pw) = match &secret {
            ReceiverSecret::Numeric { alias, digits } => {
                (RouteRef::Numeric(*alias), PakePassword::Numeric(digits))
            }
            ReceiverSecret::Qr { route, secret } => {
                (RouteRef::Qr(*route), PakePassword::Qr(secret))
            }
        };
        let ctx = PakeContext {
            route,
            invitation_id,
            attempt_id,
            receiver_nonce,
            sender_nonce,
        };
        let (pake, msg) = PakeStart::start(Role::Receiver, pw, &ctx)?;
        let fin = pake.finish(&payload[48..])?;
        let mut out = msg;
        out.extend_from_slice(&fin.confirm_tag());
        Ok((ReceiverPairing::AwaitConfirm { fin }, out))
    }

    pub fn on_confirm(self, payload: &[u8]) -> Result<Self, PairError> {
        let ReceiverPairing::AwaitConfirm { fin } = self else {
            return Err(PairError::State);
        };
        let keys = fin.verify_peer(payload)?;
        let sig = Signaling::new(&keys, Role::Receiver);
        Ok(ReceiverPairing::AwaitBind { keys, sig })
    }

    /// Handles a SIGNAL record; returns an optional reply record and decoded message once bound.
    pub fn on_signal(self, rec: &[u8]) -> Result<ReceiverStep, PairError> {
        match self {
            ReceiverPairing::AwaitBind { keys, mut sig } => match sig.open(rec)? {
                Control::SessionBind {
                    share_id,
                    session_id,
                } => {
                    let ack = sig.seal(&Control::SessionBindAck {
                        share_id,
                        session_id,
                    })?;
                    let keys = keys.bind_session(&share_id, &session_id);
                    let sig = Signaling::new(&keys, Role::Receiver);
                    Ok((
                        ReceiverPairing::Bound {
                            keys,
                            sig,
                            share_id,
                            session_id,
                        },
                        Some(ack),
                        None,
                    ))
                }
                _ => Err(PairError::Malformed),
            },
            ReceiverPairing::Bound {
                keys,
                mut sig,
                share_id,
                session_id,
            } => {
                let c = sig.open(rec)?;
                Ok((
                    ReceiverPairing::Bound {
                        keys,
                        sig,
                        share_id,
                        session_id,
                    },
                    None,
                    Some(c),
                ))
            }
            _ => Err(PairError::State),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        sender_digits: &str,
        receiver_digits: &str,
    ) -> Result<(SenderPairing, ReceiverPairing), PairError> {
        let (r, attempt, join) = ReceiverPairing::start(ReceiverSecret::Numeric {
            alias: 1234,
            digits: receiver_digits.into(),
        })?;
        let inv = InviteSecret::Numeric {
            alias: 1234,
            digits: sender_digits.into(),
        };
        let (s, p1) = SenderPairing::on_join(&inv, [5; 16], attempt, &join)?;
        let (r, p2) = r.on_pake1(&p1)?;
        let (s, confirm, bind) = s.on_pake2(&p2, [9; 16])?;
        let r = r.on_confirm(&confirm)?;
        let (r, ack, _) = r.on_signal(&bind)?;
        let (s, _) = s.on_signal(&ack.unwrap())?;
        Ok((s, r))
    }

    #[test]
    fn full_exchange_and_bound_signaling() {
        let (s, r) = run("08364915", "08364915").unwrap();
        let (
            SenderPairing::Bound { mut sig, keys: ks },
            ReceiverPairing::Bound {
                sig: rsig,
                keys: kr,
                share_id,
                ..
            },
        ) = (s, r)
        else {
            panic!("not bound");
        };
        assert_eq!(share_id, [9; 16]);
        assert_eq!(ks.context(), kr.context());
        let offer = sig
            .seal(&Control::SdpOffer {
                sdp: "v=0".into(),
                nonce: [1; 32],
            })
            .unwrap();
        let r = ReceiverPairing::Bound {
            keys: kr,
            sig: rsig,
            share_id,
            session_id: [0; 16],
        };
        let (_, _, msg) = r.on_signal(&offer).unwrap();
        assert_eq!(
            msg,
            Some(Control::SdpOffer {
                sdp: "v=0".into(),
                nonce: [1; 32]
            })
        );
    }

    #[test]
    fn wrong_code_fails_before_any_stable_id() {
        let (r, attempt, join) = ReceiverPairing::start(ReceiverSecret::Numeric {
            alias: 1,
            digits: "11111111".into(),
        })
        .unwrap();
        let inv = InviteSecret::Numeric {
            alias: 1,
            digits: "22222222".into(),
        };
        let (s, p1) = SenderPairing::on_join(&inv, [5; 16], attempt, &join).unwrap();
        // PAKE_1 carries no stable share ID
        assert!(!p1.windows(16).any(|w| w == [9; 16]));
        let (_r, p2) = r.on_pake1(&p1).unwrap();
        assert_eq!(
            s.on_pake2(&p2, [9; 16]).err(),
            Some(PairError::Crypto(CryptoError::Confirmation))
        );
    }

    #[test]
    fn broker_tampering_detected() {
        let (r, attempt, join) = ReceiverPairing::start(ReceiverSecret::Numeric {
            alias: 1,
            digits: "11111111".into(),
        })
        .unwrap();
        let inv = InviteSecret::Numeric {
            alias: 1,
            digits: "11111111".into(),
        };
        let (s, mut p1) = SenderPairing::on_join(&inv, [5; 16], attempt, &join).unwrap();
        p1[40] ^= 1; // alter invitation id in flight
        let (_r, p2) = r.on_pake1(&p1).unwrap();
        assert!(s.on_pake2(&p2, [9; 16]).is_err());
    }

    #[test]
    fn signal_tamper_rejected() {
        let (s, r) = run("12345678", "12345678").unwrap();
        let SenderPairing::Bound { mut sig, .. } = s else {
            panic!()
        };
        let mut rec = sig.seal(&Control::IceEnd).unwrap();
        let n = rec.len() - 1;
        rec[n] ^= 1;
        assert!(r.on_signal(&rec).is_err());
    }

    #[test]
    fn malformed_payloads() {
        let inv = InviteSecret::Numeric {
            alias: 1,
            digits: "11111111".into(),
        };
        assert!(SenderPairing::on_join(&inv, [0; 16], [0; 16], &[0; 5]).is_err());
        let (r, _, _) = ReceiverPairing::start(ReceiverSecret::Numeric {
            alias: 1,
            digits: "11111111".into(),
        })
        .unwrap();
        assert!(r.on_pake1(&[0; 10]).is_err());
    }
}
