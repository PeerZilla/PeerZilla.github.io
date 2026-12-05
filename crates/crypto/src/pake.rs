//! Candidate pairing profile: SPAKE2 over Ed25519 (RustCrypto `spake2` 0.4),
//! asymmetric roles, with explicit HMAC key confirmation.
//!
//! STATUS: design candidate. The concrete PAKE profile, encodings and test
//! vectors require independent cryptographic review before any release.
//!
//! Flow: Receiver JOIN(nonce_r) → Sender PAKE_1(nonce_s, invitation_id, msg_s)
//! → Receiver PAKE_2(msg_r, confirm_r) → Sender verifies, CONFIRM(confirm_s)
//! → Receiver verifies. No WebRTC, metadata or stable IDs before that point.

use crate::keys::{ct_eq, expand, hmac, lp, sha256, Role, SessionKeys};
use crate::secret::Secret;
use crate::CryptoError;
use spake2::{Ed25519Group, Identity, Password, Spake2};

pub const SUITE: &[u8] = b"SPAKE2-Ed25519-SHA256-HKDF-HMAC";

/// Route the attempt arrived on; bound into the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteRef {
    Numeric(u16),
    Qr([u8; 16]),
}

/// Shared secret, domain-separated by mode.
pub enum PakePassword<'a> {
    /// The eight normalized secret digits.
    Numeric(&'a str),
    /// The 256-bit QR secret.
    Qr(&'a [u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PakeContext {
    pub route: RouteRef,
    pub invitation_id: [u8; 16],
    pub attempt_id: [u8; 16],
    pub receiver_nonce: [u8; 32],
    pub sender_nonce: [u8; 32],
}

impl PakeContext {
    fn transcript(&self) -> Vec<u8> {
        let (mode, route): (&[u8], Vec<u8>) = match self.route {
            RouteRef::Numeric(a) => (b"numeric", a.to_be_bytes().to_vec()),
            RouteRef::Qr(r) => (b"qr", r.to_vec()),
        };
        lp(&[
            b"peerzilla/v1/pake",
            SUITE,
            mode,
            &route,
            &self.invitation_id,
            &self.attempt_id,
            &self.receiver_nonce,
            &self.sender_nonce,
        ])
    }

    fn mode_matches(&self, pw: &PakePassword<'_>) -> bool {
        matches!(
            (self.route, pw),
            (RouteRef::Numeric(_), PakePassword::Numeric(_))
                | (RouteRef::Qr(_), PakePassword::Qr(_))
        )
    }
}

pub struct PakeStart {
    role: Role,
    state: Spake2<Ed25519Group>,
    my_msg: Vec<u8>,
    transcript_hash: [u8; 32],
}

pub struct PakeFinished {
    keys: SessionKeys,
    my_confirm: [u8; 32],
    expected_peer: [u8; 32],
}

impl PakeStart {
    /// Starts one side. Rejects a password type that does not match the route (no downgrade).
    pub fn start(
        role: Role,
        password: PakePassword<'_>,
        ctx: &PakeContext,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        if !ctx.mode_matches(&password) {
            return Err(CryptoError::Context);
        }
        let pw = match password {
            PakePassword::Numeric(d) if d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()) => {
                lp(&[b"numeric", d.as_bytes()])
            }
            PakePassword::Qr(s) => lp(&[b"qr", s]),
            PakePassword::Numeric(_) => return Err(CryptoError::Context),
        };
        let t = ctx.transcript();
        let id_a = Identity::new(&lp(&[b"sender", &t]));
        let id_b = Identity::new(&lp(&[b"receiver", &t]));
        let pw = Password::new(pw);
        let (state, msg) = match role {
            Role::Sender => Spake2::<Ed25519Group>::start_a(&pw, &id_a, &id_b),
            Role::Receiver => Spake2::<Ed25519Group>::start_b(&pw, &id_a, &id_b),
        };
        let transcript_hash = sha256(&[&t]);
        Ok((
            Self {
                role,
                state,
                my_msg: msg.clone(),
                transcript_hash,
            },
            msg,
        ))
    }

    /// Completes the exchange with the peer's message; validates the group element.
    pub fn finish(self, peer_msg: &[u8]) -> Result<PakeFinished, CryptoError> {
        if peer_msg.len() != self.my_msg.len() {
            return Err(CryptoError::Malformed);
        }
        let key = self
            .state
            .finish(peer_msg)
            .map_err(|_| CryptoError::Malformed)?;
        let key: [u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Malformed)?;
        let key = Secret::new(key);
        let (msg_s, msg_r) = match self.role {
            Role::Sender => (self.my_msg.as_slice(), peer_msg),
            Role::Receiver => (peer_msg, self.my_msg.as_slice()),
        };
        let th = self.transcript_hash;
        let tag = |role: Role| {
            let ck = expand::<32>(key.expose(), &th, b"confirm", &[role.label()]);
            hmac(ck.expose(), &[b"confirm", role.label(), &th, msg_s, msg_r])
        };
        let secret = expand::<32>(key.expose(), &th, b"pake-session", &[msg_s, msg_r]);
        let context = sha256(&[b"pake", &th, msg_s, msg_r]);
        Ok(PakeFinished {
            keys: SessionKeys::new(secret, context),
            my_confirm: tag(self.role),
            expected_peer: tag(self.role.peer()),
        })
    }
}

impl PakeFinished {
    pub fn confirm_tag(&self) -> [u8; 32] {
        self.my_confirm
    }

    /// Releases session keys only after the peer's confirmation verifies.
    pub fn verify_peer(self, tag: &[u8]) -> Result<SessionKeys, CryptoError> {
        if ct_eq(&self.expected_peer, tag) {
            Ok(self.keys)
        } else {
            Err(CryptoError::Confirmation)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PakeContext {
        PakeContext {
            route: RouteRef::Numeric(5721),
            invitation_id: [1; 16],
            attempt_id: [2; 16],
            receiver_nonce: [3; 32],
            sender_nonce: [4; 32],
        }
    }

    fn run(
        pw_s: &str,
        pw_r: &str,
        ctx_s: &PakeContext,
        ctx_r: &PakeContext,
    ) -> Result<(SessionKeys, SessionKeys), CryptoError> {
        let (s, msg_s) = PakeStart::start(Role::Sender, PakePassword::Numeric(pw_s), ctx_s)?;
        let (r, msg_r) = PakeStart::start(Role::Receiver, PakePassword::Numeric(pw_r), ctx_r)?;
        let rf = r.finish(&msg_s)?;
        let sf = s.finish(&msg_r)?;
        let confirm_r = rf.confirm_tag();
        let confirm_s = sf.confirm_tag();
        let ks = sf.verify_peer(&confirm_r)?;
        let kr = rf.verify_peer(&confirm_s)?;
        Ok((ks, kr))
    }

    #[test]
    fn matching_password_agrees() {
        let (ks, kr) = run("08364915", "08364915", &ctx(), &ctx()).unwrap();
        assert_eq!(ks.context(), kr.context());
        let (mut so, _) = ks.signaling(Role::Sender);
        let (_, mut ro) = kr.signaling(Role::Receiver);
        let rec = so
            .seal(peerzilla_protocol::frame::FrameType::SessionBind, b"bind")
            .unwrap();
        assert_eq!(ro.open(&rec, 65536).unwrap().1, b"bind");
    }

    #[test]
    fn wrong_password_fails_confirmation() {
        assert_eq!(
            run("08364915", "08364916", &ctx(), &ctx()).err(),
            Some(CryptoError::Confirmation)
        );
    }

    #[test]
    fn context_mismatch_fails() {
        for alter in 0..5 {
            let mut c = ctx();
            match alter {
                0 => c.route = RouteRef::Numeric(5722),
                1 => c.invitation_id[0] ^= 1,
                2 => c.attempt_id[0] ^= 1,
                3 => c.receiver_nonce[0] ^= 1,
                _ => c.sender_nonce[0] ^= 1,
            }
            assert!(
                run("12345678", "12345678", &ctx(), &c).is_err(),
                "alter {alter}"
            );
        }
    }

    #[test]
    fn mode_downgrade_rejected() {
        assert_eq!(
            PakeStart::start(Role::Sender, PakePassword::Qr(&[0; 32]), &ctx()).err(),
            Some(CryptoError::Context)
        );
        assert!(PakeStart::start(Role::Sender, PakePassword::Numeric("1234567"), &ctx()).is_err());
        assert!(PakeStart::start(Role::Sender, PakePassword::Numeric("1234567a"), &ctx()).is_err());
    }

    #[test]
    fn qr_mode_agrees() {
        let mut c = ctx();
        c.route = RouteRef::Qr([7; 16]);
        let (s, ms) = PakeStart::start(Role::Sender, PakePassword::Qr(&[9; 32]), &c).unwrap();
        let (r, mr) = PakeStart::start(Role::Receiver, PakePassword::Qr(&[9; 32]), &c).unwrap();
        let rf = r.finish(&ms).unwrap();
        let sf = s.finish(&mr).unwrap();
        let tr = rf.confirm_tag();
        assert!(sf.verify_peer(&tr).is_ok());
    }

    #[test]
    fn reflection_rejected() {
        let (s, ms) =
            PakeStart::start(Role::Sender, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        let (r, mr) =
            PakeStart::start(Role::Receiver, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        let sf = s.finish(&mr).unwrap();
        let rf = r.finish(&ms).unwrap();
        let own = sf.confirm_tag();
        assert_eq!(sf.verify_peer(&own).err(), Some(CryptoError::Confirmation));
        let _ = rf;
    }

    #[test]
    fn malformed_and_tampered_messages() {
        let (s, ms) =
            PakeStart::start(Role::Sender, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        assert!(s.finish(&[0u8; 5]).is_err());
        let (r, _) =
            PakeStart::start(Role::Receiver, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        let mut bad = ms.clone();
        bad[0] ^= 0xff; // wrong side marker
        assert!(r.finish(&bad).is_err());
    }

    #[test]
    fn confirmation_tamper_rejected() {
        let (s, ms) =
            PakeStart::start(Role::Sender, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        let (r, mr) =
            PakeStart::start(Role::Receiver, PakePassword::Numeric("12345678"), &ctx()).unwrap();
        let rf = r.finish(&ms).unwrap();
        let sf = s.finish(&mr).unwrap();
        let mut t = rf.confirm_tag();
        t[31] ^= 1;
        assert!(sf.verify_peer(&t).is_err());
    }
}
