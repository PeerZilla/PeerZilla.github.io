//! HKDF-SHA-256 key schedule with versioned, direction- and purpose-separated labels.

use crate::aead::{Direction, Opener, Sealer};
use crate::secret::Secret;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub type HmacSha256 = Hmac<Sha256>;

pub const LABEL_PREFIX: &[u8] = b"peerzilla/v1/";

/// Unambiguous length-prefixed concatenation for transcripts and HKDF info.
pub fn lp(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    Sha256::digest(lp(parts)).into()
}

pub(crate) fn expand<const N: usize>(
    prk: &[u8; 32],
    salt: &[u8],
    label: &[u8],
    ctx: &[&[u8]],
) -> Secret<N> {
    let hk = Hkdf::<Sha256>::new(Some(salt), prk);
    let mut info = LABEL_PREFIX.to_vec();
    info.extend_from_slice(label);
    info.extend_from_slice(&lp(ctx));
    let mut out = [0u8; N];
    hk.expand(&info, &mut out).expect("N <= 255*32");
    Secret::new(out)
}

pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("any key length");
    m.update(&lp(parts));
    m.finalize().into_bytes().into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Endpoint role, bound into every derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

impl Role {
    pub fn label(self) -> &'static [u8] {
        match self {
            Role::Sender => b"sender",
            Role::Receiver => b"receiver",
        }
    }
    pub fn peer(self) -> Role {
        match self {
            Role::Sender => Role::Receiver,
            Role::Receiver => Role::Sender,
        }
    }
    fn outbound(self) -> Direction {
        match self {
            Role::Sender => Direction::SenderToReceiver,
            Role::Receiver => Direction::ReceiverToSender,
        }
    }
}

/// Root session secret after mutual confirmation (automatic) or manual
/// capability verification, plus the hash of the authenticated context.
pub struct SessionKeys {
    secret: Secret<32>,
    context: [u8; 32],
}

/// Per-connection-generation data keys and the channel-binding key.
pub struct DataKeys {
    pub sealer: Sealer,
    pub opener: Opener,
    binding: Secret<32>,
    role: Role,
    sdp_hash: [u8; 32],
    context: [u8; 32],
}

impl SessionKeys {
    pub(crate) fn new(secret: Secret<32>, context: [u8; 32]) -> Self {
        Self { secret, context }
    }

    pub fn context(&self) -> [u8; 32] {
        self.context
    }

    /// Initial signaling keys (generation 0); never reused for data.
    pub fn signaling(&self, role: Role) -> (Sealer, Opener) {
        let make = |dir: Direction| {
            let k = expand::<36>(
                self.secret.expose(),
                &self.context,
                b"signal",
                &[dir.label()],
            );
            (k, dir)
        };
        let (out_k, out_d) = make(role.outbound());
        let (in_k, in_d) = make(role.peer().outbound());
        (
            Sealer::new(&out_k, out_d, 0, self.context),
            Opener::new(&in_k, in_d, 0, self.context),
        )
    }

    /// Rebinds the session to the authenticated SESSION_BIND context.
    pub fn bind_session(self, share_id: &[u8; 16], session_id: &[u8; 16]) -> SessionKeys {
        let context = sha256(&[b"session-bind", &self.context, share_id, session_id]);
        let secret = expand::<32>(self.secret.expose(), &context, b"session", &[]);
        SessionKeys { secret, context }
    }

    /// Keys for one connection generation, bound to both fresh nonces and the
    /// exact authenticated offer/answer SDP.
    pub fn data(
        &self,
        role: Role,
        generation: u32,
        sender_nonce: &[u8; 32],
        receiver_nonce: &[u8; 32],
        offer_sdp: &str,
        answer_sdp: &str,
    ) -> DataKeys {
        let g = generation.to_be_bytes();
        let sdp_hash = sha256(&[b"sdp", offer_sdp.as_bytes(), answer_sdp.as_bytes()]);
        let ctx: [&[u8]; 4] = [&g, sender_nonce, receiver_nonce, &sdp_hash];
        let dir_key = |d: Direction| {
            let mut c = ctx.to_vec();
            c.push(d.label());
            expand::<36>(self.secret.expose(), &self.context, b"data", &c)
        };
        let out_d = role.outbound();
        let in_d = role.peer().outbound();
        let binding = expand::<32>(self.secret.expose(), &self.context, b"bind", &ctx);
        DataKeys {
            sealer: Sealer::new(&dir_key(out_d), out_d, generation, self.context),
            opener: Opener::new(&dir_key(in_d), in_d, generation, self.context),
            binding,
            role,
            sdp_hash,
            context: self.context,
        }
    }

    /// Resume secret bound to the session; held only in this tab.
    pub fn resume_key(&self) -> Secret<32> {
        expand::<32>(self.secret.expose(), &self.context, b"resume", &[])
    }
}

impl DataKeys {
    /// This endpoint's channel-binding proof.
    pub fn binding_mac(&self) -> [u8; 32] {
        hmac(
            self.binding.expose(),
            &[b"bind", self.role.label(), &self.sdp_hash, &self.context],
        )
    }

    /// Verifies the peer's channel-binding proof in constant time.
    pub fn verify_binding(&self, mac: &[u8; 32]) -> bool {
        let expect = hmac(
            self.binding.expose(),
            &[
                b"bind",
                self.role.peer().label(),
                &self.sdp_hash,
                &self.context,
            ],
        );
        ct_eq(&expect, mac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SessionKeys, SessionKeys) {
        let s = || SessionKeys::new(Secret::new([5; 32]), [6; 32]);
        (s(), s())
    }

    #[test]
    fn data_keys_interoperate_and_bind() {
        let (a, b) = pair();
        let mut ks = a.data(Role::Sender, 1, &[1; 32], &[2; 32], "offer", "answer");
        let mut kr = b.data(Role::Receiver, 1, &[1; 32], &[2; 32], "offer", "answer");
        assert!(kr.verify_binding(&ks.binding_mac()));
        assert!(ks.verify_binding(&kr.binding_mac()));
        assert!(
            !ks.verify_binding(&ks.binding_mac()),
            "reflection must fail"
        );
        let rec = ks.sealer.seal(protocol_ft(), b"hi").unwrap();
        assert_eq!(kr.opener.open(&rec, 65536).unwrap().1, b"hi");
        let rec = kr.sealer.seal(protocol_ft(), b"yo").unwrap();
        assert_eq!(ks.opener.open(&rec, 65536).unwrap().1, b"yo");
    }

    #[test]
    fn altered_sdp_breaks_binding() {
        let (a, b) = pair();
        let ks = a.data(Role::Sender, 1, &[1; 32], &[2; 32], "offer", "answer");
        let kr = b.data(
            Role::Receiver,
            1,
            &[1; 32],
            &[2; 32],
            "offer-mitm",
            "answer",
        );
        assert!(!kr.verify_binding(&ks.binding_mac()));
    }

    #[test]
    fn generations_have_distinct_keys() {
        let (a, b) = pair();
        let mut g1 = a.data(Role::Sender, 1, &[1; 32], &[2; 32], "o", "a");
        let mut g2r = b.data(Role::Receiver, 2, &[1; 32], &[2; 32], "o", "a");
        let rec = g1.sealer.seal(protocol_ft(), b"x").unwrap();
        assert!(g2r.opener.open(&rec, 65536).is_err());
    }

    #[test]
    fn signaling_distinct_from_data() {
        let (a, b) = pair();
        let (mut s_out, _) = a.signaling(Role::Sender);
        let mut kr = b.data(Role::Receiver, 0, &[0; 32], &[0; 32], "", "");
        let rec = s_out.seal(protocol_ft(), b"x").unwrap();
        assert!(kr.opener.open(&rec, 65536).is_err());
    }

    fn protocol_ft() -> peerzilla_protocol::frame::FrameType {
        peerzilla_protocol::frame::FrameType::Ping
    }
}
