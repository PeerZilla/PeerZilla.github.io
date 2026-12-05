//! Manual offer/answer pairing (doc 03). Works without any broker.
//!
//! The offer carries a fresh 256-bit capability: anyone who sees it can
//! impersonate either side or decrypt the application exchange, so it must be
//! exchanged over a trusted channel. No forward secrecy is claimed.

use crate::keys::{ct_eq, expand, hmac, sha256, SessionKeys};
use crate::secret::{random, Secret};
use crate::CryptoError;
use peerzilla_protocol::cbor::{self, Fields, Value};
use peerzilla_protocol::control::MAX_SDP_BYTES;
use peerzilla_protocol::signal::{b64, unb64};

pub const OFFER_PREFIX: &str = "SW1O.";
pub const ANSWER_PREFIX: &str = "SW1A.";
pub const OFFER_TTL_S: u64 = 600;
const MAX_BLOB: usize = MAX_SDP_BYTES + 512;

pub struct ManualOffer {
    pub offer_id: [u8; 16],
    pub nonce: [u8; 32],
    pub sdp: String,
    pub expires: u64,
    capability: Secret<32>,
}

pub struct ManualAnswer {
    pub offer_id: [u8; 16],
    pub nonce: [u8; 32],
    pub sdp: String,
}

fn transcript(o: &ManualOffer, nonce_r: &[u8; 32], answer_sdp: &str) -> [u8; 32] {
    sha256(&[
        b"peerzilla/v1/manual",
        &o.offer_id,
        &o.nonce,
        o.sdp.as_bytes(),
        &o.expires.to_be_bytes(),
        nonce_r,
        answer_sdp.as_bytes(),
    ])
}

impl ManualOffer {
    /// Creates a fresh single-recipient offer for complete-gathered SDP.
    pub fn create(sdp: String, now_wall_s: u64) -> Result<Self, CryptoError> {
        if sdp.len() > MAX_SDP_BYTES {
            return Err(CryptoError::TooLarge);
        }
        Ok(Self {
            offer_id: random()?,
            nonce: random()?,
            sdp,
            expires: now_wall_s.saturating_add(OFFER_TTL_S),
            capability: Secret::new(random()?),
        })
    }

    fn integrity(&self) -> [u8; 32] {
        let k = expand::<32>(
            self.capability.expose(),
            &self.offer_id,
            b"manual-offer",
            &[],
        );
        hmac(
            k.expose(),
            &[
                &self.offer_id,
                &self.nonce,
                self.sdp.as_bytes(),
                &self.expires.to_be_bytes(),
            ],
        )
    }

    pub fn encode(&self) -> String {
        let v = Value::Map(vec![
            (0, Value::Uint(1)),
            (1, Value::Bytes(self.capability.expose().to_vec())),
            (2, Value::Bytes(self.offer_id.to_vec())),
            (3, Value::Bytes(self.nonce.to_vec())),
            (4, Value::Text(self.sdp.clone())),
            (5, Value::Uint(self.expires)),
            (6, Value::Bytes(self.integrity().to_vec())),
        ]);
        format!("{OFFER_PREFIX}{}", b64(&cbor::encode(&v)))
    }

    pub fn parse(text: &str, now_wall_s: u64) -> Result<Self, CryptoError> {
        let body = text
            .trim()
            .strip_prefix(OFFER_PREFIX)
            .ok_or(CryptoError::Malformed)?;
        let raw = unb64(body, MAX_BLOB).ok_or(CryptoError::Malformed)?;
        let mut f = Fields::new(cbor::decode(&raw).map_err(CryptoError::Protocol)?)
            .map_err(CryptoError::Protocol)?;
        if f.uint(0).map_err(CryptoError::Protocol)? != 1 {
            return Err(CryptoError::Malformed);
        }
        let capability = Secret::new(f.fixed(1).map_err(CryptoError::Protocol)?);
        let offer = Self {
            offer_id: f.fixed(2).map_err(CryptoError::Protocol)?,
            nonce: f.fixed(3).map_err(CryptoError::Protocol)?,
            sdp: f.text(4, MAX_SDP_BYTES).map_err(CryptoError::Protocol)?,
            expires: f.uint(5).map_err(CryptoError::Protocol)?,
            capability,
        };
        let mac: [u8; 32] = f.fixed(6).map_err(CryptoError::Protocol)?;
        f.finish().map_err(CryptoError::Protocol)?;
        if !ct_eq(&mac, &offer.integrity()) {
            return Err(CryptoError::Confirmation);
        }
        if now_wall_s >= offer.expires {
            return Err(CryptoError::Expired);
        }
        Ok(offer)
    }

    fn keys(&self, nonce_r: &[u8; 32], answer_sdp: &str) -> (SessionKeys, [u8; 32]) {
        let t = transcript(self, nonce_r, answer_sdp);
        let mk = expand::<32>(self.capability.expose(), &t, b"manual-answer", &[]);
        let mac = hmac(mk.expose(), &[b"answer", &t]);
        let secret = expand::<32>(self.capability.expose(), &t, b"manual-session", &[]);
        (SessionKeys::new(secret, sha256(&[b"manual", &t])), mac)
    }

    /// Receiver: builds the authenticated answer and derives session keys.
    pub fn answer(
        &self,
        answer_sdp: String,
    ) -> Result<(String, ManualAnswer, SessionKeys), CryptoError> {
        if answer_sdp.len() > MAX_SDP_BYTES {
            return Err(CryptoError::TooLarge);
        }
        let nonce: [u8; 32] = random()?;
        let (keys, mac) = self.keys(&nonce, &answer_sdp);
        let v = Value::Map(vec![
            (0, Value::Bytes(self.offer_id.to_vec())),
            (1, Value::Bytes(nonce.to_vec())),
            (2, Value::Text(answer_sdp.clone())),
            (3, Value::Bytes(mac.to_vec())),
        ]);
        let text = format!("{ANSWER_PREFIX}{}", b64(&cbor::encode(&v)));
        Ok((
            text,
            ManualAnswer {
                offer_id: self.offer_id,
                nonce,
                sdp: answer_sdp,
            },
            keys,
        ))
    }

    /// Sender: verifies the answer HMAC over the canonical transcript.
    pub fn verify_answer(
        &self,
        text: &str,
        now_wall_s: u64,
    ) -> Result<(ManualAnswer, SessionKeys), CryptoError> {
        if now_wall_s >= self.expires {
            return Err(CryptoError::Expired);
        }
        let body = text
            .trim()
            .strip_prefix(ANSWER_PREFIX)
            .ok_or(CryptoError::Malformed)?;
        let raw = unb64(body, MAX_BLOB).ok_or(CryptoError::Malformed)?;
        let mut f = Fields::new(cbor::decode(&raw).map_err(CryptoError::Protocol)?)
            .map_err(CryptoError::Protocol)?;
        let offer_id: [u8; 16] = f.fixed(0).map_err(CryptoError::Protocol)?;
        let nonce: [u8; 32] = f.fixed(1).map_err(CryptoError::Protocol)?;
        let sdp = f.text(2, MAX_SDP_BYTES).map_err(CryptoError::Protocol)?;
        let mac: [u8; 32] = f.fixed(3).map_err(CryptoError::Protocol)?;
        f.finish().map_err(CryptoError::Protocol)?;
        if !ct_eq(&offer_id, &self.offer_id) {
            return Err(CryptoError::Context);
        }
        let (keys, expect) = self.keys(&nonce, &sdp);
        if !ct_eq(&mac, &expect) {
            return Err(CryptoError::Confirmation);
        }
        Ok((
            ManualAnswer {
                offer_id,
                nonce,
                sdp,
            },
            keys,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Role;

    #[test]
    fn offer_answer_roundtrip() {
        let offer = ManualOffer::create("v=0 offer".into(), 1000).unwrap();
        let text = offer.encode();
        let parsed = ManualOffer::parse(&text, 1001).unwrap();
        let (ans_text, ans_r, kr) = parsed.answer("v=0 answer".into()).unwrap();
        let (ans_s, ks) = offer.verify_answer(&ans_text, 1002).unwrap();
        assert_eq!(ans_s.nonce, ans_r.nonce);
        assert_eq!(ks.context(), kr.context());
        let mut ds = ks.data(
            Role::Sender,
            1,
            &offer.nonce,
            &ans_s.nonce,
            &offer.sdp,
            &ans_s.sdp,
        );
        let dr = kr.data(
            Role::Receiver,
            1,
            &parsed.nonce,
            &ans_r.nonce,
            &parsed.sdp,
            &ans_r.sdp,
        );
        assert!(dr.verify_binding(&ds.binding_mac()));
        let _ = ds
            .sealer
            .seal(peerzilla_protocol::frame::FrameType::Hello, b"")
            .unwrap();
    }

    #[test]
    fn expired_offer_rejected() {
        let offer = ManualOffer::create("x".into(), 1000).unwrap();
        assert_eq!(
            ManualOffer::parse(&offer.encode(), 1000 + OFFER_TTL_S).err(),
            Some(CryptoError::Expired)
        );
    }

    #[test]
    fn tampered_offer_and_answer_rejected() {
        let offer = ManualOffer::create("v=0".into(), 1000).unwrap();
        let mut t = offer.encode().into_bytes();
        let i = t.len() - 10;
        t[i] = if t[i] == b'A' { b'B' } else { b'A' };
        assert!(ManualOffer::parse(core::str::from_utf8(&t).unwrap(), 1001).is_err());

        let (ans, _, _) = offer.answer("v=0 a".into()).unwrap();
        let mut a = ans.into_bytes();
        let i = a.len() - 5;
        a[i] = if a[i] == b'A' { b'B' } else { b'A' };
        assert!(offer
            .verify_answer(core::str::from_utf8(&a).unwrap(), 1001)
            .is_err());
    }

    #[test]
    fn answer_for_other_offer_rejected() {
        let o1 = ManualOffer::create("1".into(), 0).unwrap();
        let o2 = ManualOffer::create("2".into(), 0).unwrap();
        let (ans, _, _) = o1.answer("a".into()).unwrap();
        assert_eq!(o2.verify_answer(&ans, 1).err(), Some(CryptoError::Context));
    }

    #[test]
    fn garbage_rejected() {
        assert!(ManualOffer::parse("hello", 0).is_err());
        assert!(ManualOffer::parse("SW1O.!!!!", 0).is_err());
        assert!(ManualOffer::parse(&format!("SW1O.{}", "A".repeat(100_000)), 0).is_err());
    }
}
