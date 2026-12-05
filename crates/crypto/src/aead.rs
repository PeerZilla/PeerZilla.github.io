//! AES-256-GCM records: 96-bit nonce = 4-byte per-direction prefix || 8-byte
//! big-endian sequence. AAD = full 24-byte header || 32-byte session context.
//!
//! Provisional engineering ceilings per directional key (doc 03): 2^21 records
//! and 32 GiB authenticated bytes, whichever comes first, counting every AEAD
//! invocation including rejected tags. v1 does not rekey within a generation:
//! the 20 GiB per-session transfer cap at >= 16 KiB frames stays under both
//! ceilings, and the sealer refuses (fail closed) rather than exceed them.

use crate::secret::Secret;
use crate::CryptoError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use peerzilla_protocol::frame::{FrameType, Header, HEADER_LEN, TAG_LEN};

pub const MAX_RECORDS: u64 = 1 << 21;
pub const MAX_AUTH_BYTES: u64 = 32 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    SenderToReceiver,
    ReceiverToSender,
}

impl Direction {
    pub fn label(self) -> &'static [u8] {
        match self {
            Direction::SenderToReceiver => b"s2r",
            Direction::ReceiverToSender => b"r2s",
        }
    }
}

struct Usage {
    records: u64,
    bytes: u64,
}

impl Usage {
    fn charge(&mut self, len: usize) -> Result<(), CryptoError> {
        let bytes = self
            .bytes
            .saturating_add(len as u64 + HEADER_LEN as u64 + 32);
        if self.records >= MAX_RECORDS || bytes > MAX_AUTH_BYTES {
            return Err(CryptoError::KeyExhausted);
        }
        self.records += 1;
        self.bytes = bytes;
        Ok(())
    }
}

fn cipher(key: &Secret<36>) -> (Aes256Gcm, [u8; 4]) {
    let k = key.expose();
    let c = Aes256Gcm::new_from_slice(&k[..32]).expect("32-byte key");
    let prefix: [u8; 4] = k[32..36].try_into().expect("4");
    (c, prefix)
}

fn nonce(prefix: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(prefix);
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

fn aad(header: &[u8; HEADER_LEN], context: &[u8; 32]) -> [u8; HEADER_LEN + 32] {
    let mut a = [0u8; HEADER_LEN + 32];
    a[..HEADER_LEN].copy_from_slice(header);
    a[HEADER_LEN..].copy_from_slice(context);
    a
}

pub struct Sealer {
    cipher: Aes256Gcm,
    prefix: [u8; 4],
    generation: u32,
    next_seq: u64,
    context: [u8; 32],
    usage: Usage,
}

impl Sealer {
    pub(crate) fn new(
        key: &Secret<36>,
        _dir: Direction,
        generation: u32,
        context: [u8; 32],
    ) -> Self {
        let (cipher, prefix) = cipher(key);
        Self {
            cipher,
            prefix,
            generation,
            next_seq: 0,
            context,
            usage: Usage {
                records: 0,
                bytes: 0,
            },
        }
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Produces one complete record. The sequence never resets, even for control.
    pub fn seal(&mut self, ftype: FrameType, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.usage.charge(plaintext.len())?;
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or(CryptoError::KeyExhausted)?;
        let body_len =
            u32::try_from(plaintext.len() + TAG_LEN).map_err(|_| CryptoError::TooLarge)?;
        let header = Header {
            ftype,
            generation: self.generation,
            sequence: seq,
            body_len,
        }
        .encode();
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce(&self.prefix, seq)),
                Payload {
                    msg: plaintext,
                    aad: &aad(&header, &self.context),
                },
            )
            .map_err(|_| CryptoError::Aead)?;
        let mut rec = Vec::with_capacity(HEADER_LEN + ct.len());
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        Ok(rec)
    }
}

pub struct Opener {
    cipher: Aes256Gcm,
    prefix: [u8; 4],
    generation: u32,
    expected_seq: u64,
    context: [u8; 32],
    usage: Usage,
    failed: bool,
}

impl Opener {
    pub(crate) fn new(
        key: &Secret<36>,
        _dir: Direction,
        generation: u32,
        context: [u8; 32],
    ) -> Self {
        let (cipher, prefix) = cipher(key);
        Self {
            cipher,
            prefix,
            generation,
            expected_seq: 0,
            context,
            usage: Usage {
                records: 0,
                bytes: 0,
            },
            failed: false,
        }
    }

    /// Checks the outer header and length before decrypting, then authenticates.
    /// Any failure poisons the opener: the caller must close the channel.
    pub fn open(
        &mut self,
        record: &[u8],
        max_frame: usize,
    ) -> Result<(Header, Vec<u8>), CryptoError> {
        if self.failed {
            return Err(CryptoError::Closed);
        }
        let res = self.open_inner(record, max_frame);
        if res.is_err() {
            self.failed = true;
        }
        res
    }

    fn open_inner(
        &mut self,
        record: &[u8],
        max_frame: usize,
    ) -> Result<(Header, Vec<u8>), CryptoError> {
        let h = Header::parse(record, max_frame).map_err(CryptoError::Protocol)?;
        if h.generation != self.generation {
            return Err(CryptoError::StaleGeneration);
        }
        if h.sequence != self.expected_seq {
            return Err(CryptoError::Replay);
        }
        self.usage.charge(record.len() - HEADER_LEN - TAG_LEN)?;
        let header: [u8; HEADER_LEN] = record[..HEADER_LEN].try_into().expect("len checked");
        let pt = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce(&self.prefix, h.sequence)),
                Payload {
                    msg: &record[HEADER_LEN..],
                    aad: &aad(&header, &self.context),
                },
            )
            .map_err(|_| CryptoError::Aead)?;
        self.expected_seq += 1;
        Ok((h, pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Sealer, Opener) {
        let k = Secret::new([9u8; 36]);
        (
            Sealer::new(&k, Direction::SenderToReceiver, 1, [3; 32]),
            Opener::new(&k, Direction::SenderToReceiver, 1, [3; 32]),
        )
    }

    #[test]
    fn roundtrip_in_order() {
        let (mut s, mut o) = pair();
        for i in 0..5u8 {
            let r = s.seal(FrameType::Data, &[i; 100]).unwrap();
            let (h, p) = o.open(&r, 65536).unwrap();
            assert_eq!((h.sequence, p), (u64::from(i), vec![i; 100]));
        }
    }

    #[test]
    fn replay_rejected_and_poisons() {
        let (mut s, mut o) = pair();
        let r = s.seal(FrameType::Ack, b"a").unwrap();
        o.open(&r, 65536).unwrap();
        assert_eq!(o.open(&r, 65536).unwrap_err(), CryptoError::Replay);
        let r2 = s.seal(FrameType::Ack, b"b").unwrap();
        assert_eq!(o.open(&r2, 65536).unwrap_err(), CryptoError::Closed);
    }

    #[test]
    fn reorder_rejected() {
        let (mut s, mut o) = pair();
        let _r0 = s.seal(FrameType::Ack, b"a").unwrap();
        let r1 = s.seal(FrameType::Ack, b"b").unwrap();
        assert_eq!(o.open(&r1, 65536).unwrap_err(), CryptoError::Replay);
    }

    #[test]
    fn tamper_rejected() {
        for pos in [5usize, 9, 19, 30] {
            let (mut s, mut o) = pair();
            let mut r = s.seal(FrameType::Data, b"payload-bytes").unwrap();
            r[pos] ^= 1;
            assert!(o.open(&r, 65536).is_err(), "pos {pos}");
        }
    }

    #[test]
    fn wrong_context_rejected() {
        let k = Secret::new([9u8; 36]);
        let mut s = Sealer::new(&k, Direction::SenderToReceiver, 1, [3; 32]);
        let mut o = Opener::new(&k, Direction::SenderToReceiver, 1, [4; 32]);
        let r = s.seal(FrameType::Data, b"x").unwrap();
        assert_eq!(o.open(&r, 65536).unwrap_err(), CryptoError::Aead);
    }

    #[test]
    fn stale_generation_rejected() {
        let k = Secret::new([9u8; 36]);
        let mut s = Sealer::new(&k, Direction::SenderToReceiver, 1, [3; 32]);
        let mut o = Opener::new(&k, Direction::SenderToReceiver, 2, [3; 32]);
        let r = s.seal(FrameType::Data, b"x").unwrap();
        assert_eq!(o.open(&r, 65536).unwrap_err(), CryptoError::StaleGeneration);
    }

    #[test]
    fn oversized_record_rejected_before_decrypt() {
        let (mut s, mut o) = pair();
        let r = s.seal(FrameType::Data, &[0; 2000]).unwrap();
        assert!(matches!(o.open(&r, 1024), Err(CryptoError::Protocol(_))));
    }

    #[test]
    fn record_ceiling_fails_closed() {
        let (mut s, _) = pair();
        s.usage.records = MAX_RECORDS - 1;
        assert!(s.seal(FrameType::Ping, b"").is_ok());
        assert_eq!(
            s.seal(FrameType::Ping, b"").unwrap_err(),
            CryptoError::KeyExhausted
        );
    }

    #[test]
    fn byte_ceiling_fails_closed() {
        let (mut s, _) = pair();
        s.usage.bytes = MAX_AUTH_BYTES - 100;
        assert_eq!(
            s.seal(FrameType::Data, &[0; 200]).unwrap_err(),
            CryptoError::KeyExhausted
        );
    }

    #[test]
    fn max_transfer_fits_under_ceilings() {
        let max = peerzilla_core_cap();
        let per =
            (peerzilla_protocol::frame::chunk_payload(peerzilla_protocol::frame::DEFAULT_FRAME))
                as u64;
        assert!(max.div_ceil(per) + 10_000 < MAX_RECORDS);
        assert!(max + max / 10 < MAX_AUTH_BYTES);
    }

    fn peerzilla_core_cap() -> u64 {
        20 << 30
    }
}
