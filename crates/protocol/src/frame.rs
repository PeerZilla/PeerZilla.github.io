//! Binary record envelope (doc 04): 24-byte header + AEAD ciphertext and tag.

use crate::ProtocolError;

pub const MAGIC: [u8; 4] = *b"SWF1";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const LOCAL_MAX_FRAME: usize = 64 * 1024;
pub const DEFAULT_FRAME: usize = 16 * 1024;
/// Smallest usable frame: must carry a full control message.
pub const MIN_FRAME: usize = HEADER_LEN + TAG_LEN + MAX_CONTROL_PLAINTEXT;
pub const MAX_CONTROL_PLAINTEXT: usize = 8 * 1024 - HEADER_LEN - TAG_LEN;
/// Signaling envelopes over the broker carry SDP and may exceed a data-channel control frame.
pub const MAX_SIGNAL_PLAINTEXT: usize = 32 * 1024;
/// DATA prefix: file_id u32 + offset u64 + length u32.
pub const DATA_PREFIX_LEN: usize = 16;
pub const DATA_CHANNEL_LABEL: &str = "peerzilla-v1";

macro_rules! frame_types {
    ($($name:ident = $v:expr),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum FrameType { $($name = $v),* }

        impl FrameType {
            pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
                match v {
                    $($v => Ok(FrameType::$name),)*
                    _ => Err(ProtocolError::UnknownType),
                }
            }
        }
    };
}

frame_types! {
    Hello = 1,
    HelloAck = 2,
    ManifestStart = 3,
    ManifestPage = 4,
    ManifestEnd = 5,
    Accept = 6,
    Reject = 7,
    FileStart = 8,
    Data = 9,
    Ack = 10,
    FileEnd = 11,
    FileOk = 12,
    BatchEnd = 13,
    Receipt = 14,
    Pause = 15,
    Resume = 16,
    Ping = 17,
    Pong = 18,
    Cancel = 19,
    Error = 20,
    ResumeState = 21,
    Bind = 22,
    SessionBind = 30,
    SessionBindAck = 31,
    SdpOffer = 32,
    SdpAnswer = 33,
    IceCandidate = 34,
    IceEnd = 35,
}

impl FrameType {
    /// Signaling-only types travel encrypted over the broker, never the data channel.
    pub fn is_signaling(self) -> bool {
        (self as u8) >= 30
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub ftype: FrameType,
    pub generation: u32,
    pub sequence: u64,
    pub body_len: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = self.ftype as u8;
        // h[6..8] flags/reserved stay zero.
        h[8..12].copy_from_slice(&self.generation.to_be_bytes());
        h[12..20].copy_from_slice(&self.sequence.to_be_bytes());
        h[20..24].copy_from_slice(&self.body_len.to_be_bytes());
        h
    }

    /// Validates a complete record before any allocation or decryption.
    pub fn parse(record: &[u8], max_frame: usize) -> Result<Header, ProtocolError> {
        if record.len() < HEADER_LEN + TAG_LEN || record.len() > max_frame {
            return Err(ProtocolError::BadLength);
        }
        if record[0..4] != MAGIC {
            return Err(ProtocolError::Malformed);
        }
        if record[4] != VERSION {
            return Err(ProtocolError::Version);
        }
        let ftype = FrameType::from_u8(record[5])?;
        if record[6] != 0 || record[7] != 0 {
            return Err(ProtocolError::Malformed);
        }
        let generation = u32::from_be_bytes(record[8..12].try_into().expect("4"));
        let sequence = u64::from_be_bytes(record[12..20].try_into().expect("8"));
        let body_len = u32::from_be_bytes(record[20..24].try_into().expect("4"));
        if body_len as usize != record.len() - HEADER_LEN {
            return Err(ProtocolError::BadLength);
        }
        Ok(Header {
            ftype,
            generation,
            sequence,
            body_len,
        })
    }
}

/// Clamps an advertised SCTP max message size to the local policy.
/// `None` means the browser did not report one; use the tested 16 KiB default.
pub fn negotiate_frame(advertised: Option<f64>) -> Result<usize, ProtocolError> {
    let v = match advertised {
        None => return Ok(DEFAULT_FRAME),
        Some(v) if !v.is_finite() || v <= 0.0 => LOCAL_MAX_FRAME as f64,
        Some(v) => v,
    };
    let v = v.min(LOCAL_MAX_FRAME as f64) as usize;
    if v < MIN_FRAME {
        return Err(ProtocolError::BadLength);
    }
    Ok(v)
}

/// Largest file payload per DATA record for a frame cap.
pub const fn chunk_payload(frame: usize) -> usize {
    frame - HEADER_LEN - TAG_LEN - DATA_PREFIX_LEN
}

/// Plain DATA payload (before AEAD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataChunk {
    pub file_id: u32,
    pub offset: u64,
    pub bytes: Vec<u8>,
}

impl DataChunk {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(DATA_PREFIX_LEN + self.bytes.len());
        v.extend_from_slice(&self.file_id.to_be_bytes());
        v.extend_from_slice(&self.offset.to_be_bytes());
        v.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.bytes);
        v
    }

    pub fn decode(p: &[u8]) -> Result<Self, ProtocolError> {
        if p.len() < DATA_PREFIX_LEN {
            return Err(ProtocolError::BadLength);
        }
        let file_id = u32::from_be_bytes(p[0..4].try_into().expect("4"));
        let offset = u64::from_be_bytes(p[4..12].try_into().expect("8"));
        let len = u32::from_be_bytes(p[12..16].try_into().expect("4")) as usize;
        if len != p.len() - DATA_PREFIX_LEN {
            return Err(ProtocolError::BadLength);
        }
        Ok(Self {
            file_id,
            offset,
            bytes: p[DATA_PREFIX_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn rec(h: Header, body: usize) -> Vec<u8> {
        let mut r = h.encode().to_vec();
        r.resize(HEADER_LEN + body, 0);
        r
    }

    #[test]
    fn header_roundtrip() {
        let h = Header {
            ftype: FrameType::Data,
            generation: 3,
            sequence: 9,
            body_len: 32,
        };
        assert_eq!(Header::parse(&rec(h, 32), LOCAL_MAX_FRAME).unwrap(), h);
    }

    #[test]
    fn rejects_bad_headers() {
        let h = Header {
            ftype: FrameType::Ack,
            generation: 0,
            sequence: 0,
            body_len: 16,
        };
        let good = rec(h, 16);
        let mut r = good.clone();
        r[0] = b'X';
        assert!(Header::parse(&r, LOCAL_MAX_FRAME).is_err());
        let mut r = good.clone();
        r[4] = 2;
        assert_eq!(
            Header::parse(&r, LOCAL_MAX_FRAME),
            Err(ProtocolError::Version)
        );
        let mut r = good.clone();
        r[5] = 99;
        assert_eq!(
            Header::parse(&r, LOCAL_MAX_FRAME),
            Err(ProtocolError::UnknownType)
        );
        let mut r = good.clone();
        r[7] = 1;
        assert!(Header::parse(&r, LOCAL_MAX_FRAME).is_err());
        let mut r = good.clone();
        r.push(0);
        assert_eq!(
            Header::parse(&r, LOCAL_MAX_FRAME),
            Err(ProtocolError::BadLength)
        );
        assert!(Header::parse(&good[..30], LOCAL_MAX_FRAME).is_err());
        let big = rec(
            Header {
                body_len: 70_000,
                ..h
            },
            70_000,
        );
        assert_eq!(
            Header::parse(&big, LOCAL_MAX_FRAME),
            Err(ProtocolError::BadLength)
        );
    }

    #[test]
    fn frame_negotiation() {
        assert_eq!(negotiate_frame(None).unwrap(), DEFAULT_FRAME);
        assert_eq!(
            negotiate_frame(Some(f64::INFINITY)).unwrap(),
            LOCAL_MAX_FRAME
        );
        assert_eq!(negotiate_frame(Some(262_144.0)).unwrap(), LOCAL_MAX_FRAME);
        assert_eq!(negotiate_frame(Some(16_384.0)).unwrap(), 16_384);
        assert!(negotiate_frame(Some(1024.0)).is_err());
        assert_eq!(chunk_payload(DEFAULT_FRAME), 16_384 - 56);
    }

    #[test]
    fn data_chunk_roundtrip_and_bounds() {
        let c = DataChunk {
            file_id: 7,
            offset: 1 << 40,
            bytes: vec![1, 2, 3],
        };
        assert_eq!(DataChunk::decode(&c.encode()).unwrap(), c);
        let mut e = c.encode();
        e.push(0);
        assert!(DataChunk::decode(&e).is_err());
        assert!(DataChunk::decode(&[0; 15]).is_err());
    }

    proptest! {
        #[test]
        fn parse_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..128)) {
            let _ = Header::parse(&bytes, LOCAL_MAX_FRAME);
            let _ = DataChunk::decode(&bytes);
        }
    }
}
