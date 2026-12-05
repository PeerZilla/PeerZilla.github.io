//! Typed control and signaling messages carried as canonical CBOR maps.

use crate::cbor::{self, Fields, Value};
use crate::frame::{FrameType, MAX_CONTROL_PLAINTEXT, MAX_SIGNAL_PLAINTEXT};
use crate::manifest::{FileEntry, MAX_MIME_BYTES, MAX_NAME_BYTES};
use crate::ProtocolError;

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_SDP_BYTES: usize = 24 * 1024;
pub const MAX_CANDIDATE_BYTES: usize = 1024;
pub const MAX_PAGE_FILES: usize = 16;

/// Sink capability chosen by the receiver at accept time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkKind {
    Stream = 0,
    Blob = 1,
}

/// Typed cancellation/error reasons; no free-form detail crosses the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    UserCanceled = 0,
    SourceUnreadable = 1,
    Integrity = 2,
    Disk = 3,
    Protocol = 4,
    Limit = 5,
    ShareEnded = 6,
    Busy = 7,
}

impl Reason {
    fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        Ok(match v {
            0 => Reason::UserCanceled,
            1 => Reason::SourceUnreadable,
            2 => Reason::Integrity,
            3 => Reason::Disk,
            4 => Reason::Protocol,
            5 => Reason::Limit,
            6 => Reason::ShareEnded,
            7 => Reason::Busy,
            _ => return Err(ProtocolError::Malformed),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control {
    Hello {
        version: u64,
        max_frame: u32,
        features: u64,
    },
    HelloAck {
        version: u64,
        max_frame: u32,
        features: u64,
    },
    ManifestStart {
        batch_id: [u8; 16],
        count: u32,
        total: u64,
    },
    ManifestPage {
        files: Vec<FileEntry>,
    },
    ManifestEnd {
        digest: [u8; 32],
    },
    Accept {
        file_ids: Vec<u32>,
        sink: SinkKind,
    },
    Reject,
    FileStart {
        file_id: u32,
        size: u64,
        offset: u64,
    },
    Ack {
        file_id: u32,
        written: u64,
        credit: u64,
    },
    FileEnd {
        file_id: u32,
        sha256: [u8; 32],
    },
    FileOk {
        file_id: u32,
        ok: bool,
    },
    BatchEnd {
        digest: [u8; 32],
    },
    Receipt {
        digest: [u8; 32],
        verified: Vec<u32>,
    },
    Pause,
    Resume,
    Ping {
        t: u64,
    },
    Pong {
        t: u64,
    },
    Cancel {
        reason: Reason,
    },
    Error {
        reason: Reason,
    },
    ResumeState {
        digest: [u8; 32],
        file_id: u32,
        offset: u64,
    },
    Bind {
        mac: [u8; 32],
    },
    SessionBind {
        share_id: [u8; 16],
        session_id: [u8; 16],
    },
    SessionBindAck {
        share_id: [u8; 16],
        session_id: [u8; 16],
    },
    SdpOffer {
        sdp: String,
        nonce: [u8; 32],
    },
    SdpAnswer {
        sdp: String,
        nonce: [u8; 32],
    },
    IceCandidate {
        candidate: String,
        mid: String,
        mline: u32,
    },
    IceEnd,
}

fn m(fields: Vec<(u64, Value)>) -> Value {
    Value::Map(fields)
}
fn u(v: impl Into<u64>) -> Value {
    Value::Uint(v.into())
}
fn b(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}
fn t(v: &str) -> Value {
    Value::Text(v.to_owned())
}

impl Control {
    pub fn frame_type(&self) -> FrameType {
        use Control::*;
        match self {
            Hello { .. } => FrameType::Hello,
            HelloAck { .. } => FrameType::HelloAck,
            ManifestStart { .. } => FrameType::ManifestStart,
            ManifestPage { .. } => FrameType::ManifestPage,
            ManifestEnd { .. } => FrameType::ManifestEnd,
            Accept { .. } => FrameType::Accept,
            Reject => FrameType::Reject,
            FileStart { .. } => FrameType::FileStart,
            Ack { .. } => FrameType::Ack,
            FileEnd { .. } => FrameType::FileEnd,
            FileOk { .. } => FrameType::FileOk,
            BatchEnd { .. } => FrameType::BatchEnd,
            Receipt { .. } => FrameType::Receipt,
            Pause => FrameType::Pause,
            Resume => FrameType::Resume,
            Ping { .. } => FrameType::Ping,
            Pong { .. } => FrameType::Pong,
            Cancel { .. } => FrameType::Cancel,
            Error { .. } => FrameType::Error,
            ResumeState { .. } => FrameType::ResumeState,
            Bind { .. } => FrameType::Bind,
            SessionBind { .. } => FrameType::SessionBind,
            SessionBindAck { .. } => FrameType::SessionBindAck,
            SdpOffer { .. } => FrameType::SdpOffer,
            SdpAnswer { .. } => FrameType::SdpAnswer,
            IceCandidate { .. } => FrameType::IceCandidate,
            IceEnd => FrameType::IceEnd,
        }
    }

    pub fn to_value(&self) -> Value {
        use Control::*;
        match self {
            Hello {
                version,
                max_frame,
                features,
            }
            | HelloAck {
                version,
                max_frame,
                features,
            } => m(vec![
                (0, u(*version)),
                (1, u(*max_frame)),
                (2, u(*features)),
            ]),
            ManifestStart {
                batch_id,
                count,
                total,
            } => m(vec![(0, b(batch_id)), (1, u(*count)), (2, u(*total))]),
            ManifestPage { files } => m(vec![(
                0,
                Value::Array(
                    files
                        .iter()
                        .map(|f| {
                            m(vec![
                                (0, u(f.id)),
                                (1, t(&f.name)),
                                (2, u(f.size)),
                                (3, t(&f.mime)),
                            ])
                        })
                        .collect(),
                ),
            )]),
            ManifestEnd { digest } | BatchEnd { digest } => m(vec![(0, b(digest))]),
            Accept { file_ids, sink } => m(vec![
                (0, Value::Array(file_ids.iter().map(|i| u(*i)).collect())),
                (1, u(*sink as u8)),
            ]),
            Reject | Pause | Resume | IceEnd => m(vec![]),
            FileStart {
                file_id,
                size,
                offset,
            } => m(vec![(0, u(*file_id)), (1, u(*size)), (2, u(*offset))]),
            Ack {
                file_id,
                written,
                credit,
            } => m(vec![(0, u(*file_id)), (1, u(*written)), (2, u(*credit))]),
            FileEnd { file_id, sha256 } => m(vec![(0, u(*file_id)), (1, b(sha256))]),
            FileOk { file_id, ok } => m(vec![(0, u(*file_id)), (1, Value::Bool(*ok))]),
            Receipt { digest, verified } => m(vec![
                (0, b(digest)),
                (1, Value::Array(verified.iter().map(|i| u(*i)).collect())),
            ]),
            Ping { t: x } | Pong { t: x } => m(vec![(0, u(*x))]),
            Cancel { reason } | Error { reason } => m(vec![(0, u(*reason as u8))]),
            ResumeState {
                digest,
                file_id,
                offset,
            } => m(vec![(0, b(digest)), (1, u(*file_id)), (2, u(*offset))]),
            Bind { mac } => m(vec![(0, b(mac))]),
            SessionBind {
                share_id,
                session_id,
            }
            | SessionBindAck {
                share_id,
                session_id,
            } => m(vec![(0, b(share_id)), (1, b(session_id))]),
            SdpOffer { sdp, nonce } | SdpAnswer { sdp, nonce } => {
                m(vec![(0, t(sdp)), (1, b(nonce))])
            }
            IceCandidate {
                candidate,
                mid,
                mline,
            } => m(vec![(0, t(candidate)), (1, t(mid)), (2, u(*mline))]),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }

    /// Decodes an authenticated plaintext of the given frame type, enforcing size caps first.
    pub fn decode(ftype: FrameType, plaintext: &[u8]) -> Result<Control, ProtocolError> {
        let cap = if ftype.is_signaling() {
            MAX_SIGNAL_PLAINTEXT
        } else {
            MAX_CONTROL_PLAINTEXT
        };
        if plaintext.len() > cap || ftype == FrameType::Data {
            return Err(ProtocolError::BadLength);
        }
        let mut f = Fields::new(cbor::decode(plaintext)?)?;
        use FrameType as F;
        let c = match ftype {
            F::Hello | F::HelloAck => {
                let (version, max_frame, features) = (f.uint(0)?, f.u32(1)?, f.uint(2)?);
                if ftype == F::Hello {
                    Control::Hello {
                        version,
                        max_frame,
                        features,
                    }
                } else {
                    Control::HelloAck {
                        version,
                        max_frame,
                        features,
                    }
                }
            }
            F::ManifestStart => Control::ManifestStart {
                batch_id: f.fixed(0)?,
                count: f.u32(1)?,
                total: f.uint(2)?,
            },
            F::ManifestPage => {
                let arr = f.array(0)?;
                if arr.len() > MAX_PAGE_FILES {
                    return Err(ProtocolError::TooLarge);
                }
                let mut files = Vec::with_capacity(arr.len());
                for v in arr {
                    let mut e = Fields::new(v)?;
                    files.push(FileEntry {
                        id: e.u32(0)?,
                        name: e.text(1, MAX_NAME_BYTES)?,
                        size: e.uint(2)?,
                        mime: e.text(3, MAX_MIME_BYTES)?,
                    });
                    e.finish()?;
                }
                Control::ManifestPage { files }
            }
            F::ManifestEnd => Control::ManifestEnd {
                digest: f.fixed(0)?,
            },
            F::BatchEnd => Control::BatchEnd {
                digest: f.fixed(0)?,
            },
            F::Accept => {
                let ids = uint_list(f.array(0)?)?;
                let sink = match f.uint(1)? {
                    0 => SinkKind::Stream,
                    1 => SinkKind::Blob,
                    _ => return Err(ProtocolError::Malformed),
                };
                Control::Accept {
                    file_ids: ids,
                    sink,
                }
            }
            F::Reject => Control::Reject,
            F::Pause => Control::Pause,
            F::Resume => Control::Resume,
            F::IceEnd => Control::IceEnd,
            F::FileStart => Control::FileStart {
                file_id: f.u32(0)?,
                size: f.uint(1)?,
                offset: f.uint(2)?,
            },
            F::Ack => Control::Ack {
                file_id: f.u32(0)?,
                written: f.uint(1)?,
                credit: f.uint(2)?,
            },
            F::FileEnd => Control::FileEnd {
                file_id: f.u32(0)?,
                sha256: f.fixed(1)?,
            },
            F::FileOk => Control::FileOk {
                file_id: f.u32(0)?,
                ok: f.boolean(1)?,
            },
            F::Receipt => Control::Receipt {
                digest: f.fixed(0)?,
                verified: uint_list(f.array(1)?)?,
            },
            F::Ping => Control::Ping { t: f.uint(0)? },
            F::Pong => Control::Pong { t: f.uint(0)? },
            F::Cancel => Control::Cancel {
                reason: Reason::from_u64(f.uint(0)?)?,
            },
            F::Error => Control::Error {
                reason: Reason::from_u64(f.uint(0)?)?,
            },
            F::ResumeState => Control::ResumeState {
                digest: f.fixed(0)?,
                file_id: f.u32(1)?,
                offset: f.uint(2)?,
            },
            F::Bind => Control::Bind { mac: f.fixed(0)? },
            F::SessionBind => Control::SessionBind {
                share_id: f.fixed(0)?,
                session_id: f.fixed(1)?,
            },
            F::SessionBindAck => Control::SessionBindAck {
                share_id: f.fixed(0)?,
                session_id: f.fixed(1)?,
            },
            F::SdpOffer => Control::SdpOffer {
                sdp: f.text(0, MAX_SDP_BYTES)?,
                nonce: f.fixed(1)?,
            },
            F::SdpAnswer => Control::SdpAnswer {
                sdp: f.text(0, MAX_SDP_BYTES)?,
                nonce: f.fixed(1)?,
            },
            F::IceCandidate => Control::IceCandidate {
                candidate: f.text(0, MAX_CANDIDATE_BYTES)?,
                mid: f.text(1, 64)?,
                mline: f.u32(2)?,
            },
            F::Data => return Err(ProtocolError::UnknownType),
        };
        f.finish()?;
        Ok(c)
    }
}

fn uint_list(arr: Vec<Value>) -> Result<Vec<u32>, ProtocolError> {
    arr.into_iter()
        .map(|v| match v {
            Value::Uint(n) => u32::try_from(n).map_err(|_| ProtocolError::Malformed),
            _ => Err(ProtocolError::Malformed),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Control> {
        vec![
            Control::Hello {
                version: 1,
                max_frame: 16384,
                features: 0,
            },
            Control::HelloAck {
                version: 1,
                max_frame: 65536,
                features: 3,
            },
            Control::ManifestStart {
                batch_id: [1; 16],
                count: 2,
                total: 99,
            },
            Control::ManifestPage {
                files: vec![FileEntry {
                    id: 0,
                    name: "a.txt".into(),
                    size: 5,
                    mime: "text/plain".into(),
                }],
            },
            Control::ManifestEnd { digest: [2; 32] },
            Control::Accept {
                file_ids: vec![0, 3],
                sink: SinkKind::Blob,
            },
            Control::Reject,
            Control::FileStart {
                file_id: 1,
                size: 10,
                offset: 0,
            },
            Control::Ack {
                file_id: 1,
                written: 5,
                credit: 10,
            },
            Control::FileEnd {
                file_id: 1,
                sha256: [3; 32],
            },
            Control::FileOk {
                file_id: 1,
                ok: true,
            },
            Control::BatchEnd { digest: [4; 32] },
            Control::Receipt {
                digest: [4; 32],
                verified: vec![0, 1],
            },
            Control::Pause,
            Control::Resume,
            Control::Ping { t: 5 },
            Control::Pong { t: 5 },
            Control::Cancel {
                reason: Reason::UserCanceled,
            },
            Control::Error {
                reason: Reason::Integrity,
            },
            Control::ResumeState {
                digest: [5; 32],
                file_id: 2,
                offset: 7,
            },
            Control::Bind { mac: [6; 32] },
            Control::SessionBind {
                share_id: [7; 16],
                session_id: [8; 16],
            },
            Control::SessionBindAck {
                share_id: [7; 16],
                session_id: [8; 16],
            },
            Control::SdpOffer {
                sdp: "v=0".into(),
                nonce: [9; 32],
            },
            Control::SdpAnswer {
                sdp: "v=0".into(),
                nonce: [9; 32],
            },
            Control::IceCandidate {
                candidate: "candidate:1".into(),
                mid: "0".into(),
                mline: 0,
            },
            Control::IceEnd,
        ]
    }

    #[test]
    fn roundtrip_every_type() {
        for c in all() {
            let enc = c.encode();
            assert_eq!(Control::decode(c.frame_type(), &enc).unwrap(), c);
        }
    }

    #[test]
    fn rejects_unexpected_field_and_wrong_type() {
        let mut v = Control::Pause.to_value();
        if let Value::Map(ref mut fields) = v {
            fields.push((0, Value::Uint(1)));
        }
        assert!(Control::decode(FrameType::Pause, &cbor::encode(&v)).is_err());
        let ack = Control::Ack {
            file_id: 1,
            written: 0,
            credit: 0,
        }
        .encode();
        assert!(Control::decode(FrameType::FileEnd, &ack).is_err());
        assert!(Control::decode(FrameType::Data, &ack).is_err());
    }

    #[test]
    fn rejects_oversized_control() {
        let big = Control::Bind { mac: [0; 32] }.encode().repeat(400);
        assert_eq!(
            Control::decode(FrameType::Bind, &big),
            Err(ProtocolError::BadLength)
        );
    }

    #[test]
    fn rejects_overlong_name() {
        let c = Control::ManifestPage {
            files: vec![FileEntry {
                id: 0,
                name: "x".repeat(256),
                size: 1,
                mime: String::new(),
            }],
        };
        assert!(Control::decode(FrameType::ManifestPage, &c.encode()).is_err());
    }
}
