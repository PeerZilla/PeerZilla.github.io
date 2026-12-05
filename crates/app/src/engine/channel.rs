//! Authenticated record channel over one data-channel generation.

use peerzilla_crypto::{CryptoError, DataKeys};
use peerzilla_protocol::control::Control;
use peerzilla_protocol::frame::{DataChunk, FrameType};
use peerzilla_protocol::ProtocolError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineError {
    Crypto(CryptoError),
    Protocol(ProtocolError),
    /// Message arrived in a state that does not permit it.
    State,
    /// Peer channel-binding proof failed.
    Binding,
}

impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        EngineError::Crypto(e)
    }
}

impl From<ProtocolError> for EngineError {
    fn from(e: ProtocolError) -> Self {
        EngineError::Protocol(e)
    }
}

pub enum Incoming {
    Control(Control),
    Data(DataChunk),
}

pub struct Channel {
    keys: DataKeys,
    pub max_frame: usize,
}

impl Channel {
    pub fn new(keys: DataKeys, max_frame: usize) -> Self {
        Self { keys, max_frame }
    }

    pub fn bind_record(&mut self) -> Result<Vec<u8>, EngineError> {
        let mac = self.keys.binding_mac();
        self.control(&Control::Bind { mac })
    }

    pub fn verify_bind(&self, mac: &[u8; 32]) -> bool {
        self.keys.verify_binding(mac)
    }

    pub fn control(&mut self, c: &Control) -> Result<Vec<u8>, EngineError> {
        Ok(self.keys.sealer.seal(c.frame_type(), &c.encode())?)
    }

    pub fn data(&mut self, chunk: &DataChunk) -> Result<Vec<u8>, EngineError> {
        let rec = self.keys.sealer.seal(FrameType::Data, &chunk.encode())?;
        debug_assert!(rec.len() <= self.max_frame);
        Ok(rec)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<Incoming, EngineError> {
        let (h, pt) = self.keys.opener.open(record, self.max_frame)?;
        if h.ftype.is_signaling() {
            return Err(EngineError::State);
        }
        if h.ftype == FrameType::Data {
            Ok(Incoming::Data(DataChunk::decode(&pt)?))
        } else {
            Ok(Incoming::Control(Control::decode(h.ftype, &pt)?))
        }
    }
}
