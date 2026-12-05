//! Sender peer state machine: bind, hello, manifest, per-file credit, receipt.

use super::channel::{Channel, EngineError, Incoming};
use peerzilla_protocol::control::{Control, Reason, MAX_PAGE_FILES, PROTOCOL_VERSION};
use peerzilla_protocol::credit::SenderCredit;
use peerzilla_protocol::frame::{chunk_payload, DataChunk};
use peerzilla_protocol::manifest::Manifest;
use peerzilla_protocol::ProtocolError;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderState {
    Binding,
    AwaitHelloAck,
    AwaitDecision,
    Transferring,
    AwaitReceipt,
    /// Transport lost mid-transfer; waiting for a fresh authenticated generation.
    Reconnecting,
    /// New generation bound; waiting for the receiver's RESUME_STATE.
    AwaitResume,
    Complete,
    Declined,
    Failed(Reason),
    Canceled,
}

/// RESUME_STATE file id meaning "every accepted file is already verified".
pub const RESUME_DONE: u32 = u32::MAX;

/// Upper bound on sent-but-unacknowledged bytes per peer, whatever credit the
/// receiver grants. Those bytes are retained so a resume can rewind the hash.
pub const MAX_UNACKED: u64 = 8 * 1024 * 1024;

impl SenderState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Declined | Self::Failed(_) | Self::Canceled
        )
    }
}

/// A bounded file read the driver must perform with `File.slice`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadRequest {
    pub file_id: u32,
    pub offset: u64,
    pub len: u64,
}

struct Current {
    credit: SenderCredit,
    /// Hash of the acknowledged prefix `[0, hashed)`.
    hasher: Sha256,
    hashed: u64,
    /// Sent chunks not yet folded into `hasher`, in offset order.
    retained: VecDeque<(u64, Vec<u8>)>,
    ready: bool,
    end_sent: bool,
}

impl Current {
    fn new(file_id: u32, size: u64) -> Self {
        Self {
            credit: SenderCredit::new(file_id, size),
            hasher: Sha256::new(),
            hashed: 0,
            retained: VecDeque::new(),
            ready: false,
            end_sent: false,
        }
    }

    /// Folds retained chunks that end at or before `upto` into the hash.
    fn fold(&mut self, upto: u64) {
        while let Some((off, bytes)) = self.retained.front() {
            let end = off + bytes.len() as u64;
            if end > upto {
                break;
            }
            self.hasher.update(bytes);
            self.hashed = end;
            self.retained.pop_front();
        }
    }

    /// Whole-file digest: acknowledged prefix plus retained in-flight bytes.
    fn digest(&self) -> [u8; 32] {
        let mut h = self.hasher.clone();
        for (_, b) in &self.retained {
            h.update(b);
        }
        h.finalize().into()
    }

    /// Rewinds to the receiver's committed `offset` for a resumed generation.
    fn rewind(&mut self, offset: u64) -> Result<(), EngineError> {
        if offset < self.credit.acked || offset > self.credit.sent {
            return Err(ProtocolError::Sequence.into());
        }
        self.fold(offset);
        if self.hashed != offset {
            // Resume points fall on chunk boundaries the receiver accepted.
            return Err(ProtocolError::Sequence.into());
        }
        self.retained.clear();
        self.credit.sent = offset;
        self.ready = false;
        self.end_sent = false;
        Ok(())
    }
}

pub struct SenderPeer {
    ch: Channel,
    manifest: Manifest,
    state: SenderState,
    accepted: Vec<u32>,
    accepted_total: u64,
    idx: usize,
    cur: Option<Current>,
    completed_bytes: u64,
    verified: Vec<u32>,
    outbox: VecDeque<Vec<u8>>,
    read_pending: Option<ReadRequest>,
    paused_local: bool,
    paused_remote: bool,
    resuming: bool,
}

impl SenderPeer {
    pub fn new(ch: Channel, manifest: Manifest) -> Result<Self, EngineError> {
        let mut s = Self {
            ch,
            manifest,
            state: SenderState::Binding,
            accepted: Vec::new(),
            accepted_total: 0,
            idx: 0,
            cur: None,
            completed_bytes: 0,
            verified: Vec::new(),
            outbox: VecDeque::new(),
            read_pending: None,
            paused_local: false,
            paused_remote: false,
            resuming: false,
        };
        let bind = s.ch.bind_record()?;
        s.outbox.push_back(bind);
        Ok(s)
    }

    pub fn state(&self) -> SenderState {
        self.state
    }

    pub fn is_paused(&self) -> bool {
        self.paused_local || self.paused_remote
    }

    /// (acknowledged bytes, accepted total).
    pub fn progress(&self) -> (u64, u64) {
        let cur = self.cur.as_ref().map_or(0, |c| c.credit.acked);
        (self.completed_bytes + cur, self.accepted_total)
    }

    pub fn verified(&self) -> &[u32] {
        &self.verified
    }

    pub fn current_file(&self) -> Option<u32> {
        self.cur.as_ref().map(|c| c.credit.file_id)
    }

    pub fn take_outbox(&mut self) -> Vec<Vec<u8>> {
        self.outbox.drain(..).collect()
    }

    fn send(&mut self, c: &Control) -> Result<(), EngineError> {
        let r = self.ch.control(c)?;
        self.outbox.push_back(r);
        Ok(())
    }

    fn fail(&mut self, reason: Reason) {
        if !self.state.is_terminal() {
            let _ = self.send(&Control::Error { reason });
            self.state = SenderState::Failed(reason);
        }
    }

    /// Processes one received record. Errors are fatal; the driver closes the channel.
    pub fn handle(&mut self, record: &[u8]) -> Result<(), EngineError> {
        if self.state.is_terminal() {
            return Ok(());
        }
        let r = self.handle_inner(record);
        if let Err(e) = r {
            self.fail(match e {
                EngineError::Protocol(ProtocolError::Credit | ProtocolError::Limit) => {
                    Reason::Limit
                }
                _ => Reason::Protocol,
            });
        }
        r
    }

    fn handle_inner(&mut self, record: &[u8]) -> Result<(), EngineError> {
        let msg = match self.ch.open(record)? {
            Incoming::Data(_) => return Err(EngineError::State),
            Incoming::Control(c) => c,
        };
        match (self.state, msg) {
            (SenderState::Binding, Control::Bind { mac }) => {
                if !self.ch.verify_bind(&mac) {
                    return Err(EngineError::Binding);
                }
                let max_frame = self.ch.max_frame as u32;
                self.send(&Control::Hello {
                    version: PROTOCOL_VERSION,
                    max_frame,
                    features: 0,
                })?;
                self.state = SenderState::AwaitHelloAck;
            }
            (
                SenderState::AwaitHelloAck,
                Control::HelloAck {
                    version, max_frame, ..
                },
            ) => {
                if version != PROTOCOL_VERSION {
                    return Err(ProtocolError::Version.into());
                }
                self.ch.max_frame = self.ch.max_frame.min(max_frame as usize);
                if self.resuming {
                    self.state = SenderState::AwaitResume;
                } else {
                    self.send_manifest()?;
                    self.state = SenderState::AwaitDecision;
                }
            }
            (
                SenderState::AwaitResume,
                Control::ResumeState {
                    digest,
                    file_id,
                    offset,
                },
            ) => self.on_resume_state(digest, file_id, offset)?,
            (SenderState::AwaitDecision, Control::Reject) => self.state = SenderState::Declined,
            (SenderState::AwaitDecision, Control::Accept { file_ids, .. }) => {
                let mut chosen = Vec::new();
                for f in &self.manifest.files {
                    if file_ids.contains(&f.id) {
                        chosen.push(f.id);
                    }
                }
                let unique = file_ids
                    .iter()
                    .enumerate()
                    .all(|(i, id)| !file_ids[..i].contains(id));
                if chosen.is_empty() || chosen.len() != file_ids.len() || !unique {
                    return Err(ProtocolError::Malformed.into());
                }
                self.accepted_total = chosen
                    .iter()
                    .filter_map(|id| self.manifest.get(*id))
                    .map(|f| f.size)
                    .sum();
                self.accepted = chosen;
                self.state = SenderState::Transferring;
                self.start_next()?;
            }
            (
                SenderState::Transferring,
                Control::Ack {
                    file_id,
                    written,
                    credit,
                },
            ) => {
                let cur = self.cur.as_mut().ok_or(EngineError::State)?;
                cur.credit.apply_ack(file_id, written, credit)?;
                cur.fold(written);
                cur.ready = true;
                self.maybe_end()?;
            }
            (SenderState::Transferring, Control::FileOk { file_id, ok }) => {
                let cur = self.cur.as_ref().ok_or(EngineError::State)?;
                // After a resume the receiver may finalize from the previous
                // generation's FILE_END before this generation resends it.
                if cur.credit.file_id != file_id || !(cur.end_sent || cur.credit.all_sent()) {
                    return Err(EngineError::State);
                }
                if !ok {
                    self.fail(Reason::Integrity);
                    return Ok(());
                }
                self.completed_bytes += cur.credit.size;
                self.verified.push(file_id);
                self.cur = None;
                self.idx += 1;
                self.start_next()?;
            }
            (SenderState::AwaitReceipt, Control::Receipt { digest, verified }) => {
                if digest != self.manifest.digest() || verified != self.verified {
                    return Err(ProtocolError::Malformed.into());
                }
                self.state = SenderState::Complete;
            }
            (_, Control::Pause) => self.paused_remote = true,
            (_, Control::Resume) => self.paused_remote = false,
            (_, Control::Ping { t }) => self.send(&Control::Pong { t })?,
            (_, Control::Pong { .. }) => {}
            (_, Control::Cancel { .. }) => {
                self.state = SenderState::Canceled;
                self.read_pending = None;
            }
            (_, Control::Error { reason }) => self.state = SenderState::Failed(reason),
            _ => return Err(EngineError::State),
        }
        Ok(())
    }

    fn send_manifest(&mut self) -> Result<(), EngineError> {
        let files = self.manifest.files.clone();
        self.send(&Control::ManifestStart {
            batch_id: self.manifest.batch_id,
            count: files.len() as u32,
            total: self.manifest.total(),
        })?;
        for page in files.chunks(MAX_PAGE_FILES) {
            self.send(&Control::ManifestPage {
                files: page.to_vec(),
            })?;
        }
        self.send(&Control::ManifestEnd {
            digest: self.manifest.digest(),
        })
    }

    fn start_next(&mut self) -> Result<(), EngineError> {
        match self.accepted.get(self.idx).copied() {
            Some(id) => {
                let size = self.manifest.get(id).ok_or(EngineError::State)?.size;
                self.send(&Control::FileStart {
                    file_id: id,
                    size,
                    offset: 0,
                })?;
                self.cur = Some(Current::new(id, size));
            }
            None => {
                self.send(&Control::BatchEnd {
                    digest: self.manifest.digest(),
                })?;
                self.state = SenderState::AwaitReceipt;
            }
        }
        Ok(())
    }

    fn maybe_end(&mut self) -> Result<(), EngineError> {
        let Some(cur) = self.cur.as_mut() else {
            return Ok(());
        };
        if cur.ready && cur.credit.all_sent() && !cur.end_sent && self.read_pending.is_none() {
            cur.end_sent = true;
            let file_id = cur.credit.file_id;
            let sha256 = cur.digest();
            self.send(&Control::FileEnd { file_id, sha256 })?;
        }
        Ok(())
    }

    /// The read `next_read` would issue, without reserving it (for scheduling).
    pub fn peek_read(&self) -> Option<ReadRequest> {
        if self.state != SenderState::Transferring
            || self.is_paused()
            || self.read_pending.is_some()
        {
            return None;
        }
        let max = chunk_payload(self.ch.max_frame) as u64;
        let cur = self.cur.as_ref()?;
        let unacked = cur.credit.sent - cur.credit.acked;
        let len = cur
            .credit
            .available(max.min(MAX_UNACKED.saturating_sub(unacked)));
        if len == 0 {
            return None;
        }
        Some(ReadRequest {
            file_id: cur.credit.file_id,
            offset: cur.credit.sent,
            len,
        })
    }

    /// Next bounded read permitted by credit, or `None`. At most one in flight.
    pub fn next_read(&mut self) -> Option<ReadRequest> {
        let req = self.peek_read()?;
        self.read_pending = Some(req);
        Some(req)
    }

    /// Supplies bytes for the pending read; seals a DATA record.
    pub fn on_read(&mut self, req: ReadRequest, bytes: Vec<u8>) -> Result<(), EngineError> {
        if self.read_pending != Some(req) {
            // Late completion after cancel/stop: ignore.
            return Ok(());
        }
        self.read_pending = None;
        if bytes.len() as u64 != req.len {
            self.fail(Reason::SourceUnreadable);
            return Ok(());
        }
        let cur = self.cur.as_mut().ok_or(EngineError::State)?;
        cur.credit.record_sent(req.len)?;
        let rec = self.ch.data(&DataChunk {
            file_id: req.file_id,
            offset: req.offset,
            bytes: bytes.clone(),
        })?;
        cur.retained.push_back((req.offset, bytes));
        self.outbox.push_back(rec);
        self.maybe_end()
    }

    /// The source file could not be read: fail this transfer, never send other bytes.
    pub fn on_read_error(&mut self) {
        self.read_pending = None;
        self.fail(Reason::SourceUnreadable);
    }

    pub fn pause(&mut self) -> Result<(), EngineError> {
        if !self.paused_local && !self.state.is_terminal() {
            self.paused_local = true;
            self.send(&Control::Pause)?;
        }
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), EngineError> {
        if self.paused_local && !self.state.is_terminal() {
            self.paused_local = false;
            self.send(&Control::Resume)?;
        }
        Ok(())
    }

    pub fn cancel(&mut self, reason: Reason) {
        if !self.state.is_terminal() {
            let _ = self.send(&Control::Cancel { reason });
            self.state = SenderState::Canceled;
            self.read_pending = None;
        }
    }

    /// The data channel was lost. Returns false when this state cannot resume
    /// (before acceptance, or terminal); the driver then fails the peer.
    pub fn suspend_transport(&mut self) -> bool {
        let resumable = match self.state {
            SenderState::Transferring
            | SenderState::AwaitReceipt
            | SenderState::Reconnecting
            | SenderState::AwaitResume => true,
            SenderState::Binding | SenderState::AwaitHelloAck => self.resuming,
            _ => false,
        };
        if !resumable {
            return false;
        }
        self.outbox.clear();
        self.read_pending = None;
        self.paused_remote = false;
        self.state = SenderState::Reconnecting;
        true
    }

    /// Continues on a fresh, authenticated channel generation. The receiver
    /// reports its committed position in RESUME_STATE before any data flows.
    pub fn resume_transport(&mut self, ch: Channel) -> Result<(), EngineError> {
        if self.state != SenderState::Reconnecting {
            return Err(EngineError::State);
        }
        self.ch = ch;
        self.outbox.clear();
        let bind = self.ch.bind_record()?;
        self.outbox.push_back(bind);
        self.resuming = true;
        self.state = SenderState::Binding;
        Ok(())
    }

    fn on_resume_state(
        &mut self,
        digest: [u8; 32],
        file_id: u32,
        offset: u64,
    ) -> Result<(), EngineError> {
        if digest != self.manifest.digest() {
            return Err(ProtocolError::Malformed.into());
        }
        let ridx = if file_id == RESUME_DONE {
            if offset != 0 {
                return Err(ProtocolError::Malformed.into());
            }
            self.accepted.len()
        } else {
            self.accepted
                .iter()
                .position(|id| *id == file_id)
                .ok_or(ProtocolError::Malformed)?
        };
        if ridx < self.idx {
            return Err(ProtocolError::Sequence.into());
        }
        // Files the receiver verified whose FILE_OK was lost with the old channel.
        while self.idx < ridx {
            let id = self.accepted[self.idx];
            let size = self.manifest.get(id).ok_or(EngineError::State)?.size;
            if let Some(cur) = &self.cur {
                if cur.credit.file_id != id || !cur.credit.all_sent() {
                    return Err(ProtocolError::Sequence.into());
                }
            } else if size != 0 {
                return Err(ProtocolError::Sequence.into());
            }
            self.completed_bytes += size;
            self.verified.push(id);
            self.cur = None;
            self.idx += 1;
        }
        self.resuming = false;
        self.state = SenderState::Transferring;
        if self.idx == self.accepted.len() {
            return self.start_next();
        }
        let id = self.accepted[self.idx];
        let size = self.manifest.get(id).ok_or(EngineError::State)?.size;
        let cur = self.cur.get_or_insert_with(|| Current::new(id, size));
        cur.rewind(offset)?;
        self.send(&Control::FileStart {
            file_id: id,
            size,
            offset,
        })?;
        if self.paused_local {
            self.send(&Control::Pause)?;
        }
        Ok(())
    }

    pub fn ping(&mut self, t: u64) -> Result<(), EngineError> {
        if !self.state.is_terminal() {
            self.send(&Control::Ping { t })?;
        }
        Ok(())
    }
}
