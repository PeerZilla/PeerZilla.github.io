//! Receiver peer state machine: verifies before writing, grants absolute
//! per-file credit after writes resolve, finalizes and hashes independently.

use super::channel::{Channel, EngineError, Incoming};
use super::sender::RESUME_DONE;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use peerzilla_core::limits::MAX_FILES_PER_SHARE;
use peerzilla_protocol::control::{Control, Reason, SinkKind, PROTOCOL_VERSION};
use peerzilla_protocol::credit::ReceiverCredit;
use peerzilla_protocol::frame::DataChunk;
use peerzilla_protocol::manifest::{FileEntry, Manifest};
use peerzilla_protocol::ProtocolError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiverState {
    Binding,
    AwaitHello,
    AwaitManifest,
    Reviewing,
    Receiving,
    AwaitBatchEnd,
    /// Transport lost; sink work continues while waiting for a new generation.
    Reconnecting,
    Complete,
    Declined,
    Failed(Reason),
    Canceled,
}

impl ReceiverState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Declined | Self::Failed(_) | Self::Canceled
        )
    }
}

/// Side effects the driver must perform against the chosen sink.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Open (or select) the destination for this file, then call `sink_ready`.
    Open { file_id: u32 },
    /// Write verified bytes at `offset`, then call `write_done`.
    Write {
        file_id: u32,
        offset: u64,
        bytes: Vec<u8>,
    },
    /// All bytes written; close/commit the sink, then call `finalized`.
    Finalize { file_id: u32 },
    /// Discard the partial output.
    Abort { file_id: u32 },
}

struct Current {
    credit: ReceiverCredit,
    received: u64,
    hasher: Sha256,
    expected: Option<[u8; 32]>,
    open: bool,
    finalizing: bool,
    last_ack: u64,
}

/// Manifest header (batch id, count, total) and the pages received so far.
type PendingManifest = (([u8; 16], u32, u64), Vec<FileEntry>);

pub struct ReceiverPeer {
    ch: Channel,
    state: ReceiverState,
    window: u64,
    ack_bytes: u64,
    pending: Option<PendingManifest>,
    manifest: Option<Manifest>,
    accepted: Vec<u32>,
    accepted_total: u64,
    idx: usize,
    cur: Option<Current>,
    completed_bytes: u64,
    verified: Vec<u32>,
    outbox: VecDeque<Vec<u8>>,
    actions: VecDeque<Action>,
    paused_local: bool,
    paused_remote: bool,
    /// State to return to once a resumed generation is bound.
    resume_to: Option<ReceiverState>,
    /// A resumed generation must restate the current file at our offset.
    restart_pending: bool,
}

impl ReceiverPeer {
    pub fn new(ch: Channel, window: u64, ack_bytes: u64) -> Result<Self, EngineError> {
        let mut r = Self {
            ch,
            state: ReceiverState::Binding,
            window,
            ack_bytes,
            pending: None,
            manifest: None,
            accepted: Vec::new(),
            accepted_total: 0,
            idx: 0,
            cur: None,
            completed_bytes: 0,
            verified: Vec::new(),
            outbox: VecDeque::new(),
            actions: VecDeque::new(),
            paused_local: false,
            paused_remote: false,
            resume_to: None,
            restart_pending: false,
        };
        let b = r.ch.bind_record()?;
        r.outbox.push_back(b);
        Ok(r)
    }

    pub fn state(&self) -> ReceiverState {
        self.state
    }

    /// Authenticated manifest, available once Reviewing.
    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    pub fn accepted(&self) -> &[u32] {
        &self.accepted
    }

    pub fn verified(&self) -> &[u32] {
        &self.verified
    }

    pub fn current_file(&self) -> Option<u32> {
        self.cur.as_ref().map(|c| c.credit.file_id)
    }

    pub fn is_paused(&self) -> bool {
        self.paused_local || self.paused_remote
    }

    /// (written bytes, accepted total).
    pub fn progress(&self) -> (u64, u64) {
        let cur = self.cur.as_ref().map_or(0, |c| c.credit.written);
        (self.completed_bytes + cur, self.accepted_total)
    }

    pub fn take_outbox(&mut self) -> Vec<Vec<u8>> {
        self.outbox.drain(..).collect()
    }

    pub fn take_actions(&mut self) -> Vec<Action> {
        self.actions.drain(..).collect()
    }

    fn send(&mut self, c: &Control) -> Result<(), EngineError> {
        let r = self.ch.control(c)?;
        self.outbox.push_back(r);
        Ok(())
    }

    fn fail(&mut self, reason: Reason) {
        if self.state.is_terminal() {
            return;
        }
        let _ = self.send(&Control::Error { reason });
        if let Some(c) = self.cur.take() {
            self.actions.push_back(Action::Abort {
                file_id: c.credit.file_id,
            });
        }
        self.state = ReceiverState::Failed(reason);
    }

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
            Incoming::Data(d) => return self.on_data(d),
            Incoming::Control(c) => c,
        };
        match (self.state, msg) {
            (ReceiverState::Binding, Control::Bind { mac }) => {
                if !self.ch.verify_bind(&mac) {
                    return Err(EngineError::Binding);
                }
                self.state = ReceiverState::AwaitHello;
            }
            (
                ReceiverState::AwaitHello,
                Control::Hello {
                    version, max_frame, ..
                },
            ) => {
                if version != PROTOCOL_VERSION {
                    return Err(ProtocolError::Version.into());
                }
                self.ch.max_frame = self.ch.max_frame.min(max_frame as usize);
                let mf = self.ch.max_frame as u32;
                self.send(&Control::HelloAck {
                    version: PROTOCOL_VERSION,
                    max_frame: mf,
                    features: 0,
                })?;
                match self.resume_to.take() {
                    Some(next) => self.send_resume_state(next)?,
                    None => self.state = ReceiverState::AwaitManifest,
                }
            }
            (
                ReceiverState::AwaitManifest,
                Control::ManifestStart {
                    batch_id,
                    count,
                    total,
                },
            ) => {
                if self.pending.is_some() || count == 0 || count as usize > MAX_FILES_PER_SHARE {
                    return Err(ProtocolError::Limit.into());
                }
                self.pending = Some(((batch_id, count, total), Vec::new()));
            }
            (ReceiverState::AwaitManifest, Control::ManifestPage { files }) => {
                let (hdr, list) = self.pending.as_mut().ok_or(EngineError::State)?;
                if list.len() + files.len() > hdr.1 as usize {
                    return Err(ProtocolError::Limit.into());
                }
                list.extend(files);
            }
            (ReceiverState::AwaitManifest, Control::ManifestEnd { digest }) => {
                let ((batch_id, count, total), files) =
                    self.pending.take().ok_or(EngineError::State)?;
                let m = Manifest { batch_id, files };
                if m.files.len() != count as usize || m.validate()? != total || m.digest() != digest
                {
                    return Err(ProtocolError::Malformed.into());
                }
                self.manifest = Some(m);
                self.state = ReceiverState::Reviewing;
            }
            (
                ReceiverState::Receiving,
                Control::FileStart {
                    file_id,
                    size,
                    offset,
                },
            ) => {
                let expect = *self.accepted.get(self.idx).ok_or(EngineError::State)?;
                let m = self.manifest.as_ref().ok_or(EngineError::State)?;
                let declared = m.get(file_id).ok_or(EngineError::State)?.size;
                if let Some(cur) = self.cur.as_ref().filter(|_| self.restart_pending) {
                    // Resumed generation restating the file in progress.
                    if cur.credit.file_id != file_id || size != declared || offset != cur.received {
                        return Err(ProtocolError::Sequence.into());
                    }
                    self.restart_pending = false;
                    if cur.open {
                        self.send_ack()?;
                    }
                    return Ok(());
                }
                if self.cur.is_some() || file_id != expect || size != declared || offset != 0 {
                    return Err(ProtocolError::Sequence.into());
                }
                self.restart_pending = false;
                self.cur = Some(Current {
                    credit: ReceiverCredit::new(file_id, size, self.window),
                    received: 0,
                    hasher: Sha256::new(),
                    expected: None,
                    open: false,
                    finalizing: false,
                    last_ack: 0,
                });
                self.actions.push_back(Action::Open { file_id });
            }
            (ReceiverState::Receiving, Control::FileEnd { file_id, sha256 }) => {
                let cur = self.cur.as_mut().ok_or(EngineError::State)?;
                if cur.expected == Some(sha256) && cur.credit.file_id == file_id {
                    // Repeated by a resumed generation: idempotent.
                    return Ok(());
                }
                if cur.credit.file_id != file_id
                    || cur.expected.is_some()
                    || cur.received != cur.credit.size
                {
                    return Err(ProtocolError::Sequence.into());
                }
                cur.expected = Some(sha256);
                self.maybe_finalize();
            }
            (ReceiverState::AwaitBatchEnd, Control::BatchEnd { digest }) => {
                let m = self.manifest.as_ref().ok_or(EngineError::State)?;
                if digest != m.digest() || self.verified != self.accepted {
                    return Err(ProtocolError::Malformed.into());
                }
                self.send(&Control::Receipt {
                    digest,
                    verified: self.verified.clone(),
                })?;
                self.state = ReceiverState::Complete;
            }
            (_, Control::Pause) => self.paused_remote = true,
            (_, Control::Resume) => self.paused_remote = false,
            (_, Control::Ping { t }) => self.send(&Control::Pong { t })?,
            (_, Control::Pong { .. }) => {}
            (_, Control::Cancel { .. }) => {
                if let Some(c) = self.cur.take() {
                    self.actions.push_back(Action::Abort {
                        file_id: c.credit.file_id,
                    });
                }
                self.state = ReceiverState::Canceled;
            }
            (_, Control::Error { reason }) => {
                if let Some(c) = self.cur.take() {
                    self.actions.push_back(Action::Abort {
                        file_id: c.credit.file_id,
                    });
                }
                self.state = ReceiverState::Failed(reason);
            }
            _ => return Err(EngineError::State),
        }
        Ok(())
    }

    fn on_data(&mut self, d: DataChunk) -> Result<(), EngineError> {
        if self.state != ReceiverState::Receiving {
            return Err(EngineError::State);
        }
        let cur = self.cur.as_mut().ok_or(EngineError::State)?;
        if !cur.open
            || d.file_id != cur.credit.file_id
            || d.offset != cur.received
            || cur.expected.is_some()
        {
            return Err(ProtocolError::Sequence.into());
        }
        let len = d.bytes.len() as u64;
        let end = d.offset.checked_add(len).ok_or(ProtocolError::Credit)?;
        if len == 0 || end > cur.credit.size || end > cur.credit.granted {
            return Err(ProtocolError::Credit.into());
        }
        cur.hasher.update(&d.bytes);
        cur.received = end;
        self.actions.push_back(Action::Write {
            file_id: d.file_id,
            offset: d.offset,
            bytes: d.bytes,
        });
        Ok(())
    }

    /// User decision after reviewing the authenticated manifest.
    pub fn accept(&mut self, file_ids: Vec<u32>, sink: SinkKind) -> Result<(), EngineError> {
        if self.state != ReceiverState::Reviewing {
            return Err(EngineError::State);
        }
        let m = self.manifest.as_ref().ok_or(EngineError::State)?;
        let ordered: Vec<u32> = m
            .files
            .iter()
            .map(|f| f.id)
            .filter(|id| file_ids.contains(id))
            .collect();
        if ordered.is_empty() {
            return self.reject();
        }
        self.accepted_total = ordered
            .iter()
            .filter_map(|id| m.get(*id))
            .map(|f| f.size)
            .sum();
        self.accepted = ordered.clone();
        self.send(&Control::Accept {
            file_ids: ordered,
            sink,
        })?;
        self.state = ReceiverState::Receiving;
        Ok(())
    }

    pub fn reject(&mut self) -> Result<(), EngineError> {
        if self.state != ReceiverState::Reviewing {
            return Err(EngineError::State);
        }
        self.send(&Control::Reject)?;
        self.state = ReceiverState::Declined;
        Ok(())
    }

    /// Destination for the current file is open; grants the initial window.
    pub fn sink_ready(&mut self, file_id: u32) -> Result<(), EngineError> {
        let Some(cur) = self.cur.as_mut() else {
            return Ok(());
        };
        if cur.credit.file_id != file_id || cur.open {
            return Ok(());
        }
        cur.open = true;
        self.send_ack()
    }

    fn send_ack(&mut self) -> Result<(), EngineError> {
        if self.paused_local {
            return Ok(());
        }
        let Some(cur) = self.cur.as_mut() else {
            return Ok(());
        };
        let credit = cur.credit.grant();
        cur.last_ack = cur.credit.written;
        let (file_id, written) = (cur.credit.file_id, cur.credit.written);
        self.send(&Control::Ack {
            file_id,
            written,
            credit,
        })
    }

    /// A write resolved. Late completions for an aborted file are ignored.
    pub fn write_done(&mut self, file_id: u32, len: u64) -> Result<(), EngineError> {
        let Some(cur) = self.cur.as_mut() else {
            return Ok(());
        };
        if cur.credit.file_id != file_id {
            return Ok(());
        }
        cur.credit.record_written(len);
        let due = cur.credit.written - cur.last_ack >= self.ack_bytes
            || cur.credit.written == cur.credit.size;
        if due {
            self.send_ack()?;
        }
        self.maybe_finalize();
        Ok(())
    }

    /// Periodic ACK cadence (time-based): acknowledges any unacked written bytes.
    pub fn tick(&mut self) -> Result<(), EngineError> {
        let due = self
            .cur
            .as_ref()
            .is_some_and(|c| c.open && c.credit.written > c.last_ack);
        if due && self.state == ReceiverState::Receiving {
            self.send_ack()?;
        }
        Ok(())
    }

    pub fn write_failed(&mut self) {
        self.fail(Reason::Disk);
    }

    fn maybe_finalize(&mut self) {
        if let Some(cur) = self.cur.as_mut() {
            if cur.expected.is_some() && cur.credit.written == cur.credit.size && !cur.finalizing {
                cur.finalizing = true;
                self.actions.push_back(Action::Finalize {
                    file_id: cur.credit.file_id,
                });
            }
        }
    }

    /// Sink finalized (or failed). Compares the independent digest before FILE_OK.
    pub fn finalized(&mut self, file_id: u32, sink_ok: bool) -> Result<(), EngineError> {
        let Some(cur) = self.cur.as_ref() else {
            return Ok(());
        };
        if cur.credit.file_id != file_id || !cur.finalizing {
            return Ok(());
        }
        let digest: [u8; 32] = cur.hasher.clone().finalize().into();
        let ok = sink_ok && Some(digest) == cur.expected;
        let size = cur.credit.size;
        self.send(&Control::FileOk { file_id, ok })?;
        if !ok {
            self.fail(if sink_ok {
                Reason::Integrity
            } else {
                Reason::Disk
            });
            return Ok(());
        }
        self.cur = None;
        self.completed_bytes += size;
        self.verified.push(file_id);
        self.idx += 1;
        if self.idx == self.accepted.len() {
            self.set_state(ReceiverState::AwaitBatchEnd);
        }
        Ok(())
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
            self.send_ack()?;
        }
        Ok(())
    }

    /// Applies a state change, deferring it while a resume is in progress.
    fn set_state(&mut self, next: ReceiverState) {
        if self.resume_to.is_some() {
            self.resume_to = Some(next);
        } else {
            self.state = next;
        }
    }

    fn send_resume_state(&mut self, next: ReceiverState) -> Result<(), EngineError> {
        let digest = self.manifest.as_ref().ok_or(EngineError::State)?.digest();
        let (file_id, offset) = match (&self.cur, self.accepted.get(self.idx)) {
            (Some(c), _) => (c.credit.file_id, c.received),
            (None, Some(id)) => (*id, 0),
            (None, None) => (RESUME_DONE, 0),
        };
        self.restart_pending = file_id != RESUME_DONE;
        self.send(&Control::ResumeState {
            digest,
            file_id,
            offset,
        })?;
        self.state = next;
        if self.paused_local {
            self.send(&Control::Pause)?;
        }
        Ok(())
    }

    /// The data channel was lost. Sink actions already queued still complete
    /// (their bytes were authenticated). Returns false if this state cannot resume.
    pub fn suspend_transport(&mut self) -> bool {
        let next = match self.state {
            ReceiverState::Receiving | ReceiverState::AwaitBatchEnd => self.state,
            ReceiverState::Reconnecting | ReceiverState::Binding | ReceiverState::AwaitHello
                if self.resume_to.is_some() =>
            {
                self.resume_to.unwrap_or(ReceiverState::Receiving)
            }
            _ => return false,
        };
        self.outbox.clear();
        self.paused_remote = false;
        self.resume_to = Some(next);
        self.state = ReceiverState::Reconnecting;
        true
    }

    /// Continues on a fresh, authenticated channel generation.
    pub fn resume_transport(&mut self, ch: Channel) -> Result<(), EngineError> {
        if self.state != ReceiverState::Reconnecting {
            return Err(EngineError::State);
        }
        self.ch = ch;
        self.outbox.clear();
        let b = self.ch.bind_record()?;
        self.outbox.push_back(b);
        self.state = ReceiverState::Binding;
        Ok(())
    }

    pub fn cancel(&mut self) {
        if self.state.is_terminal() {
            return;
        }
        let _ = self.send(&Control::Cancel {
            reason: Reason::UserCanceled,
        });
        if let Some(c) = self.cur.take() {
            self.actions.push_back(Action::Abort {
                file_id: c.credit.file_id,
            });
        }
        self.state = ReceiverState::Canceled;
    }
}
