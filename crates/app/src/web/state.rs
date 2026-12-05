//! Root store. Lives for the document lifetime; navigation changes only `view`.
//! Never persisted: no storage APIs are used anywhere in the app.

use crate::engine::{ReceiverPeer, SenderPeer};
use crate::i18n::Locale;
use crate::pairing::{ReceiverPairing, SenderPairing};
use peerzilla_browser::signal::Ws;
use peerzilla_browser::sinks::{BlobSink, StreamSink};
use peerzilla_browser::timer::{Interval, Timeout};
use peerzilla_core::admission::{AttemptToken, ReceiverAdmission, SenderGate};
use peerzilla_core::eta::{Estimator, EtaSnapshot};
use peerzilla_core::invite::InviteSet;
use peerzilla_core::limits::Policy;
use peerzilla_core::model::{ShareId, View};
use peerzilla_core::scheduler::{PeerKey, Scheduler, Slots};
use peerzilla_core::state::SharePhase;
use peerzilla_crypto::manual::ManualOffer;
use peerzilla_crypto::DataKeys;
use peerzilla_protocol::manifest::Manifest;
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen::prelude::*;
use web_sys::{RtcDataChannel, RtcPeerConnection};

/// Coarse per-peer status shown in the UI (doc 07 TransferPhase plus waiting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Routing,
    Securing,
    Connecting,
    Waiting,
    Reviewing,
    Transferring,
    Reconnecting,
    Paused,
    Verifying,
    Complete,
    Declined,
    Failed(&'static str),
    Canceled,
}

impl Status {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Status::Complete | Status::Declined | Status::Failed(_) | Status::Canceled
        )
    }
}

/// Browser objects owned by one peer connection; closed and detached on drop.
pub struct Link {
    pub pc: RtcPeerConnection,
    pub ch: Option<RtcDataChannel>,
    pub hooks: Vec<Box<dyn std::any::Any>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(ch) = &self.ch {
            ch.set_onmessage(None);
            ch.set_onopen(None);
            ch.set_onclose(None);
            ch.set_onbufferedamountlow(None);
            ch.close();
        }
        self.pc.set_ondatachannel(None);
        self.pc.set_oniceconnectionstatechange(None);
        self.pc.close();
    }
}

pub struct Progress {
    pub eta: Estimator,
    pub snap: Option<EtaSnapshot>,
    pub last_sample: f64,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            eta: Estimator::default(),
            snap: None,
            last_sample: 0.0,
        }
    }
}

pub struct Recipient {
    pub no: u32,
    pub key: PeerKey,
    pub status: Status,
    pub link: Option<Link>,
    pub peer: Option<SenderPeer>,
    pub data_keys: Option<DataKeys>,
    pub offer_sdp: String,
    pub sender_nonce: [u8; 32],
    pub manual: bool,
    pub progress: Progress,
    pub relay: Option<bool>,
    pub slot: bool,
    pub reading: bool,
    pub attempt: Option<[u8; 16]>,
    /// Data-channel generation; each automatic reconnect increments it.
    pub generation: u32,
    pub retries: u32,
    pub _retry: Option<Timeout>,
}

pub struct Attempt {
    pub pairing: Option<SenderPairing>,
    pub token: Option<AttemptToken>,
    pub recipient: Option<u32>,
    pub _deadline: Option<Timeout>,
}

pub struct ManualOfferState {
    pub offer: ManualOffer,
    pub text: String,
    pub recipient: u32,
    pub answer_input: String,
    pub error: Option<&'static str>,
}

pub struct Share {
    pub no: u32,
    pub id: ShareId,
    pub label: String,
    pub files: Vec<web_sys::File>,
    pub manifest: Manifest,
    pub phase: SharePhase,
    pub invites: InviteSet,
    pub gate: SenderGate,
    pub broker: Option<Ws>,
    pub broker_ready: bool,
    pub pending_reg: Option<(u64, u32)>,
    pub recipients: Vec<Recipient>,
    pub next_recipient: u32,
    pub attempts: HashMap<[u8; 16], Attempt>,
    pub manual: Option<ManualOfferState>,
    pub manual_busy: bool,
    pub _renew: Option<Interval>,
}

impl Share {
    pub fn completed(&self) -> usize {
        self.recipients
            .iter()
            .filter(|r| r.status == Status::Complete)
            .count()
    }
    pub fn active(&self) -> usize {
        self.recipients
            .iter()
            .filter(|r| !r.status.terminal())
            .count()
    }
}

pub enum SinkState {
    None,
    /// Native save picker handle for a single file.
    File(JsValue),
    /// Directory handle for multiple files.
    Dir(JsValue),
    Blob,
}

pub enum OpenSink {
    Stream(std::rc::Rc<StreamSink>),
    Blob(BlobSink),
}

pub struct ReceivedFile {
    pub id: u32,
    pub name: String,
    pub size: u64,
    pub blob: Option<web_sys::Blob>,
    pub streamed: bool,
    pub download_requested: bool,
    pub discarded: bool,
}

pub struct Receive {
    pub no: u32,
    pub status: Status,
    pub manual: bool,
    pub ws: Option<Ws>,
    pub attempt: [u8; 16],
    pub pairing: Option<ReceiverPairing>,
    pub data_keys: Option<DataKeys>,
    pub link: Option<Link>,
    pub peer: Option<ReceiverPeer>,
    pub sink: SinkState,
    pub open: Option<(u32, OpenSink)>,
    pub actions: std::collections::VecDeque<crate::engine::Action>,
    pub files: Vec<ReceivedFile>,
    pub selection: Vec<u32>,
    pub reserved: u64,
    pub progress: Progress,
    pub relay: Option<bool>,
    pub busy: bool,
    pub accepting: bool,
    pub generation: u32,
    pub _deadline: Option<Timeout>,
    pub error_detail: Option<&'static str>,
}

/// Manual receiver flow before a Receive exists.
pub struct ManualAnswerState {
    pub offer_input: String,
    pub answer_text: Option<String>,
    pub error: Option<&'static str>,
    pub busy: bool,
    pub receive: Option<u32>,
}

pub struct QrInvite {
    pub route: [u8; 16],
    pub secret: [u8; 32],
}

pub struct Camera {
    pub stream: web_sys::MediaStream,
    pub _scan: Interval,
}

impl Drop for Camera {
    fn drop(&mut self) {
        for t in self.stream.get_tracks().iter() {
            if let Ok(t) = t.dyn_into::<web_sys::MediaStreamTrack>() {
                t.stop();
            }
        }
    }
}

pub struct App {
    pub locale: Locale,
    pub view: View,
    pub policy: Policy,
    pub shares: Vec<Share>,
    pub next_share: u32,
    pub draft: Vec<web_sys::File>,
    pub draft_label: String,
    pub draft_error: Option<String>,
    pub receives: Vec<Receive>,
    pub next_receive: u32,
    pub code_input: String,
    pub pending_qr: Option<QrInvite>,
    pub receive_error: Option<&'static str>,
    pub link_input: String,
    pub manual_recv: ManualAnswerState,
    pub manual_pick: Option<u32>,
    pub toast: Option<(String, Timeout)>,
    pub confirm_end: Option<u32>,
    pub qr_dialog: Option<u32>,
    pub sched: Scheduler,
    pub slots: Slots,
    pub blob_reserved: u64,
    pub blob_files: usize,
    pub admission: ReceiverAdmission,
    pub camera: Option<Camera>,
    pub wake_opt_in: bool,
    pub wake: Option<JsValue>,
    pub next_peer_key: u64,
    pub last_signature: String,
    pub render_scheduled: bool,
    pub _tick: Option<Interval>,
    pub _ack_tick: Option<Interval>,
}

impl App {
    pub fn new(locale: Locale, policy: Policy) -> Self {
        Self {
            locale,
            view: View::Home,
            policy,
            shares: Vec::new(),
            next_share: 1,
            draft: Vec::new(),
            draft_label: String::new(),
            draft_error: None,
            receives: Vec::new(),
            next_receive: 1,
            code_input: String::new(),
            pending_qr: None,
            receive_error: None,
            link_input: String::new(),
            manual_recv: ManualAnswerState {
                offer_input: String::new(),
                answer_text: None,
                error: None,
                busy: false,
                receive: None,
            },
            manual_pick: None,
            toast: None,
            confirm_end: None,
            qr_dialog: None,
            sched: Scheduler::new(policy.aggregate_budget),
            slots: Slots::new(policy.transfer_slots),
            blob_reserved: 0,
            blob_files: 0,
            admission: ReceiverAdmission::new(),
            camera: None,
            wake_opt_in: false,
            wake: None,
            next_peer_key: 1,
            last_signature: String::new(),
            render_scheduled: false,
            _tick: None,
            _ack_tick: None,
        }
    }

    pub fn share(&mut self, no: u32) -> Option<&mut Share> {
        self.shares.iter_mut().find(|s| s.no == no)
    }

    pub fn recipient(&mut self, share: u32, no: u32) -> Option<&mut Recipient> {
        self.share(share)?
            .recipients
            .iter_mut()
            .find(|r| r.no == no)
    }

    pub fn receive(&mut self, no: u32) -> Option<&mut Receive> {
        self.receives.iter_mut().find(|r| r.no == no)
    }

    pub fn peer_key(&mut self) -> PeerKey {
        let k = PeerKey(self.next_peer_key);
        self.next_peer_key += 1;
        k
    }
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

pub fn install(app: App) {
    APP.with(|a| *a.borrow_mut() = Some(app));
}

/// Synchronous access to the store. Never call across an `.await`.
pub fn with<R>(f: impl FnOnce(&mut App) -> R) -> R {
    APP.with(|a| f(a.borrow_mut().as_mut().expect("app installed")))
}

/// Like [`with`] but returns `None` if the store is already borrowed
/// (re-entrant browser callback); callers defer instead of panicking.
pub fn try_with<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok().and_then(|mut b| b.as_mut().map(f)))
}
