//! Sender runtime: shares, invitation rotation over the broker, pairing,
//! per-recipient peer connections and fair, budgeted file reads.

use super::state::*;
use super::{defer, ice_urls, now_s, sample, schedule_render, wall_s, with, BROKER_URL};
use crate::engine::{Channel, SenderPeer, SenderState};
use crate::pairing::{InviteSecret, SenderPairing};
use peerzilla_browser::random::BrowserRandom;
use peerzilla_browser::rtc;
use peerzilla_browser::signal::Ws;
use peerzilla_browser::timer::{Interval, Timeout};
use peerzilla_core::invite::Route;
use peerzilla_core::limits::{
    retry_delay_ms, AUTH_WAITING_PER_SHARE, ICE_DEADLINE_S, MAX_FILES_PER_SHARE, MAX_RETRIES,
    MAX_SHARE_TOTAL_BYTES, PAKE_DEADLINE_S,
};
use peerzilla_core::model::{ShareId, View};
use peerzilla_core::state::SharePhase;
use peerzilla_crypto::manual::ManualOffer;
use peerzilla_crypto::secret::random;
use peerzilla_crypto::Role;
use peerzilla_protocol::control::{Control, Reason};
use peerzilla_protocol::frame::negotiate_frame;
use peerzilla_protocol::manifest::Manifest;
use peerzilla_protocol::signal::*;
use std::collections::HashMap;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

pub fn reason_key(r: Reason) -> Status {
    match r {
        Reason::UserCanceled | Reason::ShareEnded => Status::Canceled,
        Reason::SourceUnreadable => Status::Failed("err.source"),
        Reason::Integrity => Status::Failed("err.integrity"),
        Reason::Disk => Status::Failed("err.disk"),
        Reason::Busy => Status::Failed("err.busy"),
        Reason::Protocol | Reason::Limit => Status::Failed("err.protocol"),
    }
}

/// Validates and adds files to the draft selection.
pub fn add_draft_files(a: &mut App, files: Vec<web_sys::File>) {
    a.draft_error = None;
    a.draft.extend(files);
    if a.draft.len() > MAX_FILES_PER_SHARE {
        a.draft.truncate(MAX_FILES_PER_SHARE);
        a.draft_error = Some("err.tooMany".into());
    }
}

pub fn create_share(a: &mut App) {
    if a.draft.is_empty() {
        a.draft_error = Some("err.empty".into());
        return;
    }
    let live = a
        .shares
        .iter()
        .filter(|s| s.phase != SharePhase::Closed)
        .count();
    if live >= a.policy.active_shares {
        a.draft_error = Some("err.shareLimit".into());
        return;
    }
    let raw: Vec<(String, u64, String)> = a
        .draft
        .iter()
        .map(|f| (f.name(), f.size() as u64, f.type_()))
        .collect();
    let mut rng = BrowserRandom;
    let Ok(batch) = peerzilla_core::invite::RandomSource::array::<16>(&mut rng) else {
        return;
    };
    let manifest = match Manifest::build(batch, &raw) {
        Ok(m) => m,
        Err(_) => {
            a.draft_error = Some(
                if raw.iter().map(|r| r.1).sum::<u64>() > MAX_SHARE_TOTAL_BYTES {
                    "err.tooLarge"
                } else {
                    "err.tooMany"
                }
                .into(),
            );
            return;
        }
    };
    let Ok(id) = ShareId::random(&mut rng) else {
        return;
    };
    let no = a.next_share;
    a.next_share += 1;
    let label = if a.draft_label.trim().is_empty() {
        String::new()
    } else {
        a.draft_label.trim().to_owned()
    };
    a.shares.push(Share {
        no,
        id,
        label,
        files: std::mem::take(&mut a.draft),
        manifest,
        phase: if BROKER_URL.is_some() {
            SharePhase::Registering
        } else {
            SharePhase::Live
        },
        invites: Default::default(),
        gate: Default::default(),
        broker: None,
        broker_ready: false,
        pending_reg: None,
        recipients: Vec::new(),
        next_recipient: 1,
        attempts: HashMap::new(),
        manual: None,
        manual_busy: false,
        _renew: None,
    });
    a.draft_label.clear();
    if BROKER_URL.is_some() {
        connect_broker(a, no);
    }
    super::go(a, View::Share(no));
}

fn connect_broker(a: &mut App, no: u32) {
    let Some(url) = BROKER_URL else { return };
    let ws = Ws::connect(
        url,
        move || {
            defer(move |a| {
                if let Some(s) = a.share(no) {
                    if let Some(ws) = &s.broker {
                        ws.send(&ClientMsg::Hello { v: BROKER_VERSION }.to_json());
                    }
                    s.broker_ready = true;
                    s._renew = Some(Interval::new(
                        (LEASE_HEARTBEAT_S * 1000) as i32,
                        move || {
                            with(|a| {
                                if let Some(s) = a.share(no) {
                                    if let Some(ws) = &s.broker {
                                        ws.send(&ClientMsg::Renew {}.to_json());
                                    }
                                }
                            })
                        },
                    ));
                }
                rotate(a, no, 0);
                schedule_render();
            })
        },
        move |text| {
            if let Some(msg) = ServerMsg::parse(&text) {
                defer(move |a| on_broker(a, no, msg));
            }
        },
        move || {
            defer(move |a| {
                if let Some(s) = a.share(no) {
                    s.broker = None;
                    s.broker_ready = false;
                    s._renew = None;
                    s.pending_reg = None;
                    s.invites.revoke_all();
                    if !matches!(s.phase, SharePhase::Closed | SharePhase::JoinClosed) {
                        s.phase = SharePhase::Degraded;
                    }
                }
                schedule_render();
            })
        },
    );
    if let (Ok(ws), Some(s)) = (ws, a.share(no)) {
        s.broker = Some(ws);
    } else if let Some(s) = a.share(no) {
        s.phase = SharePhase::Degraded;
    }
}

fn broker_send(s: &Share, m: &ClientMsg) {
    if let Some(ws) = &s.broker {
        ws.send(&m.to_json());
    }
}

/// Issues and registers the next invitation (reserved before display).
fn rotate(a: &mut App, no: u32, retries: u32) {
    let Some(s) = a.share(no) else { return };
    if s.pending_reg.is_some()
        || !s.broker_ready
        || matches!(s.phase, SharePhase::Closed | SharePhase::JoinClosed)
    {
        return;
    }
    let mut rng = BrowserRandom;
    let Ok(inv) = s.invites.issue(&mut rng, sample(), |_| true) else {
        s.phase = SharePhase::Degraded;
        return;
    };
    let msg = ClientMsg::Register {
        share: b64(s.id.as_bytes()),
        epoch: inv.epoch,
        alias: inv.code.alias,
        qr: b64(&inv.qr_route),
        ttl_s: MAX_INVITE_TTL_S,
    };
    s.pending_reg = Some((inv.epoch, retries));
    broker_send(s, &msg);
}

fn on_broker(a: &mut App, no: u32, msg: ServerMsg) {
    match msg {
        ServerMsg::Welcome { .. } | ServerMsg::JoinPending { .. } => {}
        ServerMsg::Registered { epoch } => {
            if let Some(s) = a.share(no) {
                if s.pending_reg.is_some_and(|(e, _)| e == epoch) {
                    s.pending_reg = None;
                    if s.invites.mark_registered(epoch, sample())
                        && matches!(s.phase, SharePhase::Registering | SharePhase::Degraded)
                    {
                        s.phase = SharePhase::Live;
                    }
                }
            }
        }
        ServerMsg::RegisterFailed { epoch, reason } => {
            let mut retry = None;
            if let Some(s) = a.share(no) {
                if let Some((e, n)) = s.pending_reg.take() {
                    if e == epoch {
                        s.invites.discard(epoch);
                        if reason == FailReason::Collision && n < 10 {
                            retry = Some(n + 1);
                        } else if s.phase != SharePhase::JoinClosed {
                            s.phase = SharePhase::Degraded;
                        }
                    }
                }
            }
            if let Some(n) = retry {
                rotate(a, no, n);
            }
        }
        ServerMsg::Incoming {
            attempt,
            route,
            payload,
        } => incoming(a, no, &attempt, route, &payload),
        ServerMsg::Relay {
            attempt,
            kind,
            payload,
        } => relay(a, no, &attempt, kind, &payload),
        ServerMsg::Closed { attempt, .. } => {
            if let Some(att) = unb64_fixed::<16>(&attempt) {
                drop_attempt(a, no, att, false);
            }
        }
        ServerMsg::Error { .. } => {}
    }
    schedule_render();
}

fn close_attempt(s: &Share, attempt: &str) {
    broker_send(
        s,
        &ClientMsg::Close {
            attempt: attempt.to_owned(),
        },
    );
}

/// Ends an attempt; unresolved gate tokens count as failures. A recipient that
/// never reached its data channel fails honestly.
fn drop_attempt(a: &mut App, no: u32, att: [u8; 16], notify: bool) {
    let Some(s) = a.share(no) else { return };
    let Some(at) = s.attempts.remove(&att) else {
        return;
    };
    if let Some(tok) = at.token {
        s.gate.resolve(tok, false, sample());
    }
    if notify {
        close_attempt(s, &b64(&att));
    }
    if let Some(rno) = at.recipient {
        let mut lost = false;
        if let Some(r) = s.recipients.iter_mut().find(|r| r.no == rno) {
            r.attempt = None;
            if r.peer.is_none() && !r.status.terminal() {
                r.status = Status::Failed("err.direct");
                r.link = None;
            }
            lost = r.status == Status::Reconnecting;
        }
        if lost {
            give_up(a, no, rno);
        }
    }
}

fn incoming(a: &mut App, no: u32, attempt: &str, route: JoinRoute, payload: &str) {
    let cap = a.policy.active_receivers_per_share + AUTH_WAITING_PER_SHARE;
    let Some(s) = a.share(no) else { return };
    let (Some(att), Some(payload)) = (unb64_fixed::<16>(attempt), unb64(payload, 32)) else {
        close_attempt(s, attempt);
        return;
    };
    if s.phase == SharePhase::JoinClosed || s.active() >= cap || s.attempts.contains_key(&att) {
        close_attempt(s, attempt);
        return;
    }
    let route = match route {
        JoinRoute::Alias(x) => Route::Numeric(x),
        JoinRoute::Qr(q) => match unb64_fixed::<16>(&q) {
            Some(q) => Route::Qr(q),
            None => return close_attempt(s, attempt),
        },
    };
    let Some(inv) = s.invites.lookup(route, sample()) else {
        return close_attempt(s, attempt);
    };
    let (secret, inv_id) = match route {
        Route::Numeric(alias) => (
            InviteSecret::Numeric {
                alias,
                digits: inv.code.secret_digits(),
            },
            inv.numeric_invitation_id,
        ),
        Route::Qr(r) => (
            InviteSecret::Qr {
                route: r,
                secret: inv.qr_secret,
            },
            inv.qr_invitation_id,
        ),
    };
    let Ok(token) = s.gate.try_begin(sample(), false) else {
        return close_attempt(s, attempt);
    };
    match SenderPairing::on_join(&secret, inv_id, att, &payload) {
        Ok((pairing, p1)) => {
            let deadline = Timeout::new((PAKE_DEADLINE_S * 1000.0) as i32, move || {
                defer(move |a| {
                    let pending = a
                        .share(no)
                        .and_then(|s| s.attempts.get(&att))
                        .is_some_and(|at| at.token.is_some());
                    if pending {
                        drop_attempt(a, no, att, true);
                        schedule_render();
                    }
                })
            });
            s.attempts.insert(
                att,
                Attempt {
                    pairing: Some(pairing),
                    token: Some(token),
                    recipient: None,
                    _deadline: Some(deadline),
                },
            );
            broker_send(
                s,
                &ClientMsg::Relay {
                    attempt: attempt.to_owned(),
                    kind: RelayKind::Pake1,
                    payload: b64(&p1),
                },
            );
        }
        Err(_) => {
            s.gate.resolve(token, false, sample());
            close_attempt(s, attempt);
        }
    }
}

fn relay(a: &mut App, no: u32, attempt: &str, kind: RelayKind, payload: &str) {
    let Some(att) = unb64_fixed::<16>(attempt) else {
        return;
    };
    let Some(payload) = unb64(payload, 48 * 1024) else {
        return drop_attempt(a, no, att, true);
    };
    let Some(s) = a.share(no) else { return };
    let share_id = *s.id.as_bytes();
    let Some(at) = s.attempts.get_mut(&att) else {
        return;
    };
    let Some(pairing) = at.pairing.take() else {
        return;
    };
    match kind {
        RelayKind::Pake2 => match pairing.on_pake2(&payload, share_id) {
            Ok((p, confirm, bind)) => {
                at.pairing = Some(p);
                if let Some(tok) = at.token.take() {
                    s.gate.resolve(tok, true, sample());
                }
                at._deadline = None;
                broker_send(
                    s,
                    &ClientMsg::Relay {
                        attempt: attempt.to_owned(),
                        kind: RelayKind::Confirm,
                        payload: b64(&confirm),
                    },
                );
                broker_send(
                    s,
                    &ClientMsg::Relay {
                        attempt: attempt.to_owned(),
                        kind: RelayKind::Signal,
                        payload: b64(&bind),
                    },
                );
            }
            Err(_) => drop_attempt(a, no, att, true),
        },
        RelayKind::Signal => match pairing.on_signal(&payload) {
            Ok((p, msg)) => {
                let newly_bound = matches!(p, SenderPairing::Bound { .. })
                    && at.recipient.is_none()
                    && msg.is_none();
                at.pairing = Some(p);
                if newly_bound {
                    let rno = new_recipient(a, no, false);
                    if let Some(at) = a.share(no).and_then(|s| s.attempts.get_mut(&att)) {
                        at.recipient = rno;
                    }
                    if let Some(rno) = rno {
                        if let Some(r) = a.recipient(no, rno) {
                            r.attempt = Some(att);
                        }
                        start_offer(a, no, rno);
                    }
                } else if let Some(Control::SdpAnswer { sdp, nonce }) = msg {
                    on_auto_answer(a, no, att, sdp, nonce);
                }
            }
            Err(_) => drop_attempt(a, no, att, true),
        },
        _ => drop_attempt(a, no, att, true),
    }
}

/// Creates a recipient with its peer connection and the sender-created data channel.
fn new_recipient(a: &mut App, no: u32, manual: bool) -> Option<u32> {
    let key = a.peer_key();
    let low = a.policy.low_watermark;
    let s = a.share(no)?;
    let rno = s.next_recipient;
    s.next_recipient += 1;
    let link = new_link(low, no, rno, 1)?;
    s.recipients.push(Recipient {
        no: rno,
        key,
        status: Status::Connecting,
        link: Some(link),
        peer: None,
        data_keys: None,
        offer_sdp: String::new(),
        sender_nonce: [0; 32],
        manual,
        progress: Progress::default(),
        relay: None,
        slot: false,
        reading: false,
        attempt: None,
        generation: 1,
        retries: 0,
        _retry: None,
    });
    a.sched.add(key);
    Some(rno)
}

/// Peer connection plus sender-created data channel for one generation.
/// Events from a replaced generation are ignored.
fn new_link(low: u64, no: u32, rno: u32, generation: u32) -> Option<Link> {
    let pc = rtc::new_peer(&ice_urls()).ok()?;
    let ch = rtc::create_channel(&pc);
    ch.set_buffered_amount_low_threshold(low as u32);
    let mut link = Link {
        pc,
        ch: Some(ch.clone()),
        hooks: Vec::new(),
    };
    let on_open = Closure::<dyn FnMut()>::new(move || {
        defer(move |a| {
            if current(a, no, rno, generation) {
                channel_open(a, no, rno)
            }
        })
    });
    let on_msg =
        Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
            if let Some(bytes) = rtc::message_bytes(&ev) {
                defer(move |a| {
                    if current(a, no, rno, generation) {
                        on_record(a, no, rno, bytes)
                    }
                });
            }
        });
    let on_close = Closure::<dyn FnMut()>::new(move || {
        defer(move |a| {
            if current(a, no, rno, generation) {
                channel_closed(a, no, rno)
            }
        })
    });
    let on_low = Closure::<dyn FnMut()>::new(|| defer(pump_reads));
    // ICE failure before the first channel opened ends the recipient now; a
    // failed reconnect generation is left to the retry timer.
    let pc = link.pc.clone();
    let on_ice = Closure::<dyn FnMut()>::new(move || {
        if rtc::failed(&pc) {
            defer(move |a| {
                if current(a, no, rno, generation)
                    && a.recipient(no, rno).is_some_and(|r| r.peer.is_none())
                {
                    give_up(a, no, rno);
                    schedule_render();
                }
            });
        }
    });
    ch.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ch.set_onmessage(Some(on_msg.as_ref().unchecked_ref()));
    ch.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    ch.set_onbufferedamountlow(Some(on_low.as_ref().unchecked_ref()));
    link.pc
        .set_oniceconnectionstatechange(Some(on_ice.as_ref().unchecked_ref()));
    link.hooks.push(Box::new(on_open));
    link.hooks.push(Box::new(on_msg));
    link.hooks.push(Box::new(on_close));
    link.hooks.push(Box::new(on_low));
    link.hooks.push(Box::new(on_ice));
    Some(link)
}

fn current(a: &mut App, no: u32, rno: u32, generation: u32) -> bool {
    a.recipient(no, rno)
        .is_some_and(|r| r.generation == generation && r.link.is_some())
}

/// Renegotiates a fresh generation over the still-bound broker signaling.
fn reconnect(a: &mut App, no: u32, rno: u32) {
    let low = a.policy.low_watermark;
    let Some(r) = a.recipient(no, rno) else {
        return;
    };
    if r.status != Status::Reconnecting {
        return;
    }
    let generation = r.generation + 1;
    let Some(link) = new_link(low, no, rno, generation) else {
        return give_up(a, no, rno);
    };
    r.generation = generation;
    r.link = Some(link);
    r.data_keys = None;
    r._retry = Some(Timeout::new((ICE_DEADLINE_S * 1000.0) as i32, move || {
        defer(move |a| {
            if a.recipient(no, rno)
                .is_some_and(|r| r.generation == generation && r.status == Status::Reconnecting)
            {
                if let Some(r) = a.recipient(no, rno) {
                    r.link = None;
                }
                channel_closed(a, no, rno);
            }
        })
    }));
    start_offer(a, no, rno);
}

/// Reconnection is impossible or exhausted: the recipient fails honestly.
fn give_up(a: &mut App, no: u32, rno: u32) {
    let mut slot = false;
    if let Some(r) = a.recipient(no, rno) {
        if r.status.terminal() {
            return;
        }
        r.status = Status::Failed("err.direct");
        r.link = None;
        r._retry = None;
        slot = std::mem::take(&mut r.slot);
    }
    finish_recipient(a, no, rno, slot);
}

/// Gathers a complete offer, then sends it (automatic) or wraps it (manual).
fn start_offer(a: &mut App, no: u32, rno: u32) {
    let Some(pc) = a
        .recipient(no, rno)
        .and_then(|r| r.link.as_ref().map(|l| l.pc.clone()))
    else {
        return;
    };
    wasm_bindgen_futures::spawn_local(async move {
        let sdp = rtc::offer(&pc).await;
        with(|a| {
            let Ok(sdp) = sdp else {
                // Typically no usable network interface. Release the manual
                // offer slot too, or the share would show "Preparing offer…" forever.
                if a.recipient(no, rno).is_some_and(|r| r.manual) {
                    if let Some(s) = a.share(no) {
                        s.manual_busy = false;
                    }
                }
                give_up(a, no, rno);
                return;
            };
            let manual = a.recipient(no, rno).is_some_and(|r| r.manual);
            if manual {
                match ManualOffer::create(sdp.clone(), wall_s()) {
                    Ok(offer) => {
                        let text = offer.encode();
                        if let Some(r) = a.recipient(no, rno) {
                            r.offer_sdp = sdp;
                            r.sender_nonce = offer.nonce;
                        }
                        if let Some(s) = a.share(no) {
                            s.manual_busy = false;
                            s.manual = Some(ManualOfferState {
                                offer,
                                text,
                                recipient: rno,
                                answer_input: String::new(),
                                error: None,
                            });
                        }
                    }
                    Err(_) => {
                        if let Some(s) = a.share(no) {
                            s.manual_busy = false;
                        }
                    }
                }
            } else {
                let Ok(nonce) = random::<32>() else { return };
                let Some(r) = a.recipient(no, rno) else {
                    return;
                };
                r.offer_sdp = sdp.clone();
                r.sender_nonce = nonce;
                let Some(att) = r.attempt else { return };
                let Some(s) = a.share(no) else { return };
                let Some(Attempt {
                    pairing: Some(SenderPairing::Bound { sig, .. }),
                    ..
                }) = s.attempts.get_mut(&att)
                else {
                    return;
                };
                if let Ok(rec) = sig.seal(&Control::SdpOffer { sdp, nonce }) {
                    broker_send(
                        s,
                        &ClientMsg::Relay {
                            attempt: b64(&att),
                            kind: RelayKind::Signal,
                            payload: b64(&rec),
                        },
                    );
                }
            }
        });
        schedule_render();
    });
}

fn on_auto_answer(
    a: &mut App,
    no: u32,
    att: [u8; 16],
    answer_sdp: String,
    receiver_nonce: [u8; 32],
) {
    let Some(s) = a.share(no) else { return };
    let Some(rno) = s.attempts.get(&att).and_then(|x| x.recipient) else {
        return;
    };
    let dk = {
        let Some(r) = s.recipients.iter().find(|r| r.no == rno) else {
            return;
        };
        let Some(Attempt {
            pairing: Some(SenderPairing::Bound { keys, .. }),
            ..
        }) = s.attempts.get(&att)
        else {
            return;
        };
        keys.data(
            Role::Sender,
            r.generation,
            &r.sender_nonce,
            &receiver_nonce,
            &r.offer_sdp,
            &answer_sdp,
        )
    };
    if let Some(r) = s.recipients.iter_mut().find(|r| r.no == rno) {
        r.data_keys = Some(dk);
    }
    apply_answer(a, no, rno, answer_sdp);
}

fn apply_answer(a: &mut App, no: u32, rno: u32, sdp: String) {
    let Some(pc) = a
        .recipient(no, rno)
        .and_then(|r| r.link.as_ref().map(|l| l.pc.clone()))
    else {
        return;
    };
    wasm_bindgen_futures::spawn_local(async move {
        if rtc::apply_answer(&pc, &sdp).await.is_err() {
            with(|a| {
                if let Some(r) = a.recipient(no, rno) {
                    r.status = Status::Failed("err.direct");
                }
            });
            schedule_render();
        }
    });
}

/// Starts a manual offer for this share (single recipient).
pub fn manual_offer(a: &mut App, no: u32) {
    let Some(s) = a.share(no) else { return };
    if s.manual_busy || s.phase == SharePhase::Closed {
        return;
    }
    s.manual_busy = true;
    s.manual = None;
    if let Some(rno) = new_recipient(a, no, true) {
        start_offer(a, no, rno);
    }
}

/// Verifies the pasted answer, consumes the offer and applies the answer.
pub fn manual_connect(a: &mut App, no: u32) {
    let Some(s) = a.share(no) else { return };
    let Some(m) = s.manual.as_mut() else { return };
    match m.offer.verify_answer(&m.answer_input, wall_s()) {
        Ok((ans, keys)) => {
            let rno = m.recipient;
            let offer_nonce = m.offer.nonce;
            let offer_sdp = m.offer.sdp.clone();
            s.manual = None;
            if let Some(r) = s.recipients.iter_mut().find(|r| r.no == rno) {
                r.data_keys = Some(keys.data(
                    Role::Sender,
                    1,
                    &offer_nonce,
                    &ans.nonce,
                    &offer_sdp,
                    &ans.sdp,
                ));
            }
            apply_answer(a, no, rno, ans.sdp);
            // Without this the recipient would show "Connecting…" forever when
            // the two devices cannot reach each other.
            if let Some(r) = a.recipient(no, rno) {
                r._retry = Some(Timeout::new((ICE_DEADLINE_S * 1000.0) as i32, move || {
                    defer(move |a| {
                        if a.recipient(no, rno)
                            .is_some_and(|r| r.peer.is_none() && !r.status.terminal())
                        {
                            give_up(a, no, rno);
                            schedule_render();
                        }
                    })
                }));
            }
        }
        Err(_) => m.error = Some("err.manual"),
    }
}

/// The broker attempt stays open after the channel opens: its bound signaling
/// carries renegotiation if the channel drops (until the broker's timeout).
fn channel_open(a: &mut App, no: u32, rno: u32) {
    let Some(s) = a.share(no) else { return };
    let manifest = s.manifest.clone();
    {
        let Some(r) = s.recipients.iter_mut().find(|r| r.no == rno) else {
            return;
        };
        let (Some(link), Some(dk)) = (r.link.as_ref(), r.data_keys.take()) else {
            r.status = Status::Failed("err.protocol");
            return;
        };
        let Ok(frame) = negotiate_frame(rtc::max_message_size(&link.pc)) else {
            r.status = Status::Failed("err.protocol");
            return;
        };
        let ch = Channel::new(dk, frame);
        let ok = match r.peer.as_mut() {
            Some(p) => p.resume_transport(ch).is_ok(),
            None => SenderPeer::new(ch, manifest)
                .map(|p| r.peer = Some(p))
                .is_ok(),
        };
        if !ok {
            r.status = Status::Failed("err.protocol");
        }
        r._retry = None;
        let pc = link.pc.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let relay = rtc::uses_relay(&pc).await;
            with(|a| {
                if let Some(r) = a.recipient(no, rno) {
                    r.relay = relay;
                }
            });
        });
    }
    flush(a, no, rno);
    schedule_render();
}

fn channel_closed(a: &mut App, no: u32, rno: u32) {
    let bound = a
        .recipient(no, rno)
        .and_then(|r| r.attempt)
        .is_some_and(|att| a.share(no).is_some_and(|s| s.attempts.contains_key(&att)));
    if let Some(r) = a.recipient(no, rno) {
        let resumable = bound
            && !r.manual
            && !r.status.terminal()
            && r.retries < MAX_RETRIES
            && r.peer.as_mut().is_some_and(|p| p.suspend_transport());
        if resumable {
            let delay = retry_delay_ms(r.retries, js_sys::Math::random()).unwrap_or(1000);
            r.retries += 1;
            r.status = Status::Reconnecting;
            r.link = None;
            r.relay = None;
            r._retry = Some(Timeout::new(delay as i32, move || {
                defer(move |a| reconnect(a, no, rno))
            }));
            schedule_render();
            return;
        }
    }
    let mut free_slot = false;
    if let Some(r) = a.recipient(no, rno) {
        r._retry = None;
        if !r.status.terminal() {
            let unconfirmed = r
                .peer
                .as_ref()
                .is_some_and(|p| p.state() == SenderState::AwaitReceipt);
            r.status = Status::Failed(if unconfirmed {
                "err.unconfirmed"
            } else {
                "err.direct"
            });
        }
        r.link = None;
        free_slot = std::mem::take(&mut r.slot);
    }
    finish_recipient(a, no, rno, free_slot);
    schedule_render();
}

fn finish_recipient(a: &mut App, no: u32, rno: u32, free_slot: bool) {
    if free_slot {
        a.slots.release();
    }
    let att = a.recipient(no, rno).and_then(|r| {
        r._retry = None;
        r.attempt.take()
    });
    if let Some(key) = a.recipient(no, rno).map(|r| r.key) {
        a.sched.set_demand(key, None);
        a.sched.remove(key);
    }
    if let Some(att) = att {
        if let Some(s) = a.share(no) {
            if s.attempts.remove(&att).is_some() {
                close_attempt(s, &b64(&att));
            }
        }
    }
}

fn on_record(a: &mut App, no: u32, rno: u32, bytes: Vec<u8>) {
    let Some(r) = a.recipient(no, rno) else {
        return;
    };
    let Some(peer) = r.peer.as_mut() else { return };
    let _ = peer.handle(&bytes);
    flush(a, no, rno);
    update_status(a, no, rno);
    pump_reads(a);
    schedule_render();
}

/// Sends queued records; closes the channel after a terminal state is flushed.
fn flush(a: &mut App, no: u32, rno: u32) {
    let Some(r) = a.recipient(no, rno) else {
        return;
    };
    let (Some(peer), Some(link)) = (r.peer.as_mut(), r.link.as_ref()) else {
        return;
    };
    let Some(ch) = link.ch.as_ref() else { return };
    for rec in peer.take_outbox() {
        if rtc::send_bytes(ch, &rec).is_err() {
            break;
        }
    }
}

fn update_status(a: &mut App, no: u32, rno: u32) {
    let slots_free = a.slots.used() < a.slots.max();
    let mut acquire = false;
    let mut release = false;
    {
        let Some(r) = a.recipient(no, rno) else {
            return;
        };
        if r.status.terminal() {
            return;
        }
        let Some(p) = r.peer.as_ref() else { return };
        let st = p.state();
        if matches!(st, SenderState::Transferring | SenderState::AwaitReceipt)
            && r.status == Status::Reconnecting
        {
            r.retries = 0;
            r.progress = Progress::default();
        }
        r.status = match st {
            SenderState::Binding | SenderState::AwaitHelloAck if r.retries > 0 => {
                Status::Reconnecting
            }
            SenderState::Reconnecting | SenderState::AwaitResume => Status::Reconnecting,
            SenderState::Binding | SenderState::AwaitHelloAck => Status::Connecting,
            SenderState::AwaitDecision => Status::Reviewing,
            SenderState::Transferring => {
                if !r.slot && slots_free {
                    r.slot = true;
                    acquire = true;
                }
                let (done, total) = p.progress();
                if !r.slot {
                    Status::Waiting
                } else if p.is_paused() {
                    Status::Paused
                } else if done == total {
                    Status::Verifying
                } else {
                    Status::Transferring
                }
            }
            SenderState::AwaitReceipt => Status::Verifying,
            SenderState::Complete => Status::Complete,
            SenderState::Declined => Status::Declined,
            SenderState::Failed(reason) => reason_key(reason),
            SenderState::Canceled => Status::Canceled,
        };
        if r.status.terminal() && r.slot {
            r.slot = false;
            release = true;
        }
    }
    if acquire {
        a.slots.try_acquire();
    }
    let terminal = a.recipient(no, rno).is_some_and(|r| r.status.terminal());
    if terminal {
        finish_recipient(a, no, rno, release);
    }
}

/// Tab-wide fair read scheduler: DRR across recipients, bounded by the
/// aggregate buffer budget and each channel's high watermark.
pub fn pump_reads(a: &mut App) {
    let high = a.policy.high_watermark;
    loop {
        let mut demands = Vec::new();
        for s in &a.shares {
            for r in &s.recipients {
                let ready = r.slot && !r.reading;
                let buffered_ok = r
                    .link
                    .as_ref()
                    .and_then(|l| l.ch.as_ref())
                    .is_some_and(|ch| u64::from(ch.buffered_amount()) < high);
                let d = if ready && buffered_ok {
                    r.peer.as_ref().and_then(|p| p.peek_read()).map(|q| q.len)
                } else {
                    None
                };
                demands.push((r.key, d));
            }
        }
        for (k, d) in demands {
            a.sched.set_demand(k, d);
        }
        let Some(grant) = a.sched.grant() else { break };
        let mut job = None;
        'find: for s in a.shares.iter_mut() {
            for r in s.recipients.iter_mut() {
                if r.key == grant.peer {
                    if let Some(req) = r.peer.as_mut().and_then(|p| p.next_read()) {
                        if let Some(file) = s.files.get(req.file_id as usize) {
                            r.reading = true;
                            job = Some((s.no, r.no, req, file.clone()));
                        }
                    }
                    break 'find;
                }
            }
        }
        let Some((no, rno, req, file)) = job else {
            a.sched.release(grant.bytes);
            break;
        };
        let bytes = grant.bytes;
        wasm_bindgen_futures::spawn_local(async move {
            let data =
                peerzilla_browser::files::read_slice(&file, req.offset, req.offset + req.len).await;
            with(|a| {
                a.sched.release(bytes);
                if let Some(r) = a.recipient(no, rno) {
                    r.reading = false;
                    if let Some(p) = r.peer.as_mut() {
                        match data {
                            Ok(d) => {
                                let _ = p.on_read(req, d);
                            }
                            Err(_) => p.on_read_error(),
                        }
                    }
                }
                flush(a, no, rno);
                update_status(a, no, rno);
                pump_reads(a);
            });
        });
    }
}

pub fn pause(a: &mut App, no: u32, rno: u32, pause: bool) {
    if let Some(p) = a.recipient(no, rno).and_then(|r| r.peer.as_mut()) {
        let _ = if pause { p.pause() } else { p.resume() };
    }
    flush(a, no, rno);
    update_status(a, no, rno);
    pump_reads(a);
}

pub fn cancel(a: &mut App, no: u32, rno: u32) {
    if let Some(r) = a.recipient(no, rno) {
        match r.peer.as_mut() {
            Some(p) => p.cancel(Reason::UserCanceled),
            None => {
                r.status = Status::Canceled;
                r.link = None;
            }
        }
    }
    flush(a, no, rno);
    update_status(a, no, rno);
}

/// Stop invitations: revoke every route; authenticated active peers continue.
pub fn stop_join(a: &mut App, no: u32) {
    let Some(s) = a.share(no) else { return };
    broker_send(s, &ClientMsg::Revoke { epoch: None });
    s.invites.revoke_all();
    s.phase = SharePhase::JoinClosed;
    s.manual = None;
    let active: Vec<[u8; 16]> = s
        .recipients
        .iter()
        .filter(|r| r.peer.is_some())
        .filter_map(|r| r.attempt)
        .collect();
    let pending: Vec<[u8; 16]> = s
        .attempts
        .keys()
        .filter(|k| !active.contains(k))
        .copied()
        .collect();
    for att in pending {
        drop_attempt(a, no, att, true);
    }
    if let Some(s) = a.share(no) {
        for r in s.recipients.iter_mut() {
            if r.peer.is_none() && !r.status.terminal() {
                r.status = Status::Canceled;
                r.link = None;
            }
        }
    }
}

/// End share: revoke routes, cancel peers, drop File handles.
pub fn end_share(a: &mut App, no: u32) {
    let rnos: Vec<u32> = a
        .share(no)
        .map(|s| s.recipients.iter().map(|r| r.no).collect())
        .unwrap_or_default();
    for rno in rnos {
        if let Some(r) = a.recipient(no, rno) {
            if let Some(p) = r.peer.as_mut() {
                p.cancel(Reason::ShareEnded);
            }
        }
        flush(a, no, rno);
        let slot = a
            .recipient(no, rno)
            .is_some_and(|r| std::mem::take(&mut r.slot));
        finish_recipient(a, no, rno, slot);
    }
    if let Some(s) = a.share(no) {
        broker_send(s, &ClientMsg::Revoke { epoch: None });
    }
    a.shares.retain(|s| s.no != no);
    a.confirm_end = None;
    a.qr_dialog = a.qr_dialog.filter(|n| *n != no);
    if matches!(a.view, View::Share(n) if n == no) {
        super::go(a, View::Send);
    }
}

/// Visibility/pageshow revalidation (doc 03 dual-clock fail-closed policy).
pub fn revalidate(a: &mut App, uncertain: bool) {
    let nos: Vec<u32> = a.shares.iter().map(|s| s.no).collect();
    for no in nos {
        let mut rereg = false;
        if let Some(s) = a.share(no) {
            if s.invites.revalidate(sample(), uncertain) {
                broker_send(s, &ClientMsg::Revoke { epoch: None });
                s.invites.revoke_all();
                s.pending_reg = None;
                rereg = true;
            }
        }
        if rereg {
            rotate(a, no, 0);
        }
    }
}

/// 4 Hz: rotation, estimator sampling, status refresh.
pub fn tick(a: &mut App) {
    let now = now_s();
    let nos: Vec<u32> = a.shares.iter().map(|s| s.no).collect();
    for no in nos {
        let due = a.share(no).is_some_and(|s| {
            s.broker_ready && s.pending_reg.is_none() && s.invites.rotation_due(sample())
        });
        if due {
            rotate(a, no, 0);
        }
        let rnos: Vec<u32> = a
            .share(no)
            .map(|s| s.recipients.iter().map(|r| r.no).collect())
            .unwrap_or_default();
        for rno in rnos {
            update_status(a, no, rno);
            if let Some(r) = a.recipient(no, rno) {
                sample_progress(
                    &mut r.progress,
                    r.peer.as_ref().map(|p| (p.progress(), p.is_paused())),
                    now,
                );
            }
        }
    }
}

pub fn sample_progress(pr: &mut Progress, p: Option<((u64, u64), bool)>, now: f64) {
    let Some(((done, total), paused)) = p else {
        return;
    };
    if total == 0 || now - pr.last_sample < 0.5 {
        return;
    }
    pr.last_sample = now;
    pr.snap = Some(pr.eta.observe(now, done, total, paused));
}
