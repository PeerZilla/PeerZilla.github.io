//! Receiver runtime: code/QR/manual pairing, the receiving peer, sinks and saves.

use super::send::{reason_key, sample_progress};
use super::state::*;
use super::{defer, go, ice_urls, now_s, sample, schedule_render, wall_s, with, BROKER_URL};
use crate::engine::{Action, Channel, ReceiverPeer, ReceiverState};
use crate::pairing::{ReceiverPairing, ReceiverSecret};
use peerzilla_browser::rtc;
use peerzilla_browser::signal::Ws;
use peerzilla_browser::sinks::{self, BlobSink, StreamSink};
use peerzilla_browser::timer::Timeout;
use peerzilla_core::invite::InviteCode;
use peerzilla_core::limits::{ICE_DEADLINE_S, MAX_BLOB_FILES_PER_TAB, RECONNECT_DEADLINE_S};
use peerzilla_core::model::View;
use peerzilla_crypto::manual::ManualOffer;
use peerzilla_crypto::secret::random;
use peerzilla_crypto::Role;
use peerzilla_protocol::control::{Control, SinkKind};
use peerzilla_protocol::frame::negotiate_frame;
use peerzilla_protocol::signal::*;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

/// Overall pairing + ICE deadline for one attempt.
const CONNECT_DEADLINE_MS: i32 = 60_000;

/// Manual answerer: until the sender's offer expires (it refuses answers after
/// that), plus the ICE deadline for the connection the answer then starts.
fn manual_deadline_ms(offer: &ManualOffer) -> i32 {
    let left_s = offer.expires.saturating_sub(wall_s()) as f64;
    ((left_s + ICE_DEADLINE_S) * 1000.0).min(i32::MAX as f64) as i32
}

/// Parses `v1.<route>.<secret>` (base64url) from a `#join=` fragment.
pub fn parse_join(rest: &str) -> Option<QrInvite> {
    let mut it = rest.split('.');
    if it.next()? != "v1" {
        return None;
    }
    let route = unb64_fixed::<16>(it.next()?)?;
    let secret = unb64_fixed::<32>(it.next()?)?;
    it.next().is_none().then_some(QrInvite { route, secret })
}

/// Same-origin invitation link for a QR route.
pub fn join_link(route: &[u8; 16], secret: &[u8; 32]) -> String {
    let loc = peerzilla_browser::window().location();
    let base = format!(
        "{}{}",
        loc.origin().unwrap_or_default(),
        loc.pathname().unwrap_or_default()
    );
    format!("{base}#join=v1.{}.{}", b64(route), b64(secret))
}

/// Accepts a scanned or pasted link only if it targets this exact app origin and path.
pub fn accept_link(a: &mut App, text: &str) {
    let loc = peerzilla_browser::window().location();
    let base = format!(
        "{}{}",
        loc.origin().unwrap_or_default(),
        loc.pathname().unwrap_or_default()
    );
    let parsed = text
        .trim()
        .strip_prefix(base.as_str())
        .and_then(|r| r.strip_prefix("#join="))
        .and_then(parse_join);
    match parsed {
        Some(q) => {
            a.pending_qr = Some(q);
            a.receive_error = None;
        }
        None => a.receive_error = Some("err.qr"),
    }
}

/// The first connection of an attempt did not come up (deadline or ICE failure).
fn connect_failed(a: &mut App, no: u32) {
    if let Some(r) = a.receive(no) {
        if r.peer.is_none() && !r.status.terminal() {
            let bound = matches!(r.pairing, Some(ReceiverPairing::Bound { .. }));
            fail(
                r,
                if bound || r.manual {
                    "err.direct"
                } else {
                    "err.code"
                },
            );
            a.admission.finish();
        }
    }
    schedule_render();
}

fn connect_deadline(no: u32, ms: i32) -> Timeout {
    Timeout::new(ms, move || defer(move |a| connect_failed(a, no)))
}

fn new_receive(a: &mut App, manual: bool, attempt: [u8; 16]) -> u32 {
    let no = a.next_receive;
    a.next_receive += 1;
    let deadline = connect_deadline(no, CONNECT_DEADLINE_MS);
    a.receives.push(Receive {
        no,
        status: if manual {
            Status::Connecting
        } else {
            Status::Routing
        },
        manual,
        ws: None,
        attempt,
        pairing: None,
        data_keys: None,
        link: None,
        peer: None,
        sink: SinkState::None,
        open: None,
        actions: Default::default(),
        files: Vec::new(),
        selection: Vec::new(),
        reserved: 0,
        progress: Progress::default(),
        relay: None,
        busy: false,
        accepting: false,
        generation: 0,
        _deadline: Some(deadline),
        error_detail: None,
    });
    no
}

fn fail(r: &mut Receive, key: &'static str) {
    r.status = Status::Failed(key);
    r.ws = None;
    r.link = None;
    r._deadline = None;
}

/// Explicit start from a typed code or a pending QR invitation.
pub fn start_code(a: &mut App) {
    let Some(url) = BROKER_URL else { return };
    let secret = if let Some(q) = a.pending_qr.as_ref() {
        ReceiverSecret::Qr {
            route: q.route,
            secret: q.secret,
        }
    } else {
        match InviteCode::parse(&a.code_input) {
            Ok(c) => ReceiverSecret::Numeric {
                alias: c.alias,
                digits: c.secret_digits(),
            },
            Err(_) => {
                a.receive_error = Some("err.code");
                return;
            }
        }
    };
    if !a.admission.start(sample(), true, false) {
        a.receive_error = Some("err.rate");
        return;
    }
    let route = match &secret {
        ReceiverSecret::Numeric { alias, .. } => JoinRoute::Alias(*alias),
        ReceiverSecret::Qr { route, .. } => JoinRoute::Qr(b64(route)),
    };
    let Ok((pairing, attempt, payload)) = ReceiverPairing::start(secret) else {
        a.admission.finish();
        return;
    };
    a.receive_error = None;
    a.code_input.clear();
    a.pending_qr = None;
    let no = new_receive(a, false, attempt);
    let join = ClientMsg::Join {
        route,
        attempt: b64(&attempt),
        payload: b64(&payload),
    }
    .to_json();
    let ws = Ws::connect(
        url,
        move || {
            let join = join.clone();
            defer(move |a| {
                if let Some(ws) = a.receive(no).and_then(|r| r.ws.as_ref()) {
                    ws.send(&ClientMsg::Hello { v: BROKER_VERSION }.to_json());
                    ws.send(&join);
                }
            })
        },
        move |text| {
            if let Some(msg) = ServerMsg::parse(&text) {
                defer(move |a| on_broker(a, no, msg));
            }
        },
        move || {
            defer(move |a| {
                let mut finished = false;
                if let Some(r) = a.receive(no) {
                    r.ws = None;
                    if r.data_keys.is_none() && r.peer.is_none() && !r.status.terminal() {
                        fail(r, "err.broker");
                        finished = true;
                    }
                }
                if finished {
                    a.admission.finish();
                }
                schedule_render();
            })
        },
    );
    match ws {
        Ok(ws) => {
            if let Some(r) = a.receive(no) {
                r.pairing = Some(pairing);
                r.ws = Some(ws);
            }
        }
        Err(_) => {
            if let Some(r) = a.receive(no) {
                fail(r, "err.broker");
            }
            a.admission.finish();
        }
    }
    go(a, View::Transfer(no));
}

fn ws_send(r: &Receive, m: &ClientMsg) {
    if let Some(ws) = &r.ws {
        ws.send(&m.to_json());
    }
}

fn on_broker(a: &mut App, no: u32, msg: ServerMsg) {
    let mut failed = false;
    let mut offer = None;
    {
        let Some(r) = a.receive(no) else { return };
        let attempt = b64(&r.attempt);
        match msg {
            ServerMsg::JoinPending { .. } => r.status = Status::Securing,
            ServerMsg::Closed { .. } | ServerMsg::Error { .. }
                if r.data_keys.is_none() && r.peer.is_none() && !r.status.terminal() =>
            {
                fail(r, "err.code");
                failed = true;
            }
            ServerMsg::Relay {
                attempt: at,
                kind,
                payload,
            } if at == attempt => {
                let payload = unb64(&payload, 48 * 1024);
                let pairing = r.pairing.take();
                let step = match (kind, pairing, payload) {
                    (RelayKind::Pake1, Some(p), Some(pl)) => p.on_pake1(&pl).map(|(p, out)| {
                        ws_send(
                            r,
                            &ClientMsg::Relay {
                                attempt: attempt.clone(),
                                kind: RelayKind::Pake2,
                                payload: b64(&out),
                            },
                        );
                        (p, None)
                    }),
                    (RelayKind::Confirm, Some(p), Some(pl)) => p.on_confirm(&pl).map(|p| (p, None)),
                    (RelayKind::Signal, Some(p), Some(pl)) => {
                        p.on_signal(&pl).map(|(p, reply, msg)| {
                            if let Some(rec) = reply {
                                ws_send(
                                    r,
                                    &ClientMsg::Relay {
                                        attempt: attempt.clone(),
                                        kind: RelayKind::Signal,
                                        payload: b64(&rec),
                                    },
                                );
                            }
                            (p, msg)
                        })
                    }
                    _ => Err(crate::pairing::PairError::State),
                };
                match step {
                    Ok((p, msg)) => {
                        r.status = Status::Securing;
                        r.pairing = Some(p);
                        if let Some(Control::SdpOffer { sdp, nonce }) = msg {
                            offer = Some((sdp, nonce));
                        }
                    }
                    Err(_) => {
                        ws_send(r, &ClientMsg::Close { attempt });
                        fail(r, "err.code");
                        failed = true;
                    }
                }
            }
            _ => {}
        }
    }
    if failed {
        a.admission.finish();
    }
    if let Some((sdp, nonce)) = offer {
        answer_offer(a, no, sdp, nonce);
    }
    schedule_render();
}

/// Builds the answering peer connection and waits for the sender's channel.
fn new_link(no: u32) -> Option<Link> {
    let pc = rtc::new_peer(&ice_urls()).ok()?;
    let on_dc = Closure::<dyn FnMut(web_sys::RtcDataChannelEvent)>::new(
        move |ev: web_sys::RtcDataChannelEvent| {
            let ch = ev.channel();
            defer(move |a| attach_channel(a, no, ch));
        },
    );
    pc.set_ondatachannel(Some(on_dc.as_ref().unchecked_ref()));
    // A first connection whose ICE checks fail ends now instead of at the
    // deadline. Later generations are governed by the reconnect deadline.
    let pc2 = pc.clone();
    let on_ice = Closure::<dyn FnMut()>::new(move || {
        if rtc::failed(&pc2) {
            let pc3 = pc2.clone();
            defer(move |a| {
                let ours = a
                    .receive(no)
                    .and_then(|r| r.link.as_ref())
                    .is_some_and(|l| l.pc == pc3);
                if ours {
                    connect_failed(a, no);
                }
            });
        }
    });
    pc.set_oniceconnectionstatechange(Some(on_ice.as_ref().unchecked_ref()));
    Some(Link {
        pc,
        ch: None,
        hooks: vec![Box::new(on_dc), Box::new(on_ice)],
    })
}

fn attach_channel(a: &mut App, no: u32, ch: web_sys::RtcDataChannel) {
    let Some(r) = a.receive(no) else { return };
    let Some(link) = r.link.as_mut() else { return };
    // Exactly one channel with the protocol label; anything else is closed.
    if ch.label() != rtc::LABEL || link.ch.is_some() {
        ch.close();
        return;
    }
    ch.set_binary_type(web_sys::RtcDataChannelType::Arraybuffer);
    let on_open = Closure::<dyn FnMut()>::new(move || defer(move |a| channel_open(a, no)));
    let on_msg =
        Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
            if let Some(bytes) = rtc::message_bytes(&ev) {
                defer(move |a| on_record(a, no, bytes));
            }
        });
    let on_close = Closure::<dyn FnMut()>::new(move || defer(move |a| channel_closed(a, no)));
    ch.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ch.set_onmessage(Some(on_msg.as_ref().unchecked_ref()));
    ch.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    link.hooks.push(Box::new(on_open));
    link.hooks.push(Box::new(on_msg));
    link.hooks.push(Box::new(on_close));
    let open = ch.ready_state() == web_sys::RtcDataChannelState::Open;
    link.ch = Some(ch);
    if open {
        channel_open(a, no);
    }
}

fn answer_offer(a: &mut App, no: u32, offer_sdp: String, sender_nonce: [u8; 32]) {
    let Some(r) = a.receive(no) else { return };
    let Some(link) = new_link(no) else {
        return fail(r, "err.direct");
    };
    let pc = link.pc.clone();
    r.link = Some(link);
    r.generation += 1;
    let generation = r.generation;
    if r.peer.is_none() {
        r.status = Status::Connecting;
    }
    wasm_bindgen_futures::spawn_local(async move {
        let ans = rtc::answer(&pc, &offer_sdp).await;
        with(|a| {
            let mut finished = false;
            if let Some(r) = a.receive(no) {
                let nonce = random::<32>();
                match (ans, nonce, r.pairing.as_mut()) {
                    (Ok(answer_sdp), Ok(nonce), Some(ReceiverPairing::Bound { keys, sig, .. })) => {
                        r.data_keys = Some(keys.data(
                            Role::Receiver,
                            generation,
                            &sender_nonce,
                            &nonce,
                            &offer_sdp,
                            &answer_sdp,
                        ));
                        if let Ok(rec) = sig.seal(&Control::SdpAnswer {
                            sdp: answer_sdp,
                            nonce,
                        }) {
                            ws_send(
                                r,
                                &ClientMsg::Relay {
                                    attempt: b64(&r.attempt),
                                    kind: RelayKind::Signal,
                                    payload: b64(&rec),
                                },
                            );
                        }
                    }
                    _ => {
                        fail(r, "err.direct");
                        finished = true;
                    }
                }
            }
            if finished {
                a.admission.finish();
            }
        });
        schedule_render();
    });
}

/// Manual receiver: verifies the pasted offer and produces the answer to send back.
pub fn manual_answer(a: &mut App) {
    if a.manual_recv.busy {
        return;
    }
    let offer = match ManualOffer::parse(&a.manual_recv.offer_input, wall_s()) {
        Ok(o) => o,
        Err(_) => {
            a.manual_recv.error = Some("err.manual");
            return;
        }
    };
    let Ok(attempt) = random::<16>() else { return };
    a.manual_recv.error = None;
    a.manual_recv.busy = true;
    let no = new_receive(a, true, attempt);
    a.manual_recv.receive = Some(no);
    let Some(link) = new_link(no) else {
        if let Some(r) = a.receive(no) {
            fail(r, "err.direct");
        }
        a.manual_recv.busy = false;
        return;
    };
    let pc = link.pc.clone();
    if let Some(r) = a.receive(no) {
        r.link = Some(link);
        // The answer still has to travel back to the sender by hand, which can
        // take minutes. Wait as long as the sender's offer accepts an answer,
        // plus time for ICE, instead of the automatic-pairing deadline.
        r._deadline = Some(connect_deadline(no, manual_deadline_ms(&offer)));
    }
    wasm_bindgen_futures::spawn_local(async move {
        let sdp = rtc::answer(&pc, &offer.sdp).await;
        with(|a| {
            a.manual_recv.busy = false;
            let Ok(sdp) = sdp else {
                a.manual_recv.error = Some("err.direct");
                if let Some(r) = a.receive(no) {
                    fail(r, "err.direct");
                }
                return;
            };
            match offer.answer(sdp).ok() {
                Some((text, ans, keys)) => {
                    a.manual_recv.answer_text = Some(text);
                    a.manual_recv.offer_input.clear();
                    if let Some(r) = a.receive(no) {
                        r.data_keys = Some(keys.data(
                            Role::Receiver,
                            1,
                            &offer.nonce,
                            &ans.nonce,
                            &offer.sdp,
                            &ans.sdp,
                        ));
                    }
                }
                None => {
                    a.manual_recv.error = Some("err.manual");
                    if let Some(r) = a.receive(no) {
                        fail(r, "err.manual");
                    }
                }
            }
        });
        schedule_render();
    });
}

/// Manual receiver: abandons the current answer (waiting or failed) so a new
/// offer can be pasted. A connection that already opened is not touched.
pub fn manual_reset(a: &mut App) {
    if let Some(no) = a.manual_recv.receive.take() {
        if a.receive(no).is_some_and(|r| r.peer.is_none()) {
            cancel(a, no);
            close(a, no);
        }
    }
    a.manual_recv.answer_text = None;
    a.manual_recv.error = None;
    a.manual_recv.busy = false;
}

fn channel_open(a: &mut App, no: u32) {
    let (window, ack) = (a.policy.initial_window, a.policy.ack_bytes);
    let manual_no = a.manual_recv.receive;
    let mut finished = false;
    {
        let Some(r) = a.receive(no) else { return };
        let (Some(link), Some(dk)) = (r.link.as_ref(), r.data_keys.take()) else {
            if r.peer.is_none() {
                fail(r, "err.protocol");
            }
            return;
        };
        let pc = link.pc.clone();
        let Ok(frame) = negotiate_frame(rtc::max_message_size(&pc)) else {
            fail(r, "err.protocol");
            return;
        };
        let ch = Channel::new(dk, frame);
        let first = r.peer.is_none();
        let ok = match r.peer.as_mut() {
            Some(p) => p.resume_transport(ch).is_ok(),
            None => ReceiverPeer::new(ch, window, ack)
                .map(|p| r.peer = Some(p))
                .is_ok(),
        };
        if !ok {
            fail(r, "err.protocol");
            return;
        }
        r._deadline = None;
        if first {
            r.status = Status::Connecting;
            // The bound broker signaling stays open to carry renegotiation.
            finished = !r.manual;
        }
        wasm_bindgen_futures::spawn_local(async move {
            let relay = rtc::uses_relay(&pc).await;
            with(|a| {
                if let Some(r) = a.receive(no) {
                    r.relay = relay;
                }
            });
        });
    }
    if finished {
        a.admission.finish();
    }
    if manual_no == Some(no) {
        a.manual_recv.answer_text = None;
        a.manual_recv.receive = None;
    }
    flush(a, no);
    go(a, View::Transfer(no));
}

fn channel_closed(a: &mut App, no: u32) {
    if let Some(r) = a.receive(no) {
        let resumable = !r.manual
            && r.ws.is_some()
            && !r.status.terminal()
            && r.peer.as_mut().is_some_and(|p| p.suspend_transport());
        if resumable {
            r.status = Status::Reconnecting;
            r.link = None;
            r.relay = None;
            r._deadline = Some(Timeout::new(
                (RECONNECT_DEADLINE_S * 1000.0) as i32,
                move || {
                    defer(move |a| {
                        if let Some(r) = a.receive(no) {
                            if r.status == Status::Reconnecting {
                                r.ws = None;
                                channel_closed(a, no);
                            }
                        }
                    })
                },
            ));
            schedule_render();
            return;
        }
        if !r.status.terminal() {
            if let Some(p) = r.peer.as_mut() {
                p.cancel();
                for act in p.take_actions() {
                    if let Action::Abort { .. } = act {
                        abort_open(r);
                    }
                }
            }
            r.status = Status::Failed("err.direct");
        }
        r.link = None;
    }
    schedule_render();
}

fn on_record(a: &mut App, no: u32, bytes: Vec<u8>) {
    let Some(r) = a.receive(no) else { return };
    let Some(peer) = r.peer.as_mut() else { return };
    let _ = peer.handle(&bytes);
    after(a, no);
}

/// Common post-step: queue actions, run the sink pump, flush records, refresh status.
fn after(a: &mut App, no: u32) {
    if let Some(r) = a.receive(no) {
        if let Some(p) = r.peer.as_mut() {
            let acts = p.take_actions();
            r.actions.extend(acts);
        }
    }
    pump(a, no);
    flush(a, no);
    update_status(a, no);
    schedule_render();
}

fn flush(a: &mut App, no: u32) {
    let Some(r) = a.receive(no) else { return };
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

fn abort_open(r: &mut Receive) {
    match r.open.take() {
        Some((_, OpenSink::Stream(s))) => s.abort(),
        Some((_, OpenSink::Blob(mut b))) => b.abort(),
        None => {}
    }
}

/// Applies sink actions strictly in order; async sink steps hold `busy`.
fn pump(a: &mut App, no: u32) {
    loop {
        let Some(r) = a.receive(no) else { return };
        if r.busy {
            return;
        }
        let Some(act) = r.actions.pop_front() else {
            return;
        };
        match act {
            Action::Open { file_id } => {
                let name = r
                    .files
                    .iter()
                    .find(|f| f.id == file_id)
                    .map(|f| f.name.clone())
                    .unwrap_or_default();
                let target = match &r.sink {
                    SinkState::File(h) => Some((h.clone(), false)),
                    SinkState::Dir(d) => Some((d.clone(), true)),
                    SinkState::Blob | SinkState::None => None,
                };
                match target {
                    None => {
                        r.open = Some((file_id, OpenSink::Blob(BlobSink::new())));
                        if let Some(p) = r.peer.as_mut() {
                            let _ = p.sink_ready(file_id);
                        }
                    }
                    Some((handle, is_dir)) => {
                        r.busy = true;
                        wasm_bindgen_futures::spawn_local(async move {
                            let file = if is_dir {
                                sinks::create_in_directory(&handle, &name).await
                            } else {
                                Ok(handle)
                            };
                            let sink = match file {
                                Ok(f) => StreamSink::open(&f).await,
                                Err(e) => Err(e),
                            };
                            with(|a| {
                                if let Some(r) = a.receive(no) {
                                    r.busy = false;
                                    match sink {
                                        Ok(s) => {
                                            r.open = Some((file_id, OpenSink::Stream(Rc::new(s))));
                                            if let Some(p) = r.peer.as_mut() {
                                                let _ = p.sink_ready(file_id);
                                            }
                                        }
                                        Err(_) => {
                                            if let Some(p) = r.peer.as_mut() {
                                                p.write_failed();
                                            }
                                        }
                                    }
                                }
                                after(a, no);
                            });
                        });
                        return;
                    }
                }
            }
            Action::Write { file_id, bytes, .. } => {
                let len = bytes.len() as u64;
                match &r.open {
                    Some((id, OpenSink::Blob(b))) if *id == file_id => {
                        b.write(&bytes);
                        if let Some(p) = r.peer.as_mut() {
                            let _ = p.write_done(file_id, len);
                        }
                    }
                    Some((id, OpenSink::Stream(s))) if *id == file_id => {
                        let s = s.clone();
                        r.busy = true;
                        wasm_bindgen_futures::spawn_local(async move {
                            let res = s.write(&bytes).await;
                            with(|a| {
                                if let Some(r) = a.receive(no) {
                                    r.busy = false;
                                    if let Some(p) = r.peer.as_mut() {
                                        match res {
                                            Ok(()) => {
                                                let _ = p.write_done(file_id, len);
                                            }
                                            Err(_) => p.write_failed(),
                                        }
                                    }
                                }
                                after(a, no);
                            });
                        });
                        return;
                    }
                    _ => {}
                }
            }
            Action::Finalize { file_id } => match r.open.take() {
                Some((id, OpenSink::Blob(mut b))) if id == file_id => {
                    let blob = b.finish().ok();
                    let ok = blob.is_some();
                    if let Some(f) = r.files.iter_mut().find(|f| f.id == file_id) {
                        f.blob = blob;
                    }
                    if let Some(p) = r.peer.as_mut() {
                        let _ = p.finalized(file_id, ok);
                    }
                }
                Some((id, OpenSink::Stream(s))) if id == file_id => {
                    r.busy = true;
                    wasm_bindgen_futures::spawn_local(async move {
                        let ok = s.close().await.is_ok();
                        with(|a| {
                            if let Some(r) = a.receive(no) {
                                r.busy = false;
                                if let Some(f) = r.files.iter_mut().find(|f| f.id == file_id) {
                                    f.streamed = ok;
                                }
                                if let Some(p) = r.peer.as_mut() {
                                    let _ = p.finalized(file_id, ok);
                                }
                            }
                            after(a, no);
                        });
                    });
                    return;
                }
                other => r.open = other,
            },
            Action::Abort { file_id } => {
                if r.open.as_ref().is_some_and(|(id, _)| *id == file_id) {
                    abort_open(r);
                }
            }
        }
    }
}

fn update_status(a: &mut App, no: u32) {
    let Some(r) = a.receive(no) else { return };
    let Some(p) = r.peer.as_ref() else { return };
    let prev = r.status;
    if prev.terminal() {
        return;
    }
    r.status = match p.state() {
        ReceiverState::Reconnecting => Status::Reconnecting,
        ReceiverState::Binding | ReceiverState::AwaitHello | ReceiverState::AwaitManifest => {
            Status::Connecting
        }
        ReceiverState::Reviewing => Status::Reviewing,
        ReceiverState::Receiving => {
            let (done, total) = p.progress();
            if p.is_paused() {
                Status::Paused
            } else if done == total {
                Status::Verifying
            } else {
                Status::Transferring
            }
        }
        ReceiverState::AwaitBatchEnd => Status::Verifying,
        ReceiverState::Complete => Status::Complete,
        ReceiverState::Declined => Status::Declined,
        ReceiverState::Failed(reason) => reason_key(reason),
        ReceiverState::Canceled => Status::Canceled,
    };
    if r.status == Status::Reviewing && prev != Status::Reviewing {
        if let Some(m) = p.manifest() {
            r.selection = m.files.iter().map(|f| f.id).collect();
        }
    }
    if r.status.terminal() && !prev.terminal() {
        r.link = None;
        r._deadline = None;
        if r.ws.is_some() {
            ws_send(
                r,
                &ClientMsg::Close {
                    attempt: b64(&r.attempt),
                },
            );
            r.ws = None;
            r.pairing = None;
        }
    }
    if r.status == Status::Complete && prev != Status::Complete {
        go(a, View::Verified(no));
    }
}

/// Bytes currently selected for acceptance.
pub fn selected_bytes(r: &Receive) -> u64 {
    let Some(m) = r.peer.as_ref().and_then(|p| p.manifest()) else {
        return 0;
    };
    m.files
        .iter()
        .filter(|f| r.selection.contains(&f.id))
        .map(|f| f.size)
        .sum()
}

/// True if a streaming save destination is available for this selection.
pub fn can_stream(r: &Receive) -> bool {
    match r.selection.len() {
        0 => false,
        1 => sinks::supports_save_picker(),
        _ => sinks::supports_directory_picker(),
    }
}

/// Accept the selection. Must run synchronously inside the click gesture
/// because the native pickers require user activation.
pub fn accept(a: &mut App, no: u32) {
    let cap = a.policy.blob_cap;
    let (blob_reserved, blob_files) = (a.blob_reserved, a.blob_files);
    let Some(r) = a.receive(no) else { return };
    if r.accepting || r.selection.is_empty() || r.status != Status::Reviewing {
        return;
    }
    let Some(m) = r.peer.as_ref().and_then(|p| p.manifest()) else {
        return;
    };
    let chosen: Vec<_> = m
        .files
        .iter()
        .filter(|f| r.selection.contains(&f.id))
        .cloned()
        .collect();
    let total: u64 = chosen.iter().map(|f| f.size).sum();
    r.error_detail = None;
    if can_stream(r) {
        let picker = if chosen.len() == 1 {
            sinks::begin_save_picker(&chosen[0].name)
        } else {
            sinks::begin_directory_picker()
        };
        let Some(picker) = picker else { return };
        r.accepting = true;
        let single = chosen.len() == 1;
        wasm_bindgen_futures::spawn_local(async move {
            let handle = peerzilla_browser::await_promise(picker).await;
            with(|a| {
                if let Some(r) = a.receive(no) {
                    r.accepting = false;
                    // A dismissed picker leaves the review open.
                    if let Ok(h) = handle {
                        r.sink = if single {
                            SinkState::File(h)
                        } else {
                            SinkState::Dir(h)
                        };
                        begin(r, chosen, SinkKind::Stream);
                    }
                }
                after(a, no);
            });
        });
        return;
    }
    if total > cap.saturating_sub(blob_reserved)
        || blob_files + chosen.len() > MAX_BLOB_FILES_PER_TAB
    {
        r.error_detail = Some("err.browserLimit");
        return;
    }
    r.sink = SinkState::Blob;
    r.reserved = total;
    let n = chosen.len();
    begin(r, chosen, SinkKind::Blob);
    a.blob_reserved += total;
    a.blob_files += n;
    after(a, no);
}

fn begin(r: &mut Receive, chosen: Vec<peerzilla_protocol::manifest::FileEntry>, sink: SinkKind) {
    r.files = chosen
        .iter()
        .map(|f| ReceivedFile {
            id: f.id,
            name: f.name.clone(),
            size: f.size,
            blob: None,
            streamed: false,
            download_requested: false,
            discarded: false,
        })
        .collect();
    let ids = chosen.iter().map(|f| f.id).collect();
    if let Some(p) = r.peer.as_mut() {
        let _ = p.accept(ids, sink);
    }
}

pub fn decline(a: &mut App, no: u32) {
    if let Some(p) = a.receive(no).and_then(|r| r.peer.as_mut()) {
        let _ = p.reject();
    }
    after(a, no);
}

pub fn pause(a: &mut App, no: u32, pause: bool) {
    if let Some(p) = a.receive(no).and_then(|r| r.peer.as_mut()) {
        let _ = if pause { p.pause() } else { p.resume() };
    }
    after(a, no);
}

pub fn cancel(a: &mut App, no: u32) {
    let mut finished = false;
    if let Some(r) = a.receive(no) {
        match r.peer.as_mut() {
            Some(p) => p.cancel(),
            None => {
                if !r.status.terminal() {
                    if !r.manual {
                        ws_send(
                            r,
                            &ClientMsg::Close {
                                attempt: b64(&r.attempt),
                            },
                        );
                        finished = true;
                    }
                    r.status = Status::Canceled;
                    r.ws = None;
                    r.link = None;
                    r._deadline = None;
                }
            }
        }
    }
    if finished {
        a.admission.finish();
    }
    after(a, no);
}

/// Explicit user save of a verified Blob.
pub fn save(a: &mut App, no: u32, file_id: u32) {
    if let Some(f) = a
        .receive(no)
        .and_then(|r| r.files.iter_mut().find(|f| f.id == file_id))
    {
        if let Some(b) = &f.blob {
            if sinks::save_blob(b, &f.name).is_ok() {
                f.download_requested = true;
            }
        }
    }
}

/// Drops a retained Blob and returns its budget.
pub fn discard(a: &mut App, no: u32, file_id: u32) {
    let mut freed = 0;
    if let Some(r) = a.receive(no) {
        if let Some(f) = r.files.iter_mut().find(|f| f.id == file_id) {
            if !f.discarded && matches!(r.sink, SinkState::Blob) {
                f.blob = None;
                f.discarded = true;
                freed = f.size;
                r.reserved = r.reserved.saturating_sub(f.size);
            }
        }
    }
    if freed > 0 {
        a.blob_reserved = a.blob_reserved.saturating_sub(freed);
        a.blob_files = a.blob_files.saturating_sub(1);
    }
}

/// Removes a finished receive and releases all of its retained memory.
pub fn close(a: &mut App, no: u32) {
    if let Some(r) = a.receive(no) {
        if !r.status.terminal() {
            return;
        }
        let kept = if matches!(r.sink, SinkState::Blob) {
            r.files.iter().filter(|f| !f.discarded).count()
        } else {
            0
        };
        let reserved = r.reserved;
        a.blob_reserved = a.blob_reserved.saturating_sub(reserved);
        a.blob_files = a.blob_files.saturating_sub(kept);
    }
    a.receives.retain(|r| r.no != no);
}

pub fn tick(a: &mut App) {
    let now = now_s();
    for r in a.receives.iter_mut() {
        sample_progress(
            &mut r.progress,
            r.peer.as_ref().map(|p| (p.progress(), p.is_paused())),
            now,
        );
    }
}

/// Time-based ACK cadence for every receiving peer.
pub fn ack_tick() {
    let _ = super::state::try_with(|a| {
        let nos: Vec<u32> = a
            .receives
            .iter()
            .filter(|r| r.peer.is_some())
            .map(|r| r.no)
            .collect();
        for no in nos {
            if let Some(p) = a.receive(no).and_then(|r| r.peer.as_mut()) {
                let _ = p.tick();
            }
            flush(a, no);
        }
    });
}
