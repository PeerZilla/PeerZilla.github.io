//! Views. Structural renders happen only when `signature` changes; live
//! numbers (codes, countdowns, progress) are patched by id in `update_live`.

use super::dom::*;
use super::state::*;
use super::{copy_text, go, recv, schedule_render, send, with, BROKER_URL, VERSION};
use crate::i18n::{fmt_bytes, fmt_duration, t, tf};
use peerzilla_browser::timer::Interval;
use peerzilla_browser::{document, qr};
use peerzilla_core::eta::EtaState;
use peerzilla_core::invite::{EPOCH_SECONDS, MAX_CODE_INPUT_CHARS};
use peerzilla_core::limits::{MAX_FILES_PER_SHARE, MAX_SHARE_TOTAL_BYTES};
use peerzilla_core::model::View;
use peerzilla_core::state::SharePhase;
use std::fmt::Write as _;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::Event;

/// Click handler that mutates the store, then re-renders.
fn act(f: impl Fn(&mut App) + 'static) -> impl FnMut(Event) + 'static {
    move |_| {
        with(&f);
        schedule_render();
    }
}

fn nav(v: View) -> impl FnMut(Event) + 'static {
    act(move |a| go(a, v.clone()))
}

pub fn view_exists(a: &App, v: &View) -> bool {
    match v {
        View::Share(n) => a.shares.iter().any(|s| s.no == *n),
        View::Transfer(n) | View::Verified(n) => a.receives.iter().any(|r| r.no == *n),
        _ => true,
    }
}

fn status_key(s: Status) -> &'static str {
    match s {
        Status::Routing => "pair.route",
        Status::Securing => "pair.secure",
        Status::Connecting => "pair.ice",
        Status::Waiting => "transfer.waiting",
        Status::Reviewing => "transfer.reviewing",
        Status::Transferring => "transfer.title",
        Status::Reconnecting => "transfer.reconnect",
        Status::Paused => "transfer.paused",
        Status::Verifying => "transfer.verify",
        Status::Complete => "transfer.complete",
        Status::Declined => "transfer.declined",
        Status::Failed(k) => k,
        Status::Canceled => "transfer.canceled",
    }
}

/// Everything whose change needs a structural re-render. Typed input values
/// are deliberately excluded so typing and IME composition are never disturbed.
pub fn signature(a: &App) -> String {
    let mut s = format!(
        "{:?}|{:?}|d{}{:?}|e{:?}|q{}|c{}|t{}|ce{:?}|qd{:?}|w{}|m{:?}{:?}{}{:?}|mp{:?}",
        a.view,
        a.locale,
        a.draft.len(),
        a.draft_error,
        a.receive_error,
        a.pending_qr.is_some(),
        a.camera.is_some(),
        a.toast.is_some(),
        a.confirm_end,
        a.qr_dialog,
        a.wake_opt_in,
        a.manual_recv.answer_text.is_some(),
        a.manual_recv.error,
        a.manual_recv.busy,
        a.manual_recv.receive,
        a.manual_pick,
    );
    for sh in &a.shares {
        let _ = write!(
            s,
            "|S{}{:?}{}{}{:?}{}",
            sh.no,
            sh.phase,
            sh.invites.current().is_some(),
            sh.manual.is_some(),
            sh.manual.as_ref().map(|m| m.error),
            sh.manual_busy
        );
        for r in &sh.recipients {
            let _ = write!(s, "/{}{:?}{:?}", r.no, r.status, r.relay);
        }
    }
    for r in &a.receives {
        let _ = write!(
            s,
            "|R{}{:?}{:?}{:?}{}{:?}",
            r.no, r.status, r.selection, r.error_detail, r.accepting, r.relay
        );
        for f in &r.files {
            let _ = write!(
                s,
                "/{}{}{}{}",
                f.id,
                f.blob.is_some(),
                f.download_requested,
                f.discarded
            );
        }
    }
    s
}

pub fn render(a: &mut App) -> El {
    let l = a.locale;
    let header = el("header").class("top").children([
        el("a")
            .class("brand")
            .attr("href", "#/")
            .text(&t(l, "app.name")),
        el("nav").class("top-actions").children([
            el("a")
                .class("link")
                .attr("href", "#/help")
                .text(&t(l, "action.help")),
            button(
                "link",
                &t(l, "lang.switch"),
                act(|a| {
                    a.locale = a.locale.other();
                    if let Some(h) = document().document_element() {
                        let _ = h.set_attribute("lang", a.locale.tag());
                    }
                }),
            )
            .attr("lang", l.other().tag()),
        ]),
    ]);
    let body = match a.view.clone() {
        View::Home => home(a),
        View::Send => send_list(a),
        View::NewShare => new_share(a),
        View::Share(n) => share(a, n),
        View::Receive => receive(a),
        View::ManualConnection => manual(a),
        View::Transfer(n) | View::Verified(n) => transfer(a, n),
        View::Help => help(a),
    };
    let mut root = div("shell")
        .child(header)
        .child(el("main").id("main").child(body));
    if let Some(n) = a.confirm_end {
        root = root.child(
            div("overlay").child(
                el("div")
                    .class("dialog")
                    .attr("role", "alertdialog")
                    .attr("aria-modal", "true")
                    .children([
                        text("p", "", &t(l, "confirm.end")),
                        div("row").children([
                            button(
                                "btn danger",
                                &t(l, "confirm.yes"),
                                act(move |a| send::end_share(a, n)),
                            )
                            .id("confirm-yes"),
                            button("btn", &t(l, "action.cancel"), act(|a| a.confirm_end = None)),
                        ]),
                    ]),
            ),
        );
    }
    if let Some(n) = a.qr_dialog {
        root = root.child(qr_dialog(a, n));
    }
    if let Some((msg, _)) = &a.toast {
        root = root.child(text("div", "toast", msg).attr("role", "status"));
    }
    root
}

fn home(a: &App) -> El {
    let l = a.locale;
    let live = a
        .shares
        .iter()
        .filter(|s| s.phase != SharePhase::Closed)
        .count();
    div("stack center")
        .children([
            text("h1", "", &t(l, "home.title")),
            text("p", "muted", &t(l, "home.subtitle")),
            div("choices").children([
                button(
                    "btn primary big",
                    &t(l, "action.send"),
                    nav(if a.shares.is_empty() {
                        View::NewShare
                    } else {
                        View::Send
                    }),
                ),
                button(
                    "btn primary big",
                    &t(l, "action.receive"),
                    nav(View::Receive),
                ),
            ]),
        ])
        .child_if(live > 0, || {
            el("a").class("link").attr("href", "#/send").text(&tf(
                l,
                "home.liveShares",
                &[("count", live.into())],
            ))
        })
}

fn send_list(a: &App) -> El {
    let l = a.locale;
    let items = a.shares.iter().map(|s| {
        el("li").child(
            el("a")
                .class("card link-card")
                .attr("href", &View::Share(s.no).to_hash())
                .children([
                    text("strong", "", &share_title(l, s)),
                    text(
                        "span",
                        "muted",
                        &format!(
                            "{} · {}",
                            files_summary(l, s.manifest.files.len(), s.manifest.total()),
                            t(l, phase_key(s.phase))
                        ),
                    ),
                ]),
        )
    });
    div("stack").children([
        text("h1", "", &t(l, "send.title")),
        el("ul").class("list").children(items),
        button("btn primary", &t(l, "share.new"), nav(View::NewShare)),
    ])
}

fn share_title(l: crate::i18n::Locale, s: &Share) -> String {
    if s.label.is_empty() {
        tf(l, "share.label", &[("number", s.no.into())])
    } else {
        s.label.clone()
    }
}

fn files_summary(l: crate::i18n::Locale, n: usize, size: u64) -> String {
    tf(
        l,
        "choose.summary",
        &[("count", n.into()), ("size", fmt_bytes(size).into())],
    )
}

fn phase_key(p: SharePhase) -> &'static str {
    match p {
        SharePhase::Live => "share.live",
        SharePhase::Registering => "share.registering",
        SharePhase::Degraded => "share.degraded",
        SharePhase::JoinClosed | SharePhase::Closed => "share.joinClosed",
        _ => "share.registering",
    }
}

fn new_share(a: &App) -> El {
    let l = a.locale;
    let picker = el("input")
        .id("file-input")
        .class("visually-hidden")
        .attr("type", "file")
        .attr("multiple", "")
        .on("change", |ev: Event| {
            let files = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                .map(|i| {
                    // FileList is live: copy it out before clearing the input.
                    let files = i
                        .files()
                        .map(|f| peerzilla_browser::files::list(&f))
                        .unwrap_or_default();
                    i.set_value("");
                    files
                })
                .unwrap_or_default();
            with(|a| send::add_draft_files(a, files));
            schedule_render();
        });
    let drop = el("label")
        .class("dropzone")
        .attr("for", "file-input")
        .children([
            text("span", "", &t(l, "choose.drop")),
            text(
                "span",
                "btn",
                &t(
                    l,
                    if a.draft.is_empty() {
                        "choose.browse"
                    } else {
                        "choose.add"
                    },
                ),
            ),
        ])
        .on("dragover", |ev: Event| ev.prevent_default())
        .on("drop", |ev: Event| {
            ev.prevent_default();
            let files = ev
                .dyn_ref::<web_sys::DragEvent>()
                .and_then(|d| d.data_transfer())
                .and_then(|d| d.files())
                .map(|f| peerzilla_browser::files::list(&f))
                .unwrap_or_default();
            with(|a| send::add_draft_files(a, files));
            schedule_render();
        });
    let total: u64 = a.draft.iter().map(|f| f.size() as u64).sum();
    let rows = a.draft.iter().enumerate().map(|(i, f)| {
        el("li").class("file-row").children([
            text("span", "name", &f.name()),
            text("span", "muted", &fmt_bytes(f.size() as u64)),
            button(
                "btn small",
                &t(l, "action.remove"),
                act(move |a| {
                    if i < a.draft.len() {
                        a.draft.remove(i);
                    }
                    a.draft_error = None;
                }),
            ),
        ])
    });
    let err = a.draft_error.as_deref().map(|k| match k {
        "err.tooMany" => tf(l, k, &[("max", MAX_FILES_PER_SHARE.into())]),
        "err.tooLarge" => tf(l, k, &[("max", fmt_bytes(MAX_SHARE_TOTAL_BYTES).into())]),
        _ => t(l, k),
    });
    div("stack")
        .children([text("h1", "", &t(l, "choose.title")), picker, drop])
        .child_if(!a.draft.is_empty(), || {
            text("p", "muted", &files_summary(l, a.draft.len(), total))
        })
        .child(el("ul").class("list").children(rows))
        .child(
            el("label").class("field").children([
                text("span", "", &t(l, "choose.label")),
                el("input")
                    .id("share-label")
                    .attr("type", "text")
                    .attr("maxlength", "60")
                    .attr("autocomplete", "off")
                    .attr("value", &a.draft_label)
                    .on("input", |ev: Event| {
                        let v = input_value(&ev);
                        with(|a| a.draft_label = v);
                    }),
            ]),
        )
        .child_if(err.is_some(), || {
            text("p", "error", err.as_deref().unwrap_or_default()).attr("role", "alert")
        })
        .child(
            div("row").children([
                button("btn", &t(l, "action.back"), nav(View::Home)),
                button(
                    "btn primary",
                    &t(l, "choose.create"),
                    act(send::create_share),
                )
                .attr_if(a.draft.is_empty(), "disabled", ""),
            ]),
        )
}

fn share(a: &App, no: u32) -> El {
    let l = a.locale;
    let Some(s) = a.shares.iter().find(|s| s.no == no) else {
        return text("p", "", "");
    };
    let mut page = div("stack").children([
        text("h1", "", &share_title(l, s)),
        text(
            "p",
            "muted",
            &files_summary(l, s.manifest.files.len(), s.manifest.total()),
        ),
        text("p", "status", &t(l, phase_key(s.phase))).attr("role", "status"),
    ]);
    if BROKER_URL.is_none() {
        page = page.child(text("p", "note", &t(l, "share.noBroker")));
    }
    if let Some(inv) = s
        .invites
        .current()
        .filter(|_| s.phase != SharePhase::JoinClosed)
    {
        page = page.child(
            div("card code-card").children([
                text("span", "muted", &t(l, "share.code")),
                text("output", "code", &inv.code.grouped())
                    .id(&format!("code-{no}"))
                    .attr("aria-live", "polite"),
                text("span", "muted", "").id(&format!("cd-{no}")),
                text("p", "muted small", &t(l, "share.overlap")),
                div("row").children([
                    button(
                        "btn",
                        &t(l, "share.copy"),
                        act(move |a| {
                            if let Some(c) = a
                                .share(no)
                                .and_then(|s| s.invites.current().map(|i| i.code.digits()))
                            {
                                copy_text(c);
                            }
                        }),
                    ),
                    button(
                        "btn",
                        &t(l, "share.qr"),
                        act(move |a| a.qr_dialog = Some(no)),
                    ),
                ]),
                text("p", "warn small", &t(l, "share.linkWarning")),
            ]),
        );
    }
    if s.phase != SharePhase::JoinClosed {
        page = page.child(manual_offer_block(a, s));
    }
    page = page.child(text("p", "muted small", &t(l, "share.keepOpen")));
    page = page.child(text("h2", "", &t(l, "share.recipients")));
    if s.recipients.is_empty() {
        page = page.child(text("p", "muted", &t(l, "share.noRecipients")));
    } else {
        page = page.child(text(
            "p",
            "muted",
            &tf(l, "share.completed", &[("count", s.completed().into())]),
        ));
    }
    let rows = s.recipients.iter().rev().map(|r| recipient_row(a, no, r));
    page = page.child(el("ul").class("list").children(rows));
    page = page.child(text("h2", "", &t(l, "share.files")));
    page = page.child(
        el("ul")
            .class("list")
            .children(s.manifest.files.iter().map(|f| {
                el("li").class("file-row").children([
                    text("span", "name", &f.name),
                    text("span", "muted", &fmt_bytes(f.size)),
                ])
            })),
    );
    page = page.child(wake_toggle(a));
    let mut actions = div("row");
    if s.phase != SharePhase::JoinClosed {
        actions = actions.child(button(
            "btn",
            &t(l, "share.stopJoin"),
            act(move |a| send::stop_join(a, no)),
        ));
    }
    actions = actions.child(button(
        "btn danger",
        &t(l, "share.stop"),
        act(move |a| a.confirm_end = Some(no)),
    ));
    page.child(actions)
}

fn manual_offer_block(a: &App, s: &Share) -> El {
    let l = a.locale;
    let no = s.no;
    let mut b = div("card").child(text("h2", "", &t(l, "pair.manual")));
    match &s.manual {
        None if s.manual_busy => b = b.child(text("p", "muted", &t(l, "manual.creating"))),
        None => {
            b = b.children([
                text("p", "muted small", &t(l, "manual.limited")),
                button(
                    "btn",
                    &t(l, "share.manual"),
                    act(move |a| send::manual_offer(a, no)),
                ),
            ])
        }
        Some(m) => {
            let offer = m.text.clone();
            b = b.children([
                text("p", "muted small", &t(l, "manual.intro")),
                text("h3", "", &t(l, "manual.senderStep1")),
                el("textarea")
                    .class("blob")
                    .attr("readonly", "")
                    .attr("rows", "4")
                    .id(&format!("offer-{no}"))
                    .text(&m.text),
                button("btn", &t(l, "action.copy"), move |_| {
                    copy_text(offer.clone())
                }),
                text("h3", "", &t(l, "manual.senderStep2")),
                el("textarea")
                    .class("blob")
                    .attr("rows", "4")
                    .attr("spellcheck", "false")
                    .attr("autocomplete", "off")
                    .id(&format!("answer-in-{no}"))
                    .text(&m.answer_input)
                    .on("input", move |ev: Event| {
                        let v = input_value(&ev);
                        with(|a| {
                            if let Some(m) = a.share(no).and_then(|s| s.manual.as_mut()) {
                                m.answer_input = v;
                                m.error = None;
                            }
                        });
                    }),
            ]);
            if let Some(e) = m.error {
                b = b.child(text("p", "error", &t(l, e)).attr("role", "alert"));
            }
            b = b.children([
                button(
                    "btn primary",
                    &t(l, "manual.connect"),
                    act(move |a| send::manual_connect(a, no)),
                ),
                text("p", "muted small", &t(l, "manual.single")),
            ]);
        }
    }
    b
}

fn recipient_row(a: &App, no: u32, r: &Recipient) -> El {
    let l = a.locale;
    let rno = r.no;
    let id = format!("s{no}-{rno}");
    let mut row = el("li")
        .class("card")
        .children([div("row spread").children([
            text(
                "strong",
                "",
                &tf(l, "transfer.recipient", &[("number", rno.into())]),
            ),
            text("span", "status", &t(l, status_key(r.status))),
        ])]);
    if let Some(relay) = r.relay {
        row = row.child(text(
            "span",
            "muted small",
            &t(l, if relay { "route.relay" } else { "route.direct" }),
        ));
    }
    if matches!(
        r.status,
        Status::Transferring | Status::Paused | Status::Verifying | Status::Waiting
    ) {
        row = row.child(progress_block(&id));
        let paused = r.status == Status::Paused;
        row = row.child(div("row").children([
            button(
                "btn small",
                &t(
                    l,
                    if paused {
                        "transfer.resume"
                    } else {
                        "transfer.pause"
                    },
                ),
                act(move |a| send::pause(a, no, rno, !paused)),
            ),
            button(
                "btn small danger",
                &t(l, "transfer.cancel"),
                act(move |a| send::cancel(a, no, rno)),
            ),
        ]));
    } else if !r.status.terminal() {
        row = row.child(button(
            "btn small",
            &t(l, "action.cancel"),
            act(move |a| send::cancel(a, no, rno)),
        ));
    }
    row
}

fn progress_block(id: &str) -> El {
    div("progress-block").children([
        el("div")
            .class("bar")
            .attr("role", "progressbar")
            .attr("aria-valuemin", "0")
            .attr("aria-valuemax", "100")
            .id(&format!("bar-{id}"))
            .child(div("fill").id(&format!("fill-{id}"))),
        text("p", "muted small", "")
            .id(&format!("prog-{id}"))
            .attr("aria-live", "off"),
        text("p", "muted small", "").id(&format!("eta-{id}")),
    ])
}

fn wake_toggle(a: &App) -> El {
    if !peerzilla_browser::visibility::wake_lock_supported() {
        return text("span", "", "");
    }
    el("label").class("check").children([
        el("input")
            .attr("type", "checkbox")
            .attr_if(a.wake_opt_in, "checked", "")
            .on("change", act(|a| a.wake_opt_in = !a.wake_opt_in)),
        text("span", "", &t(a.locale, "transfer.wakeLock")),
    ])
}

fn qr_dialog(a: &App, no: u32) -> El {
    let l = a.locale;
    let link = a
        .shares
        .iter()
        .find(|s| s.no == no)
        .and_then(|s| s.invites.current())
        .map(|i| recv::join_link(&i.qr_route, &i.qr_secret));
    let close = act(|a| a.qr_dialog = None);
    let mut d = el("div")
        .class("dialog")
        .attr("role", "dialog")
        .attr("aria-modal", "true")
        .child(text("h2", "", &t(l, "share.qrTitle")));
    if let Some(link) = link {
        d = d.children([
            el("canvas")
                .class("qr")
                .id(&format!("qr-{no}"))
                .attr("aria-label", &t(l, "share.qrTitle")),
            text("p", "muted", "").id(&format!("qrcd-{no}")),
            text("p", "warn small", &t(l, "share.linkWarning")),
            button("btn", &t(l, "share.copyLink"), move |_| {
                copy_text(link.clone())
            }),
        ]);
    }
    div("overlay").child(d.child(button("btn", &t(l, "action.close"), close).id("qr-close")))
}

fn receive(a: &App) -> El {
    let l = a.locale;
    let mut page = div("stack").child(text("h1", "", &t(l, "receive.title")));
    if BROKER_URL.is_none() {
        page = page.child(text("p", "note", &t(l, "receive.noBroker")));
    } else if a.pending_qr.is_some() {
        page = page.children([
            text("p", "status", &t(l, "receive.qrReady")),
            div("row").children([
                button(
                    "btn primary",
                    &t(l, "receive.continue"),
                    act(recv::start_code),
                )
                .id("continue"),
                button("btn", &t(l, "action.cancel"), act(|a| a.pending_qr = None)),
            ]),
        ]);
    } else {
        page = page.child(
            el("form")
                .class("stack")
                .attr("novalidate", "")
                .on("submit", |ev: Event| {
                    ev.prevent_default();
                    with(recv::start_code);
                    schedule_render();
                })
                .children([
                    el("label")
                        .class("field")
                        .attr("for", "code")
                        .text(&t(l, "receive.enter")),
                    el("input")
                        .id("code")
                        .class("code-input")
                        .attr("type", "text")
                        .attr("inputmode", "numeric")
                        .attr("autocomplete", "off")
                        .attr("autocapitalize", "off")
                        .attr("spellcheck", "false")
                        .attr("maxlength", &MAX_CODE_INPUT_CHARS.to_string())
                        .attr("placeholder", "0000 0000 0000")
                        .attr("value", &a.code_input)
                        .on("input", |ev: Event| {
                            // Never rewrite the field while an IME composition is active.
                            let composing = ev
                                .dyn_ref::<web_sys::InputEvent>()
                                .is_some_and(|e| e.is_composing());
                            let v = input_value(&ev);
                            with(|a| {
                                a.code_input = v;
                                if !composing {
                                    a.receive_error = None;
                                }
                            });
                        }),
                    el("button")
                        .class("btn primary")
                        .attr("type", "submit")
                        .text(&t(l, "receive.continue")),
                ]),
        );
        page = page.child(
            div("row").children([
                button("btn", &t(l, "receive.scan"), act(start_camera)),
                el("label")
                    .class("btn")
                    .attr("for", "qr-image")
                    .text(&t(l, "receive.scanImage")),
                el("input")
                    .id("qr-image")
                    .class("visually-hidden")
                    .attr("type", "file")
                    .attr("accept", "image/*")
                    .on("change", |ev: Event| {
                        if let Some(f) = ev
                            .target()
                            .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                            .and_then(|i| i.files())
                            .and_then(|f| f.item(0))
                        {
                            scan_image(f);
                        }
                    }),
            ]),
        );
        if a.camera.is_some() {
            page = page.child(
                div("camera").children([
                    el("video")
                        .id("camera-video")
                        .attr("playsinline", "")
                        .attr("muted", ""),
                    button("btn", &t(l, "action.cancel"), act(|a| a.camera = None)),
                ]),
            );
        }
        page = page.child(
            el("label").class("field").children([
                text("span", "", &t(l, "receive.pasteLink")),
                el("input")
                    .id("link")
                    .attr("type", "url")
                    .attr("autocomplete", "off")
                    .attr("spellcheck", "false")
                    .attr("value", &a.link_input)
                    .on("input", |ev: Event| {
                        let v = input_value(&ev);
                        with(|a| a.link_input = v);
                    })
                    .on(
                        "change",
                        act(|a| {
                            let v = std::mem::take(&mut a.link_input);
                            if !v.trim().is_empty() {
                                recv::accept_link(a, &v);
                            }
                        }),
                    ),
            ]),
        );
    }
    if let Some(e) = a.receive_error {
        page = page.child(text("p", "error", &t(l, e)).attr("role", "alert"));
    }
    page = page.child(button(
        "btn link",
        &t(l, "receive.manual"),
        nav(View::ManualConnection),
    ));
    let active: Vec<El> = a
        .receives
        .iter()
        .map(|r| {
            el("li").child(
                el("a")
                    .class("card link-card")
                    .attr("href", &View::Transfer(r.no).to_hash())
                    .children([
                        text("strong", "", &t(l, "transfer.sender")),
                        text("span", "muted", &t(l, status_key(r.status))),
                    ]),
            )
        })
        .collect();
    if !active.is_empty() {
        page = page.child(el("ul").class("list").children(active));
    }
    page
}

fn manual(a: &App) -> El {
    let l = a.locale;
    let m = &a.manual_recv;
    let mut page = div("stack").children([
        text("h1", "", &t(l, "pair.manual")),
        text("p", "muted", &t(l, "manual.intro")),
        text("p", "muted small", &t(l, "manual.limited")),
    ]);
    if !a.shares.is_empty() {
        page = page.child(text("h2", "", &t(l, "manual.pickShare")));
        page = page.child(
            el("ul").class("list").children(
                a.shares
                    .iter()
                    .filter(|s| s.phase != SharePhase::JoinClosed)
                    .map(|s| {
                        let no = s.no;
                        el("li").child(button(
                            "btn",
                            &share_title(l, s),
                            act(move |a| {
                                send::manual_offer(a, no);
                                go(a, View::Share(no));
                            }),
                        ))
                    }),
            ),
        );
    }
    page = page.child(text("h2", "", &t(l, "manual.receiverStep1")));
    match &m.answer_text {
        None => {
            page = page.child(
                el("textarea")
                    .class("blob")
                    .id("offer-in")
                    .attr("rows", "5")
                    .attr("spellcheck", "false")
                    .attr("autocomplete", "off")
                    .text(&m.offer_input)
                    .on("input", |ev: Event| {
                        let v = input_value(&ev);
                        with(|a| a.manual_recv.offer_input = v);
                    }),
            );
            if m.busy {
                page = page.child(text("p", "muted", &t(l, "manual.creating")));
            } else {
                page = page.child(button(
                    "btn primary",
                    &t(l, "manual.makeAnswer"),
                    act(recv::manual_answer),
                ));
            }
        }
        Some(ans) => {
            let ans2 = ans.clone();
            let failed = m
                .receive
                .and_then(|no| a.receives.iter().find(|r| r.no == no))
                .and_then(|r| match r.status {
                    Status::Failed(k) => Some(k),
                    _ => None,
                });
            page = page.children([
                text("h2", "", &t(l, "manual.receiverStep2")),
                el("textarea")
                    .class("blob")
                    .attr("readonly", "")
                    .attr("rows", "5")
                    .id("answer-out")
                    .text(ans),
                button("btn primary", &t(l, "action.copy"), move |_| {
                    copy_text(ans2.clone())
                }),
            ]);
            page = match failed {
                // The connection this answer started has ended: say so and let
                // the user start again with a new offer.
                Some(k) => page.children([
                    text("p", "error", &t(l, k)).attr("role", "alert"),
                    text("p", "muted small", &t(l, "manual.limited")),
                    button("btn", &t(l, "action.retry"), act(recv::manual_reset)),
                ]),
                // This side cannot tell a slow hand-off from an unreachable
                // sender, so starting over is always offered while waiting.
                None => page.children([
                    text("p", "muted", &t(l, "manual.waiting")).attr("role", "status"),
                    button("btn", &t(l, "action.cancel"), act(recv::manual_reset)),
                ]),
            };
        }
    }
    if let Some(e) = m.error {
        page = page.child(text("p", "error", &t(l, e)).attr("role", "alert"));
    }
    page.child(button("btn", &t(l, "action.back"), nav(View::Home)))
}

fn transfer(a: &App, no: u32) -> El {
    let l = a.locale;
    let Some(r) = a.receives.iter().find(|r| r.no == no) else {
        return text("p", "", "");
    };
    let title = if r.status == Status::Complete {
        "transfer.verifiedTitle"
    } else {
        "transfer.title"
    };
    let mut page = div("stack").children([
        text("h1", "", &t(l, title)),
        text("p", "status", &t(l, status_key(r.status))).attr("role", "status"),
    ]);
    if let Some(relay) = r.relay {
        page = page.child(text(
            "p",
            "muted small",
            &t(l, if relay { "route.relay" } else { "route.direct" }),
        ));
    }
    let manifest = r.peer.as_ref().and_then(|p| p.manifest());
    if r.status == Status::Reviewing {
        if let Some(m) = manifest {
            page = page.child(text("h2", "", &t(l, "transfer.review")));
            page = page.child(el("ul").class("list").children(m.files.iter().map(|f| {
                let id = f.id;
                el("li").child(
                    el("label").class("file-row check").children([
                        el("input")
                            .attr("type", "checkbox")
                            .attr_if(r.selection.contains(&id), "checked", "")
                            .on(
                                "change",
                                act(move |a| {
                                    if let Some(r) = a.receive(no) {
                                        if let Some(i) = r.selection.iter().position(|x| *x == id) {
                                            r.selection.remove(i);
                                        } else {
                                            r.selection.push(id);
                                        }
                                        r.error_detail = None;
                                    }
                                }),
                            ),
                        text("span", "name", &f.name),
                        text("span", "muted", &fmt_bytes(f.size)),
                    ]),
                )
            })));
            page = page.child(text(
                "p",
                "muted",
                &tf(
                    l,
                    "transfer.selected",
                    &[("size", fmt_bytes(recv::selected_bytes(r)).into())],
                ),
            ));
            let stream = recv::can_stream(r);
            if !stream {
                page = page.child(text("p", "note small", &t(l, "transfer.memoryNote")));
            }
            if let Some(e) = r.error_detail {
                page = page.child(text("p", "error", &t(l, e)).attr("role", "alert"));
            }
            page = page.child(
                div("row").children([
                    button(
                        "btn primary",
                        &t(
                            l,
                            if stream {
                                "transfer.accept"
                            } else {
                                "transfer.acceptBlob"
                            },
                        ),
                        act(move |a| recv::accept(a, no)),
                    )
                    .attr_if(
                        r.selection.is_empty() || r.accepting,
                        "disabled",
                        "",
                    ),
                    button(
                        "btn",
                        &t(l, "transfer.decline"),
                        act(move |a| recv::decline(a, no)),
                    ),
                ]),
            );
        }
    }
    if matches!(
        r.status,
        Status::Transferring | Status::Paused | Status::Verifying
    ) {
        let id = format!("r{no}");
        let paused = r.status == Status::Paused;
        page = page
            .child(progress_block(&id))
            .child(wake_toggle(a))
            .child(div("row").children([
                button(
                    "btn",
                    &t(
                        l,
                        if paused {
                            "transfer.resume"
                        } else {
                            "transfer.pause"
                        },
                    ),
                    act(move |a| recv::pause(a, no, !paused)),
                ),
                button(
                    "btn danger",
                    &t(l, "transfer.cancel"),
                    act(move |a| recv::cancel(a, no)),
                ),
            ]));
    } else if !r.status.terminal() && r.status != Status::Reviewing {
        page = page.child(button(
            "btn",
            &t(l, "action.cancel"),
            act(move |a| recv::cancel(a, no)),
        ));
    }
    if !r.files.is_empty() && matches!(r.status, Status::Complete) {
        page = page.child(el("ul").class("list").children(r.files.iter().map(|f| {
            let id = f.id;
            let mut row = el("li").class("file-row").children([
                text("span", "name", &f.name),
                text("span", "muted", &fmt_bytes(f.size)),
            ]);
            if f.streamed {
                row = row.child(text("span", "ok", &t(l, "transfer.saved")));
            } else if f.discarded {
                row = row.child(text("span", "muted", &t(l, "action.discard")));
            } else if f.blob.is_some() {
                if f.download_requested {
                    row = row.child(text("span", "ok", &t(l, "transfer.downloadRequested")));
                }
                row = row.children([
                    button(
                        "btn small primary",
                        &t(l, "action.save"),
                        act(move |a| recv::save(a, no, id)),
                    ),
                    button(
                        "btn small",
                        &t(l, "action.discard"),
                        act(move |a| recv::discard(a, no, id)),
                    ),
                ]);
            }
            row
        })));
    }
    if r.status.terminal() {
        page = page.child(div("row").children([
            button(
                "btn primary",
                &t(l, "action.receiveAnother"),
                act(move |a| {
                    recv::close(a, no);
                    go(a, View::Receive);
                }),
            ),
            button(
                "btn",
                &t(l, "action.home"),
                act(move |a| {
                    recv::close(a, no);
                    go(a, View::Home);
                }),
            ),
        ]));
    }
    page
}

fn help(a: &App) -> El {
    let l = a.locale;
    div("stack prose").children([
        text("h1", "", &t(l, "help.title")),
        text("p", "", &t(l, "help.modes")),
        text("p", "", &t(l, "help.storage")),
        text("p", "", &t(l, "help.code")),
        text("p", "", &t(l, "help.network")),
        text("p", "note", &t(l, "help.status")),
        text(
            "p",
            "muted small",
            &tf(l, "help.version", &[("version", VERSION.into())]),
        ),
        button("btn", &t(l, "action.back"), nav(View::Home)),
    ])
}

fn live_progress(l: crate::i18n::Locale, id: &str, done: u64, total: u64, pr: &Progress) {
    let pct = if total == 0 {
        100.0
    } else {
        (done as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
    };
    set_style(&format!("fill-{id}"), "width", &format!("{pct:.1}%"));
    set_attr(&format!("bar-{id}"), "aria-valuenow", &format!("{pct:.0}"));
    set_text(
        &format!("prog-{id}"),
        &tf(
            l,
            "transfer.progress",
            &[
                ("done", fmt_bytes(done).into()),
                ("total", fmt_bytes(total).into()),
            ],
        ),
    );
    let eta = match pr.snap {
        None => t(l, "transfer.estimating"),
        Some(s) => match s.state {
            EtaState::Paused => t(l, "transfer.paused"),
            EtaState::Stalled => t(l, "transfer.stalled"),
            EtaState::Verifying => t(l, "transfer.verify"),
            EtaState::Active => {
                let mut out = String::new();
                if let Some(r) = s.rate {
                    out = tf(l, "transfer.speed", &[("rate", fmt_bytes(r as u64).into())]);
                }
                if let Some(e) = s.eta {
                    out = format!(
                        "{out} · {}",
                        tf(
                            l,
                            "transfer.eta",
                            &[("duration", fmt_duration(l, e).into())]
                        )
                    );
                }
                out
            }
            _ => t(l, "transfer.estimating"),
        },
    };
    set_text(&format!("eta-{id}"), &eta);
}

/// Patches live text in place (no structural render).
pub fn update_live(a: &mut App) {
    let l = a.locale;
    for s in &a.shares {
        if let Some(inv) = s.invites.current() {
            set_text(&format!("code-{}", s.no), &inv.code.grouped());
            let next = (EPOCH_SECONDS - inv.age.age()).ceil().max(0.0) as u64;
            set_text(
                &format!("cd-{}", s.no),
                &tf(l, "share.refresh", &[("seconds", next.into())]),
            );
            set_text(
                &format!("qrcd-{}", s.no),
                &tf(
                    l,
                    "share.qrExpires",
                    &[("seconds", (inv.age.remaining().floor() as u64).into())],
                ),
            );
            if a.qr_dialog == Some(s.no) {
                draw_qr(
                    &format!("qr-{}", s.no),
                    &recv::join_link(&inv.qr_route, &inv.qr_secret),
                );
            }
        }
        for r in &s.recipients {
            if let Some(p) = &r.peer {
                let (done, total) = p.progress();
                live_progress(l, &format!("s{}-{}", s.no, r.no), done, total, &r.progress);
            }
        }
    }
    for r in &a.receives {
        if let Some(p) = &r.peer {
            let (done, total) = p.progress();
            live_progress(l, &format!("r{}", r.no), done, total, &r.progress);
        }
    }
    if let (Some(cam), Some(v)) = (&a.camera, by_id("camera-video")) {
        let current = peerzilla_browser::get(&v, "srcObject");
        if current.is_null() || current.is_undefined() {
            let _ = js_sys::Reflect::set(&v, &"srcObject".into(), &cam.stream);
            let _ = peerzilla_browser::call(&v, "play", &[]);
        }
    }
}

/// Redraws only when the encoded content changes.
fn draw_qr(id: &str, data: &str) {
    let Some(c) = by_id(id).and_then(|e| e.dyn_into::<web_sys::HtmlCanvasElement>().ok()) else {
        return;
    };
    if c.get_attribute("data-v").as_deref() == Some(data) {
        return;
    }
    if let Some((w, m)) = qr::encode(data) {
        qr::draw(&c, w, &m, 6);
        let _ = c.set_attribute("data-v", data);
    }
}

/// Opens the rear camera and scans frames at 4 Hz until a valid link is found.
fn start_camera(a: &mut App) {
    if a.camera.is_some() {
        return;
    }
    a.receive_error = None;
    let md = peerzilla_browser::get(
        &peerzilla_browser::window().navigator().into(),
        "mediaDevices",
    );
    let constraints = js_sys::Object::new();
    let video = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&video, &"facingMode".into(), &"environment".into());
    let _ = js_sys::Reflect::set(&constraints, &"video".into(), &video);
    let _ = js_sys::Reflect::set(&constraints, &"audio".into(), &JsValue::FALSE);
    let Ok(p) = peerzilla_browser::call(&md, "getUserMedia", &[constraints.into()]) else {
        a.receive_error = Some("err.camera");
        return;
    };
    wasm_bindgen_futures::spawn_local(async move {
        let stream = peerzilla_browser::await_promise(p)
            .await
            .ok()
            .and_then(|s| s.dyn_into::<web_sys::MediaStream>().ok());
        with(|a| match stream {
            Some(stream) => {
                let scan = Interval::new(250, scan_frame);
                a.camera = Some(Camera {
                    stream,
                    _scan: scan,
                });
            }
            None => a.receive_error = Some("err.camera"),
        });
        schedule_render();
    });
}

fn scan_frame() {
    let Some(v) = by_id("camera-video") else {
        return;
    };
    let (w, h) = (
        peerzilla_browser::get(&v, "videoWidth")
            .as_f64()
            .unwrap_or(0.0),
        peerzilla_browser::get(&v, "videoHeight")
            .as_f64()
            .unwrap_or(0.0),
    );
    if let Some(text) = decode_drawable(&v, w, h) {
        with(|a| {
            a.camera = None;
            recv::accept_link(a, &text);
        });
        schedule_render();
    }
}

/// Draws an image/video into a bounded canvas (≤640 px side) and decodes.
fn decode_drawable(src: &JsValue, w: f64, h: f64) -> Option<String> {
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let scale = (640.0 / w.max(h)).min(1.0);
    let (cw, ch) = (
        (w * scale).floor().max(1.0) as u32,
        (h * scale).floor().max(1.0) as u32,
    );
    let canvas: web_sys::HtmlCanvasElement =
        document().create_element("canvas").ok()?.dyn_into().ok()?;
    canvas.set_width(cw);
    canvas.set_height(ch);
    let ctx = canvas.get_context("2d").ok()??;
    peerzilla_browser::call(
        &ctx,
        "drawImage",
        &[
            src.clone(),
            0.into(),
            0.into(),
            f64::from(cw).into(),
            f64::from(ch).into(),
        ],
    )
    .ok()?;
    qr::decode_from_source(&canvas)
}

fn scan_image(file: web_sys::File) {
    let Ok(p) = peerzilla_browser::call(
        &peerzilla_browser::window().into(),
        "createImageBitmap",
        &[file.into()],
    ) else {
        return;
    };
    wasm_bindgen_futures::spawn_local(async move {
        let decoded = match peerzilla_browser::await_promise(p).await {
            Ok(bmp) => {
                let w = peerzilla_browser::get(&bmp, "width")
                    .as_f64()
                    .unwrap_or(0.0);
                let h = peerzilla_browser::get(&bmp, "height")
                    .as_f64()
                    .unwrap_or(0.0);
                let r = decode_drawable(&bmp, w, h);
                let _ = peerzilla_browser::call(&bmp, "close", &[]);
                r
            }
            Err(_) => None,
        };
        with(|a| match decoded {
            Some(text) => recv::accept_link(a, &text),
            None => a.receive_error = Some("err.qr"),
        });
        schedule_render();
    });
}
