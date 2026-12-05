//! Browser runtime: startup, deferred rendering, timers, routing and lifecycle.

pub mod dom;
pub mod recv;
pub mod send;
pub mod state;
pub mod views;

use crate::i18n::{t, Locale};
use state::{with, App};
use peerzilla_browser::clock::BrowserClock;
use peerzilla_browser::timer::{Interval, Timeout};
use peerzilla_browser::{document, window};
use peerzilla_core::clock::{Clock, ClockSample};
use peerzilla_core::limits::Policy;
use peerzilla_core::model::View;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

/// Compile-time deployment profile. Absent broker URL = strict manual-only build.
pub const BROKER_URL: Option<&str> = option_env!("PEERZILLA_BROKER_URL");
/// Comma-separated STUN/TURN URLs; absent = host candidates only (S0).
pub const ICE_URLS: Option<&str> = option_env!("PEERZILLA_ICE_URLS");
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn ice_urls() -> Vec<&'static str> {
    ICE_URLS
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn sample() -> ClockSample {
    BrowserClock.sample()
}

pub fn now_s() -> f64 {
    BrowserClock.monotonic_ms() / 1000.0
}

pub fn wall_s() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

/// Schedules one deferred render (never synchronous inside an event handler).
pub fn schedule_render() {
    let first = state::try_with(|a| !std::mem::replace(&mut a.render_scheduled, true));
    if first == Some(false) {
        return;
    }
    let cb = Closure::once_into_js(|| {
        with(|a| a.render_scheduled = false);
        render();
    });
    let _ = window().set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref(), 0);
}

/// Runs `f` against the store on a fresh task (for callbacks that may re-enter).
pub fn defer(f: impl FnOnce(&mut App) + 'static) {
    wasm_bindgen_futures::spawn_local(async move {
        with(f);
    });
}

fn render() {
    dom::begin_render();
    let focused = document().active_element().map(|e| (e.id(), selection(&e)));
    let (root, sig, title) = with(|a| {
        let sig = views::signature(a);
        a.last_signature = sig.clone();
        (views::render(a), sig, t(a.locale, "app.name"))
    });
    let _ = sig;
    document().set_title(&title);
    if let Some(app) = document().get_element_by_id("app") {
        app.set_text_content(None);
        let _ = app.append_child(&root.0);
    }
    with(views::update_live);
    if let Some((id, sel)) = focused {
        if !id.is_empty() {
            if let Some(e) = document().get_element_by_id(&id) {
                if let Ok(h) = e.clone().dyn_into::<web_sys::HtmlElement>() {
                    let _ = h.focus();
                }
                if let (Some((s, en)), Ok(i)) = (sel, e.dyn_into::<web_sys::HtmlInputElement>()) {
                    let _ = i.set_selection_range(s, en);
                }
            }
        }
    }
}

fn selection(e: &web_sys::Element) -> Option<(u32, u32)> {
    let i = e.dyn_ref::<web_sys::HtmlInputElement>()?;
    Some((i.selection_start().ok()??, i.selection_end().ok()??))
}

/// 4 Hz tick: estimator samples, invite rotation, live text; structural render only on change.
fn tick() {
    let changed = with(|a| {
        send::tick(a);
        recv::tick(a);
        update_wake_lock(a);
        views::signature(a) != a.last_signature
    });
    if changed {
        schedule_render();
    } else {
        with(views::update_live);
    }
}

/// Changes view from inside the store; the hash follows.
pub fn go(a: &mut App, view: View) {
    let hash = view.to_hash();
    a.view = view;
    let loc = window().location();
    if loc.hash().unwrap_or_default() != hash {
        let _ = loc.set_hash(&hash);
    }
    schedule_render();
}

fn on_hash_change() {
    let hash = window().location().hash().unwrap_or_default();
    if hash.starts_with("#join=") {
        with(consume_join_fragment);
        schedule_render();
        return;
    }
    with(|a| {
        a.view = match View::from_hash(&hash) {
            Some(v) if views::view_exists(a, &v) => v,
            _ => View::Home,
        };
    });
    schedule_render();
}

pub fn toast(a: &mut App, key: &str) {
    let msg = t(a.locale, key);
    let timeout = Timeout::new(2500, || {
        with(|a| a.toast = None);
        schedule_render();
    });
    a.toast = Some((msg, timeout));
    schedule_render();
}

pub fn copy_text(text: String) {
    wasm_bindgen_futures::spawn_local(async move {
        let ok = peerzilla_browser::clipboard::write_text(&text).await;
        with(|a| toast(a, if ok { "toast.copied" } else { "err.copy" }));
    });
}

fn update_wake_lock(a: &mut App) {
    let active = a.shares.iter().any(|s| {
        s.recipients
            .iter()
            .any(|r| r.status == state::Status::Transferring)
    }) || a
        .receives
        .iter()
        .any(|r| r.status == state::Status::Transferring);
    let want = a.wake_opt_in && active && peerzilla_browser::visibility::is_visible();
    if want && a.wake.is_none() {
        a.wake = Some(JsValue::NULL);
        wasm_bindgen_futures::spawn_local(async {
            let s = peerzilla_browser::visibility::request_wake_lock().await;
            with(|a| a.wake = s.or(Some(JsValue::UNDEFINED)));
        });
    } else if !want {
        if let Some(s) = a.wake.take() {
            if s.is_object() {
                peerzilla_browser::visibility::release_wake_lock(&s);
            }
        }
    }
}

fn listen(target: &web_sys::EventTarget, ev: &str, f: impl FnMut(web_sys::Event) + 'static) {
    let cb = Closure::<dyn FnMut(web_sys::Event)>::new(f);
    let _ = target.add_event_listener_with_callback(ev, cb.as_ref().unchecked_ref());
    // Document-lifetime listeners: intentionally kept for the page lifetime.
    cb.forget();
}

/// Parses `#join=v1.<route>.<secret>` once and removes it from the address bar.
fn consume_join_fragment(a: &mut App) {
    let loc = window().location();
    let hash = loc.hash().unwrap_or_default();
    if let Some(rest) = hash.strip_prefix("#join=") {
        a.pending_qr = recv::parse_join(rest);
        if a.pending_qr.is_none() {
            a.receive_error = Some("err.qr");
        }
        if let Ok(h) = window().history() {
            let _ = h.replace_state_with_url(&JsValue::NULL, "", Some(&View::Receive.to_hash()));
        }
        a.view = View::Receive;
    }
}

#[wasm_bindgen(start)]
pub fn start() {
    let nav = window().navigator();
    let langs: Vec<String> = nav
        .languages()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    let locale = Locale::from_languages(langs.iter().map(String::as_str));
    let policy = if peerzilla_browser::visibility::is_mobile() {
        Policy::mobile()
    } else {
        Policy::desktop()
    };
    let mut app = App::new(locale, policy);
    consume_join_fragment(&mut app);
    if app.pending_qr.is_none() {
        let hash = window().location().hash().unwrap_or_default();
        app.view = match View::from_hash(&hash) {
            Some(
                v @ (View::Home
                | View::Send
                | View::NewShare
                | View::Receive
                | View::ManualConnection
                | View::Help),
            ) => v,
            _ => View::Home,
        };
    }
    app._tick = Some(Interval::new(250, tick));
    app._ack_tick = Some(Interval::new(policy.ack_interval_ms as i32, recv::ack_tick));
    state::install(app);

    let win: web_sys::EventTarget = window().into();
    listen(&win, "hashchange", |_| on_hash_change());
    listen(&document().into(), "visibilitychange", |_| {
        if peerzilla_browser::visibility::is_visible() {
            with(|a| send::revalidate(a, false));
            schedule_render();
        }
    });
    listen(&win, "pageshow", |ev| {
        let persisted = ev
            .dyn_ref::<web_sys::PageTransitionEvent>()
            .is_some_and(|e| e.persisted());
        if persisted {
            with(|a| send::revalidate(a, true));
            schedule_render();
        }
    });
    listen(&win, "pagehide", |ev| {
        let persisted = ev
            .dyn_ref::<web_sys::PageTransitionEvent>()
            .is_some_and(|e| e.persisted());
        if !persisted {
            with(|a| {
                a.shares.clear();
                a.receives.clear();
                a.camera = None;
            });
        }
    });
    with(|a| {
        document()
            .document_element()
            .map(|h| h.set_attribute("lang", a.locale.tag()))
    });
    schedule_render();
}
