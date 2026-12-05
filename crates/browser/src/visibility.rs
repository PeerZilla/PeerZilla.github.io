//! Page visibility and optional screen wake lock (opt-in, active transfers only).

use wasm_bindgen::JsValue;

pub fn is_visible() -> bool {
    crate::document().visibility_state() == web_sys::VisibilityState::Visible
}

pub fn wake_lock_supported() -> bool {
    !crate::get(&crate::window().navigator().into(), "wakeLock").is_undefined()
}

/// Requests a screen wake lock; returns the sentinel. Denial is normal.
pub async fn request_wake_lock() -> Option<JsValue> {
    let wl = crate::get(&crate::window().navigator().into(), "wakeLock");
    if wl.is_undefined() {
        return None;
    }
    let p = crate::call(&wl, "request", &[JsValue::from_str("screen")]).ok()?;
    crate::await_promise(p).await.ok()
}

pub fn release_wake_lock(sentinel: &JsValue) {
    if let Ok(p) = crate::call(sentinel, "release", &[]) {
        wasm_bindgen_futures::spawn_local(async move {
            let _ = crate::await_promise(p).await;
        });
    }
}

/// Coarse device class for resource policy (touch-primary or narrow screens are mobile).
pub fn is_mobile() -> bool {
    let w = crate::window();
    let coarse = w
        .match_media("(pointer: coarse)")
        .ok()
        .flatten()
        .is_some_and(|m| m.matches());
    let narrow = w
        .inner_width()
        .ok()
        .and_then(|v| v.as_f64())
        .is_some_and(|v| v < 800.0);
    coarse && narrow
}
