//! Browser boundary adapters. Thin, RAII-managed wrappers over native web APIs;
//! policy and protocol logic stay in the pure crates.
#![cfg(target_arch = "wasm32")]

pub mod clipboard;
pub mod clock;
pub mod files;
pub mod qr;
pub mod random;
pub mod rtc;
pub mod signal;
pub mod sinks;
pub mod timer;
pub mod visibility;

use wasm_bindgen::{JsCast, JsValue};

pub fn window() -> web_sys::Window {
    web_sys::window().expect("window")
}

pub fn document() -> web_sys::Document {
    window().document().expect("document")
}

/// Reads `obj[key]` without throwing.
pub fn get(obj: &JsValue, key: &str) -> JsValue {
    js_sys::Reflect::get(obj, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
}

/// Calls `obj[method](...args)` if it is a function.
pub fn call(obj: &JsValue, method: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let f: js_sys::Function = get(obj, method)
        .dyn_into()
        .map_err(|_| JsValue::from_str("not a function"))?;
    let arr = js_sys::Array::new();
    for a in args {
        arr.push(a);
    }
    f.apply(obj, &arr)
}

/// Awaits a JS promise value.
pub async fn await_promise(p: JsValue) -> Result<JsValue, JsValue> {
    let p: js_sys::Promise = p.dyn_into()?;
    wasm_bindgen_futures::JsFuture::from(p).await
}
