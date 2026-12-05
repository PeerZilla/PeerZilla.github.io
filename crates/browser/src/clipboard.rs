//! Clipboard access, used only from explicit user actions.

use wasm_bindgen::JsValue;

pub async fn write_text(text: &str) -> bool {
    let clip = crate::get(&crate::window().navigator().into(), "clipboard");
    if clip.is_undefined() {
        return false;
    }
    match crate::call(&clip, "writeText", &[JsValue::from_str(text)]) {
        Ok(p) => crate::await_promise(p).await.is_ok(),
        Err(_) => false,
    }
}

pub async fn read_text() -> Option<String> {
    let clip = crate::get(&crate::window().navigator().into(), "clipboard");
    if clip.is_undefined() {
        return None;
    }
    let p = crate::call(&clip, "readText", &[]).ok()?;
    crate::await_promise(p).await.ok()?.as_string()
}
