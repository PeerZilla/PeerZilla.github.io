//! Receive sinks: native streaming writer (feature-detected) or bounded Blob.
//! No OPFS, IndexedDB or service worker: those are durable origin storage.

use wasm_bindgen::{JsCast, JsValue};

pub fn supports_save_picker() -> bool {
    !crate::get(&crate::window().into(), "showSaveFilePicker").is_undefined()
}

pub fn supports_directory_picker() -> bool {
    !crate::get(&crate::window().into(), "showDirectoryPicker").is_undefined()
}

/// Starts the native save picker. Must be called synchronously inside a user gesture.
pub fn begin_save_picker(suggested: &str) -> Option<JsValue> {
    let opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &opts,
        &"suggestedName".into(),
        &JsValue::from_str(suggested),
    );
    crate::call(
        &crate::window().into(),
        "showSaveFilePicker",
        &[opts.into()],
    )
    .ok()
}

/// Starts the native directory picker (read-write). Call inside a user gesture.
pub fn begin_directory_picker() -> Option<JsValue> {
    let opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&opts, &"mode".into(), &JsValue::from_str("readwrite"));
    crate::call(
        &crate::window().into(),
        "showDirectoryPicker",
        &[opts.into()],
    )
    .ok()
}

/// Creates a new file in a directory handle without overwriting existing ones.
pub async fn create_in_directory(dir: &JsValue, name: &str) -> Result<JsValue, JsValue> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 1..100u32 {
        let candidate = if n == 1 {
            name.to_owned()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let exists = match crate::call(dir, "getFileHandle", &[JsValue::from_str(&candidate)]) {
            Ok(p) => crate::await_promise(p).await.is_ok(),
            Err(_) => false,
        };
        if !exists {
            let opts = js_sys::Object::new();
            js_sys::Reflect::set(&opts, &"create".into(), &JsValue::TRUE)?;
            let p = crate::call(
                dir,
                "getFileHandle",
                &[JsValue::from_str(&candidate), opts.into()],
            )?;
            return crate::await_promise(p).await;
        }
    }
    Err(JsValue::from_str("name space exhausted"))
}

/// Incremental writer over a FileSystemWritableFileStream.
pub struct StreamSink {
    writable: JsValue,
}

impl StreamSink {
    pub async fn open(file_handle: &JsValue) -> Result<Self, JsValue> {
        let p = crate::call(file_handle, "createWritable", &[])?;
        Ok(Self {
            writable: crate::await_promise(p).await?,
        })
    }

    pub async fn write(&self, bytes: &[u8]) -> Result<(), JsValue> {
        let arr = js_sys::Uint8Array::from(bytes);
        let p = crate::call(&self.writable, "write", &[arr.into()])?;
        crate::await_promise(p).await.map(|_| ())
    }

    pub async fn close(&self) -> Result<(), JsValue> {
        let p = crate::call(&self.writable, "close", &[])?;
        crate::await_promise(p).await.map(|_| ())
    }

    pub fn abort(&self) {
        if let Ok(p) = crate::call(&self.writable, "abort", &[]) {
            wasm_bindgen_futures::spawn_local(async move {
                let _ = crate::await_promise(p).await;
            });
        }
    }
}

/// Bounded in-memory sink. Parts are JS-owned typed arrays, not one large Wasm Vec.
#[derive(Default)]
pub struct BlobSink {
    parts: Option<js_sys::Array>,
}

impl BlobSink {
    pub fn new() -> Self {
        Self {
            parts: Some(js_sys::Array::new()),
        }
    }

    pub fn write(&self, bytes: &[u8]) {
        if let Some(p) = &self.parts {
            p.push(&js_sys::Uint8Array::from(bytes));
        }
    }

    /// Produces the final Blob (generic type: never rendered or auto-opened).
    pub fn finish(&mut self) -> Result<web_sys::Blob, JsValue> {
        let parts = self
            .parts
            .take()
            .ok_or_else(|| JsValue::from_str("closed"))?;
        let bag = web_sys::BlobPropertyBag::new();
        let _ = js_sys::Reflect::set(
            &bag,
            &"type".into(),
            &JsValue::from_str("application/octet-stream"),
        );
        web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &bag)
    }

    pub fn abort(&mut self) {
        self.parts = None;
    }
}

/// Explicit user save of a verified Blob via a fresh object URL; revoked later.
pub fn save_blob(blob: &web_sys::Blob, name: &str) -> Result<(), JsValue> {
    let url = web_sys::Url::create_object_url_with_blob(blob)?;
    let a: web_sys::HtmlAnchorElement = crate::document().create_element("a")?.dyn_into()?;
    a.set_href(&url);
    a.set_download(name);
    a.set_rel("noopener");
    a.click();
    let revoke = wasm_bindgen::closure::Closure::once_into_js(move || {
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    crate::window()
        .set_timeout_with_callback_and_timeout_and_arguments_0(revoke.unchecked_ref(), 60_000)?;
    Ok(())
}
