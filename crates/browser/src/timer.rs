//! Timers with RAII cancellation; callbacks never outlive their owner.

use wasm_bindgen::prelude::*;

pub async fn sleep(ms: i32) {
    let p = js_sys::Promise::new(&mut |resolve, _| {
        let _ = crate::window().set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}

/// Repeating timer; cleared on drop.
pub struct Interval {
    id: i32,
    _cb: Closure<dyn FnMut()>,
}

impl Interval {
    pub fn new(ms: i32, f: impl FnMut() + 'static) -> Self {
        let cb = Closure::<dyn FnMut()>::new(f);
        let id = crate::window()
            .set_interval_with_callback_and_timeout_and_arguments_0(cb.as_ref().unchecked_ref(), ms)
            .unwrap_or(0);
        Self { id, _cb: cb }
    }
}

impl Drop for Interval {
    fn drop(&mut self) {
        crate::window().clear_interval_with_handle(self.id);
    }
}

/// One-shot timer; cleared on drop if not yet fired.
pub struct Timeout {
    id: i32,
    _cb: Closure<dyn FnMut()>,
}

impl Timeout {
    pub fn new(ms: i32, f: impl FnOnce() + 'static) -> Self {
        let mut f = Some(f);
        let cb = Closure::<dyn FnMut()>::new(move || {
            if let Some(f) = f.take() {
                f();
            }
        });
        let id = crate::window()
            .set_timeout_with_callback_and_timeout_and_arguments_0(cb.as_ref().unchecked_ref(), ms)
            .unwrap_or(0);
        Self { id, _cb: cb }
    }
}

impl Drop for Timeout {
    fn drop(&mut self) {
        crate::window().clear_timeout_with_handle(self.id);
    }
}
