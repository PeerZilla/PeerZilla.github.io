//! Minimal DOM builder. Text is always inserted as text nodes (never innerHTML),
//! so file names and messages cannot inject markup.

use peerzilla_browser::document;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::{Element, Event, HtmlElement};

type Hook = Closure<dyn FnMut(Event)>;

thread_local! {
    static HOOKS: std::cell::RefCell<Vec<Hook>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Releases the previous render's listeners. Call only from a deferred render.
pub fn begin_render() {
    let old = HOOKS.with(|h| std::mem::take(&mut *h.borrow_mut()));
    drop(old);
}

pub struct El(pub Element);

pub fn el(tag: &str) -> El {
    El(document().create_element(tag).expect("create element"))
}

pub fn div(class: &str) -> El {
    el("div").class(class)
}

pub fn text(tag: &str, class: &str, s: &str) -> El {
    el(tag).class(class).text(s)
}

pub fn button(class: &str, label: &str, on: impl FnMut(Event) + 'static) -> El {
    el("button")
        .class(class)
        .attr("type", "button")
        .text(label)
        .on("click", on)
}

impl El {
    pub fn class(self, c: &str) -> Self {
        if !c.is_empty() {
            self.0.set_class_name(c);
        }
        self
    }

    pub fn id(self, id: &str) -> Self {
        self.0.set_id(id);
        self
    }

    pub fn attr(self, k: &str, v: &str) -> Self {
        let _ = self.0.set_attribute(k, v);
        self
    }

    pub fn attr_if(self, cond: bool, k: &str, v: &str) -> Self {
        if cond {
            self.attr(k, v)
        } else {
            self
        }
    }

    pub fn text(self, s: &str) -> Self {
        let _ = self.0.append_child(&document().create_text_node(s));
        self
    }

    pub fn child(self, c: El) -> Self {
        let _ = self.0.append_child(&c.0);
        self
    }

    pub fn child_if(self, cond: bool, f: impl FnOnce() -> El) -> Self {
        if cond {
            self.child(f())
        } else {
            self
        }
    }

    pub fn children(self, cs: impl IntoIterator<Item = El>) -> Self {
        for c in cs {
            let _ = self.0.append_child(&c.0);
        }
        self
    }

    /// Event listener owned by the current render; dropped at the next render.
    /// Renders are always deferred, so a handler never drops itself mid-call.
    pub fn on(self, ev: &str, f: impl FnMut(Event) + 'static) -> Self {
        let cb = Closure::<dyn FnMut(Event)>::new(f);
        let _ = self
            .0
            .add_event_listener_with_callback(ev, cb.as_ref().unchecked_ref());
        HOOKS.with(|h| h.borrow_mut().push(cb));
        self
    }

    pub fn style(self, css: &str) -> Self {
        if let Some(h) = self.0.dyn_ref::<HtmlElement>() {
            h.style().set_css_text(css);
        }
        self
    }
}

pub fn by_id(id: &str) -> Option<Element> {
    document().get_element_by_id(id)
}

pub fn set_text(id: &str, s: &str) {
    if let Some(e) = by_id(id) {
        if e.text_content().as_deref() != Some(s) {
            e.set_text_content(Some(s));
        }
    }
}

pub fn set_attr(id: &str, k: &str, v: &str) {
    if let Some(e) = by_id(id) {
        let _ = e.set_attribute(k, v);
    }
}

/// CSSOM property write (allowed under a CSP without 'unsafe-inline').
pub fn set_style(id: &str, prop: &str, v: &str) {
    if let Some(h) = by_id(id).and_then(|e| e.dyn_into::<HtmlElement>().ok()) {
        let _ = h.style().set_property(prop, v);
    }
}

pub fn input_value(ev: &Event) -> String {
    ev.target()
        .and_then(|t| {
            t.dyn_into::<web_sys::HtmlInputElement>()
                .ok()
                .map(|i| i.value())
        })
        .or_else(|| {
            ev.target().and_then(|t| {
                t.dyn_into::<web_sys::HtmlTextAreaElement>()
                    .ok()
                    .map(|i| i.value())
            })
        })
        .unwrap_or_default()
}
