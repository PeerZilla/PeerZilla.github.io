//! `performance.now()` + `Date.now()` clock adapter for the dual-clock policy.

use peerzilla_core::clock::Clock;

#[derive(Clone, Copy, Debug, Default)]
pub struct BrowserClock;

impl Clock for BrowserClock {
    fn monotonic_ms(&self) -> f64 {
        crate::window().performance().map_or(f64::NAN, |p| p.now())
    }
    fn wall_ms(&self) -> f64 {
        js_sys::Date::now()
    }
}
