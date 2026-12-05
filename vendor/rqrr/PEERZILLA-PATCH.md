# Vendored rqrr 0.11.0 (MIT OR Apache-2.0 OR ISC)

Upstream: https://crates.io/crates/rqrr/0.11.0 — copied unmodified except:

- `src/geometry.rs` `Perspective::map`: the four `assert!`s on the i32 range were
  removed; `as i32` saturates (NaN becomes 0). Crafted images with a degenerate
  perspective made the asserts panic, which aborts the whole Wasm instance
  (wasm32 release builds use `panic = "abort"`). Found by `fuzz/fuzz_targets/qr.rs`.

Drop this copy and the `[patch.crates-io]` entry once upstream ships a fix.
