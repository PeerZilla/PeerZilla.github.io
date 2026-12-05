# Fuzzing

Separate crate (excluded from the workspace) built with a pinned nightly and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```bash
cargo +nightly fuzz run frame -- -max_total_time=60
```

Targets: `frame` (record header, data chunk, canonical control round-trip),
`invite` (code normalization), `manifest` (sanitization, uniqueness, validation),
`signal` (broker JSON round-trip), `qr` (bounded QR decode), `broker`
(registry under arbitrary multi-socket message sequences).

`regressions/<target>/` holds inputs that once crashed; replay them on every run:

```bash
cargo +nightly fuzz run qr regressions/qr/* -- -runs=0
```

`regressions/qr/perspective-overflow.bin` panicked inside rqrr 0.9.3 and 0.11.0
(`Perspective::map` asserts); fixed by the vendored patch in `vendor/rqrr`.
