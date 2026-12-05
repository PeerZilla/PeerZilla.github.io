# Contributing

Thanks for helping. By contributing you agree that your work is dual-licensed under MIT OR Apache-2.0, like the rest of the original code, and you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues go through [SECURITY.md](SECURITY.md), not public issues.

## Setup

- Install the Rust toolchain pinned in `rust-toolchain.toml` (it also adds the `wasm32-unknown-unknown` target).
- Install `wasm-bindgen-cli` at exactly the version locked in `Cargo.lock`:
  `cargo install wasm-bindgen-cli --locked --version 0.2.128`
- Optional: `cargo install cargo-deny --locked --version 0.20.2`. For fuzzing: `rustup toolchain install nightly-2026-06-23` and `cargo install cargo-fuzz --locked --version 0.13.2` (see [fuzz/README.md](fuzz/README.md)).

## Checks every change must pass

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p peerzilla-app --target wasm32-unknown-unknown --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
scripts/build-release.sh dist && scripts/verify-dist.sh dist
```

## Running locally

- Strict manual-only build: `scripts/build-release.sh dist`, then serve `dist/` over `http://localhost` (a secure context) with any static server.
- With automatic pairing: run the broker
  `PEERZILLA_BIND=127.0.0.1:8790 PEERZILLA_ALLOW_LOCALHOST=1 cargo run -p peerzilla-broker`
  and build with `PEERZILLA_BROKER_URL=ws://localhost:8790/ws scripts/build-release.sh dist-broker`.

## Testing a connection between two devices

Two tabs on one machine always reach each other, so they hide most connection problems. On Linux, `scripts/e2e/two-hosts.sh` runs a manual transfer between two simulated devices, each in its own network namespace with its own Chromium. It needs root, iproute2, iptables, Node with Playwright and, for the `nat` scenario, coturn:

```bash
sudo scripts/e2e/two-hosts.sh dist lan
```

The scenarios are `lan`, `lan-slow` (the answer is handed back after 75 s), `lan-no-mdns` (expects a clear failure) and `nat`. The `nat` scenario expects a transfer only if the build was made with `PEERZILLA_ICE_URLS=stun:100.64.1.1:3478`; otherwise it expects a failure. The script header has the details.

## Rules for code

- No hand-written JavaScript business logic; browser access goes through `crates/browser`.
- No persistence of any kind (storage, cookies, IndexedDB, caches, service workers).
- Never set inline `style` attributes or inline scripts; the CSP forbids them. Use `dom::set_style` (CSSOM).
- Never re-enter the app store synchronously; use `defer` or `spawn_local`.
- Fix root causes. Do not silence lints, swallow errors or weaken tests.
- Protocol changes need a version bump, new fixtures and fuzz coverage.

## Bug reports

Scrub logs and screenshots before posting: no file names you would not publish, no codes, links, QR images, offer/answer text or recipient identifiers. Say which browser, OS and build (`build-info.json`) you used.
