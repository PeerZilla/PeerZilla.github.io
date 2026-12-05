# 07 · Rust workspace and implementation design

## Repository tree (deployment branch)
```
/
  Cargo.toml                 # workspace resolver, release settings
  Cargo.lock                 # committed, build --locked
  rust-toolchain.toml         # exact audited stable version + wasm32 target
  .cargo/config.toml
  crates/
    core/                     # pure deterministic Rust, no web API dependency
      src/{lib,model,invite,clock,limits,eta,scheduler,state,error}.rs
    protocol/                 # canonical frames, schemas, negotiation, parser, fixtures
      src/{lib,frame,manifest,control,codec,validation}.rs
    crypto/                   # standard suite wrapper, key lifecycle, confirmation
      src/{lib,pake,keys,aead,resume,secret}.rs
    browser/                  # boundary adapters, RAII callbacks, async event bridges
      src/{lib,rtc,signal,files,sinks,clock,random,qr,visibility,clipboard}.rs
    app/                      # Leptos CSR candidate or Yew; choose one after spike
      src/{main,store,router,commands,views,components,i18n}.rs
      locales/{en,ja}.ftl
      index.html
      styles/app.css
      assets/icon.svg
    broker/                   # optional native Rust service; no file bytes
      src/{main,config,registry,admission,session,wire}.rs
    testkit/                  # deterministic clocks, transport and sink faults
  tests/{integration,fixtures,interop,playwright}/  # virtual root builds no tests/; Rust integration tests go in a member crate's tests/
  fuzz/                       # cargo-fuzz crate outside workspace (nightly): frame, invite, manifest, signal, qr, broker
  scripts/{verify-dist,build-release,verify-tag,publish-web,smoke}.sh
  docs/{architecture,protocol,privacy,security,runbook}.md
  .github/{workflows,ISSUE_TEMPLATE}/
  SECURITY.md
  CONTRIBUTING.md
  CODE_OF_CONDUCT.md
  LICENSE-MIT
  LICENSE-APACHE
  README.md
```
Name each package peerzilla-core, peerzilla-protocol, peerzilla-crypto, peerzilla-browser, peerzilla-app, peerzilla-broker, peerzilla-testkit (directory names unchanged; Rust crate identifiers use underscores, e.g. peerzilla_core). Avoid naming a crate core, which can shadow Rust’s built-in core. No native broker in wasm dependency graph. In a literal strict-only deployment, omit broker endpoint and disable automatic invitation UI by compile-time profile. Common protocol crates use pure native-testable Rust; browser layer conditional target. Use workspace lints (deny unsafe in own crates unless reviewed, clippy warnings denied on CI, document security invariants).

### Candidate dependencies (verify real versions/license/advisories/wasm compatibility)
| Purpose | Candidate | Selection gate |
|---|---|---|
| UI | Leptos CSR or Yew | wasm size, accessible native components, state lifetime |
| Browser | wasm-bindgen, wasm-bindgen-futures, web-sys, js-sys | smallest feature set, generated JS only |
| Async | futures, gloo subset or native adapter | lifecycle cancellation and bounded queues |
| Protocol | serde + reviewed CBOR library; explicit header parser | deterministic strict canonical input; fuzz |
| RNG | getrandom browser-supported wasm configuration / Web Crypto via web-sys | secure entropy, fail closed |
| Crypto | maintained standard PAKE implementation; RustCrypto hkdf, sha2, AEAD candidate; zeroize, subtle | crypto reviewer selects exact interoperable profile; no claims of audited crate by default |
| QR | qrcode, checked Rust decoder such as rqrr | camera fallback, byte/pixel caps, wasm performance |
| Localization | fluent-bundle or typed Rust catalog | key parity, plural/locale tests |
| Build | Trunk or wasm-bindgen CLI (CLI version must exactly match the locked wasm-bindgen crate) + deterministic asset script | relative base path, hashed assets, minimal glue |
| Broker | tokio, axum, rustls or reverse proxy | WSS, no persistence, bounded resources |
| Tests | proptest, wasm-bindgen-test, cargo-fuzz (needs a separately pinned nightly toolchain); Playwright only for test automation | real Safari via devices/CI service |

Do not pin guessed versions; produce reviewed lockfile in implementation. Run cargo audit and cargo deny against allowances, review licensing, advisory feeds, transitive build scripts. Separate browser features to avoid native-only deps. No client-facing manually written JS application logic. wasm-bindgen-generated JS bootstrap import is required; HTML and CSS are declarative assets, not wasm bytecode. CI and test harness may use shell/YAML/JS; confirm “pure Rust” refers to shipped business logic, not mandatory browser bootstrap.

## Core model contract (illustrative Rust types)
```rust
struct ShareId([u8; 16]);
struct RecipientId([u8; 16]);
struct FileMeta { id: u32, name: String, size: u64, mime_hint: String }
enum View { Home, Send, NewShare, Share(ShareId), Receive, ManualConnection,
    Transfer(RecipientId), Verified(RecipientId), Help }
// Coarse UI projections of the docs/04 state machines: JoinClosed = Live with joins closed;
// Pairing = Idle/Routing/Authenticating, Connecting = ICEConnecting/ChannelBinding, Ready = ReceivingReady.
enum SharePhase { Draft, Registering, Live, Degraded, JoinClosed, Closed }
enum TransferPhase { Pairing, Connecting, Reviewing, Ready, Transferring,
    Paused, Reconnecting, Verifying, Complete, Failed, Canceled }
struct Progress { accepted_total: u64, confirmed: u64, rate: Option<f64>, eta: Option<f64> }
// Actual browser File handles are held in browser adapter registry, not core.
trait Clock { fn monotonic_ms(&self) -> f64; fn wall_ms(&self) -> f64; }
```
Use opaque ID newtypes, fallible constructors; Secret types do not Debug/Serialize by default. Avoid public raw state mutation. Reducer: command + event -> validated state change + effects. Effects carry cancellation/generation token; late callbacks ignored. Each browser peer actor owns RTC closures and async writes, channel and listener handles; RAII Drop detaches callbacks and cancels tasks; close explicit, not GC-dependent. Never hold mutable store borrow across await. No Rc cycles; use weak refs; use bounded mpsc for events. Model transfer scheduler separately from UI to preserve navigation semantics. UI selects compact immutable view model; progress updates throttled. File registry holds stable ownership until share ended; do not clone full data. Worker messages transfer bounded ArrayBuffers where needed.
 
### Interfaces / boundaries
- InviteClock: rotate/revalidate, accept route by local epoch, issue/revoke. Dual-clock high-water age and fail-closed checks per doc 03; fake clock for suspension, backward shifts and drift tests.
- SignalingTransport: connect/register/renew/join/send encrypted message/close; manual adapter explicit user copy/paste. No file metadata types in broker dependencies.
- PeerFactory: create, apply verified descriptions/candidates, connection generation, channel events, buffer state; no app crypto inside browser glue.
- FileSource: metadata, read_range bounded async; read errors typed.
- ReceiveSink: reserve, begin, write(offset, bytes), seek/truncate if supported, finalize, abort; reports capability before accept.
- Codec: decode exact bounded frame, authenticate, dispatch strict state; malformed -> typed error and close.
- Estimator: observe(time_seconds, confirmed_bytes, accepted_total_bytes), freeze/reset, snapshot; pure Rust with fixture comparisons.
- Scheduler: command-driven DRR + permits, fairness, cancellation, per-peer flow/credit. File hashes incremental. 
- Localizer: stable keys + structured arguments; render text only.
- Runtime: owns ShareRegistry, active peer semaphore, admission counters, Blob reservations, timers, no disk cache.

## Build and performance
Native test all pure crates first; wasm build of only app and dependencies. Use native [profile.release] (panic = "unwind", opt-level = 3 initially) for broker and native libraries. Define separate [profile.wasm-release] inheriting release with opt-level = "s" or "z", panic = "abort", measured LTO/strip settings; invoke only for wasm32 app builds, using cargo build --profile wasm-release or a verified equivalent in the selected frontend pipeline. Cargo package overrides cannot specify panic or LTO; do not set workspace-wide abort merely to shrink WASM. Supervise broker tasks, handle request errors without panic, clean up leases on task exit, and use a process supervisor for unexpected aborts. Compare throughput before fixing optimization flags; pin wasm-opt if used. Set target budget <=1.5 MiB compressed first-load assets (stretch <=900 KiB); measured on actual browser, not toolchain assumptions. Store symbol/debug artifacts in restricted build artifacts if needed; never include user data. No npm runtime dep. Project base path /REPOSITORY/ configured by CI (no root-absolute /assets paths); hash filenames for atomic release, no service worker. Avoid global JS variables holding secrets.
