# Implementation status

PeerZilla is implemented as specified in `docs/` and `engineering/`, as far as can be done without the owner's decisions and external infrastructure. It is **not** production-ready: it has had no independent security review and has not been tested on real phones or Safari.

## What exists

| Area | Location |
|---|---|
| Domain rules: limits, invitations, admission, scheduler, ETA, i18n | `crates/core` |
| Wire protocol: frames, CBOR control messages, manifest, broker signaling | `crates/protocol` |
| Crypto: SPAKE2 pairing, HKDF key schedule, AEAD records, manual-mode HMAC | `crates/crypto` |
| Browser adapters (WebRTC, WebSocket, files, sinks, timers, QR) | `crates/browser` |
| App: transfer engines with resume, pairing, send/receive runtimes, views (English and Japanese) | `crates/app` |
| Optional memory-only broker (WSS signaling, no file data) | `crates/broker` |
| Deterministic clocks, RNG and sink faults for tests | `crates/testkit` |
| Fuzz targets: frame, invite, manifest, signal, qr, broker | `fuzz/` |
| Build, verify, tag, publish and smoke scripts | `scripts/` |
| CI and release workflows, actions pinned to full commit SHAs | `.github/workflows/` |
| Governance and operations docs | `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `LICENSE-*`, `docs/privacy.md`, `docs/runbook.md` |

`vendor/rqrr` is rqrr 0.11.0 with a patch that turns a panic on crafted QR images into an error (found by fuzzing; see `vendor/rqrr/PEERZILLA-PATCH.md`).

## Build and run

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and [docs/runbook.md](docs/runbook.md) for build profiles and the broker. In short:

```bash
scripts/build-release.sh dist && scripts/verify-dist.sh dist
```

## Verified on 5 December 2026

- `cargo fmt --check`, native clippy and wasm32 clippy with `-D warnings`: clean.
- `cargo test --workspace --locked`: 172 tests pass (core 64, crypto 30, app 30, protocol 28, broker 14 + 3, testkit 3).
- `cargo deny check`: advisories, bans, licenses and sources ok. One advisory, RUSTSEC-2026-0620, is ignored with a written reason in `deny.toml` (it affects a nightly-only AVX-512 backend that this build does not use).
- All six fuzz targets ran clean after the rqrr patch. The CI pins (nightly-2026-06-23, cargo-fuzz 0.13.2) were installed locally and replay the QR regression and fuzz cleanly.
- Workflow actions are pinned to full commit SHAs resolved on 5 December 2026: checkout v7.0.1, upload-artifact v7.0.2, download-artifact v8.0.2, configure-pages v6.0.0, upload-pages-artifact v5.0.0 and deploy-pages v5.0.1. Every input the workflows pass exists in those versions. The workflows have not yet run on GitHub.
- Both build profiles (strict manual-only, and automatic pairing with a local broker) build and pass `scripts/verify-dist.sh`.
- In-browser end-to-end tests (Chromium-based browser pane, two tabs, one machine):
  - Manual offer/answer transfer: verified.
  - Broker code pairing transfer: verified.
  - QR link route and QR image decoding.
  - Wrong-code error and the Japanese locale.
  - Automatic reconnect: the data channel was forcibly closed at 8.4 MiB of a 24 MiB file. The app showed "Reconnecting…", negotiated a new key generation over the broker, resumed from the receiver's committed offset and verified the file.
  - No console errors.
- Two simulated devices (`scripts/e2e/two-hosts.sh`): each side runs in its own Linux network namespace with its own Chromium, so the peers reach each other only over the simulated network. This found that manual mode failed on real devices; the fixes are listed below. Results with the fixes, manual-only build:
  - Same LAN: transfer verified.
  - Same LAN, answer handed back after 75 s: transfer verified. Before the fix this never connected.
  - Same LAN with multicast DNS blocked: the sender shows "A direct connection could not be established" after 30 s. Before, both sides waited forever.
  - Two networks behind NAT: fails with that error without STUN. A build with a STUN server (`PEERZILLA_ICE_URLS`) transferred 300 KiB and 64 MiB files with matching checksums, with endpoint-independent NAT on both sides.
  - Receiver left waiting: shows the error when the sender's offer expires (10 min + 30 s), and Retry starts over.

## Fixed after first deployment (manual mode)

- The receiver closed its connection 60 s after creating the answer, although offers are valid for 10 minutes. Handing the answer back by hand usually takes longer, so manual transfers between two devices almost never connected. The receiver now waits until the offer expires.
- Neither side reported a connection that could not be made: the sender showed "Connecting…" and the receiver "Waiting for the other device…" forever. ICE failure is now detected on both sides, the sender gives up 30 s after Connect, and the receiver shows the error with Retry (and Cancel while waiting).
- Every offer and answer waited the full 8 s gathering timeout, because browsers often never report gathering as complete. Gathering now ends 0.6 s after the needed candidates arrive (about 1.5 s per side).
- An offer without any network candidate (offline, no default route) left the share on "Preparing offer…"; it now fails with the connection error.

## Known limitations

- Manual mode does not resume after a dropped connection; the spec does not promise it.
- Automatic reconnect needs the broker. It works only within 10 minutes of pairing (the broker's signaling timeout), with at most 3 retries per drop.
- A protocol version mismatch shows the generic protocol error rather than a dedicated "update both devices" message.
- The default build is direct-only (no STUN/TURN). Devices connect only if both are on the same network and can resolve each other's multicast DNS (`.local`) names, which guest, office and some phone networks block. Devices on different networks cannot connect without STUN, and without TURN where either side has a symmetric NAT.

## Needs the owner or outside parties

1. **Decisions:**
   - network mode: strict manual-only or broker-assisted
   - relay policy: whether to use STUN and TURN
   - product name and trademark check
   - confirm the MIT OR Apache-2.0 license
   - security contact address
2. **Independent cryptography and security audit** of `crates/crypto`, the pairing flow and the resume key schedule.
3. **Real-device testing:** Safari on macOS and iOS, Android Chrome, Firefox, low-memory phones, background tabs and very large files.
4. **Infrastructure:**
   - provision the broker host, TLS and a no-logging reverse proxy
   - create the GitHub repository with the `deployment` branch (the first publish creates `web`), protected environments `release-web` and `github-pages`, and `.github/allowed_signers` for tag verification
   - configure Pages in Actions mode, then deploy and run `scripts/smoke.sh`
