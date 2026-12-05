# PeerZilla

Send files directly from one browser to another. No account, no upload server, no ads, analytics or third-party scripts, and no cookies or browser storage.

> [!WARNING]
> **Early development, not ready for real use.** The code builds and its tests pass, but it has had no independent security audit, and transfers have only been tested between two tabs of a Chromium-based browser on one machine. It has not been tested on Safari, Firefox or real phones, and there is no public deployment yet. Don't rely on it for sensitive files. See [IMPLEMENTATION.md](IMPLEMENTATION.md) for exactly what has been verified.

## How it works

The sender chooses files and creates a share. A receiver connects to it, and the files travel over a WebRTC data channel straight from the sender's tab to the receiver's tab. The sender's open tab is the only source: closing it ends every share. Received files stay in the tab's memory until saved, or are written straight to disk where the browser supports it.

There are two ways to connect, chosen when the site is built:

- **Manual (default build).** The two browsers swap connection text by hand, for example by copy and paste. No server is involved beyond the static page.
- **Automatic (optional broker).** A small signaling server, [`crates/broker`](crates/broker), lets the receiver type a 12-digit code that rotates every 30 seconds, or scan a QR code. The broker keeps state only in memory and never sees file data, file names or the secret part of the code. Codes and QR pairing exist only in builds configured with a broker URL, and there is no public broker yet.

Pairing uses a password-authenticated key exchange (SPAKE2), and file data is encrypted end to end on top of WebRTC's own transport encryption. The design is in [docs/03-security-privacy.md](docs/03-security-privacy.md); it has not been independently reviewed.

Other features:

- Several independent shares at once, each with multiple recipients, without choosing the files again.
- Automatic reconnect and resume after a dropped connection (automatic mode only).
- English and Japanese interface.
- Written in Rust and compiled to WebAssembly. The site is static files suitable for GitHub Pages, with a strict Content Security Policy.

### Limits

| | Desktop | Mobile |
|---|---|---|
| Active shares | 4 | 2 |
| Recipients per share at once | 3 | 1 |
| Received file held in memory (when the browser can't stream to disk) | 256 MiB | 64 MiB |

Each share holds at most 100 files and 20 GiB in total. These are initial policy values, not benchmark results.

### Known limitations

- The default build configures no STUN or TURN servers, so devices connect only when they are on the same network and that network lets them find each other by multicast DNS. Phones on mobile data, or devices on different Wi-Fi networks, cannot connect to each other.
- Mobile browsers may pause or end a transfer when the screen locks or the browser goes to the background. Keep the page open.
- Manual mode does not resume after a dropped connection.

## Building from source

Install the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) and `wasm-bindgen-cli` at the version locked in `Cargo.lock` (setup details are in [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
cargo install wasm-bindgen-cli --locked --version 0.2.128
```

Build and check the static site. The build script also runs formatting, lint and test checks first:

```bash
scripts/build-release.sh dist && scripts/verify-dist.sh dist
```

Serve `dist/` from `http://localhost` with any static file server, for example:

```bash
python3 -m http.server 8765 --bind 127.0.0.1 --directory dist
```

To try code pairing locally, run the broker and build against it as described in [CONTRIBUTING.md](CONTRIBUTING.md). Production build profiles, publishing and broker operation are in [docs/runbook.md](docs/runbook.md).

## Repository layout

| Path | Contents |
|---|---|
| `crates/core` | Platform-independent rules: limits, invitation codes, admission, scheduler, ETA |
| `crates/protocol` | Wire format: frames, control messages, file manifest, broker signaling |
| `crates/crypto` | SPAKE2 pairing, key schedule, encrypted records, manual-mode authentication |
| `crates/browser` | Browser adapters: WebRTC, WebSocket, files, save sinks, QR |
| `crates/app` | The web app: pairing, send and receive engines, views, translations |
| `crates/broker` | Optional memory-only signaling broker |
| `crates/testkit` | Deterministic clocks, randomness and faults for tests |
| `fuzz/` | Fuzz targets; see [fuzz/README.md](fuzz/README.md) |
| `scripts/` | Build, verification, publishing and smoke-test scripts |
| `vendor/rqrr` | QR decoder with a local crash fix; see [PEERZILLA-PATCH.md](vendor/rqrr/PEERZILLA-PATCH.md) |
| `examples/` | Python reference models of the ETA estimator and invitation rules, with tests (`cd examples && python3 -m unittest`) |

## Documentation

| Document | Contents |
|---|---|
| [IMPLEMENTATION.md](IMPLEMENTATION.md) | Current status, verified results and open work |
| [docs/01-product-requirements.md](docs/01-product-requirements.md) | Requirements, acceptance criteria and scope |
| [docs/02-architecture.md](docs/02-architecture.md) | Architecture options, system boundaries and data flow |
| [docs/03-security-privacy.md](docs/03-security-privacy.md) | Threat model and pairing design |
| [docs/04-transfer-protocol.md](docs/04-transfer-protocol.md) | Wire protocol, recovery, flow control and ETA |
| [docs/05-browser-compatibility.md](docs/05-browser-compatibility.md) | Browser, mobile and storage support |
| [docs/06-ux-localization.md](docs/06-ux-localization.md) | Interaction design and English/Japanese text |
| [docs/11-references.md](docs/11-references.md) | Standards and references |
| [docs/privacy.md](docs/privacy.md) | What each party (site host, broker, peers) can and can't see |
| [docs/runbook.md](docs/runbook.md) | Building, publishing and running the broker |
| [engineering/07-rust-repository.md](engineering/07-rust-repository.md) | Workspace design and dependencies |
| [engineering/08-ci-release-operations.md](engineering/08-ci-release-operations.md) | Branches, CI and release process |
| [engineering/09-test-release-gates.md](engineering/09-test-release-gates.md) | Test plan and release criteria |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the checks every change must pass, and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security and privacy

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues. What the app does and doesn't collect is in [docs/privacy.md](docs/privacy.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
