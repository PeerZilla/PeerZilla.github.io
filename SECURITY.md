# Security policy

PeerZilla has **not** had an independent security or cryptography audit. Do not rely on it for high-risk material until that review is done and published.

## Reporting a vulnerability

Report privately through GitHub's "Report a vulnerability" (private security advisories) on this repository. Do not open a public issue for a suspected vulnerability. The owner has not yet chosen a fallback security email address; until then, private advisories are the only channel.

Include the version or `build-info.json` source SHA, the browser and OS, and the smallest reproduction you can. **Never** attach real files, share codes, QR images, join links, manual offer/answer text, or recipient identifiers: even an expired code or a captured offer may be sensitive. Use synthetic files and fresh test shares.

We aim to acknowledge reports within 7 days. Fixes ship as a new release with an advisory; there is no SLA.

## Scope

In scope: the Rust/Wasm app (`crates/app`, `crates/browser`), protocol, pairing and crypto crates, the optional broker (`crates/broker`), the build and release scripts, and the generated `dist/` output (CSP, asset hashing, provenance).

Out of scope: browser and OS bugs, a user's own device compromise, denial of service by a broker you configured yourself, and TURN relays operated by third parties.

## Design properties to test against

- File bytes and file metadata travel only over the authenticated data channel, never through the broker.
- Short codes pair by PAKE (SPAKE2) with mutual key confirmation before any manifest is sent. A malicious broker gets at most one online guess per receiver attempt.
- Each data-channel generation derives fresh keys bound to both nonces, both SDPs and the generation number; a channel from a replaced generation is rejected.
- The app keeps no persistent state (no storage, cookies, IndexedDB or service worker), and the CSP allows only `'self'` plus the configured broker origin.
- The broker holds only short-lived routing state in memory and never logs payloads.

The full threat model is in [docs/03-security-privacy.md](docs/03-security-privacy.md).

## Supported versions

Only the latest published release receives fixes.
