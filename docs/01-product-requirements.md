# 01 · Product requirements and scope
## Product promise
“Send directly. Leave nothing behind.” More precisely: no application-managed persistent transfer history or server-side file storage. Recipients' deliberately saved files and browser/OS/provider artifacts are outside this guarantee. No claim of anonymous use or guaranteed secure memory erasure.

### Personas
- Person moving photos from phone to laptop without an account.
- Coworker sharing a large archive with two peers; wants clear delivery confirmation.
- Family member using Safari in Japanese; needs large touch targets, obvious save action.
- Privacy-conscious user who prefers direct only, willing to exchange manual connection details.

## Requirements traceability
The release profile A is automatic mode, which **requires explicit acceptance of a signaling metadata exception**; profile S is strict static mode. A = automatic, S = static/manual, both = common, conditional = applies differently per profile as stated in the row.

| ID | Requirement / acceptance criterion | Profile |
|---|---|---|
| R01 | No file bytes or filename/size metadata at broker; encrypted WebRTC; authenticated endpoint and app encryption; packet/log inspection verifies boundary. | both |
| R02 | Core, UI, protocol, crypto, QR encode/decode in Rust targeting wasm32; only generated JS glue/native browser calls + static HTML/CSS. | both |
| R03 | Minimal responsive UI with WCAG 2.2 AA target; primary actions obvious, no onboarding wall. | both |
| R04 | Release only after integration, real device, load and security gates; no placeholder services or mocked network in release. | both |
| R05 | GitHub builds from version-pinned source in deployment branch using locked dependencies. | both |
| R06 | web branch contains exact deployable build with provenance and artifact hashes. | both |
| R07 | No backend file storage or durable application sessions; S0 no broker/STUN/TURN; S1 permits explicit STUN. A permits memory-only rendezvous; external STUN/TURN separately disclosed. | conditional |
| R08 | Home shows precisely Send and Receive primary actions; language/help/status utility controls allowed. | both |
| R09 | 12 decimal digits grouped XXX XXX XXX XXX; current code refreshes every 30s while share live. | A |
| R10 | Current and up to three immediately previous successfully issued invitations accepted, each for at most 120s from issue; no future code; earlier expiry/revocation wins. | A |
| R11 | Multiple independent recipients; sender sees per-recipient status, count of completed verified receipts; share stays eligible until stopped or tab dies. | both |
| R12 | Both endpoints show acknowledged/written bytes, throughput, time remaining, reconnecting and verification states. | both |
| R13 | In-tab navigation, browser back/forward and language changes don't destroy shares; refresh/close do. | both |
| R14 | Invite again or retry using retained File handles without selecting files again while document survives. | both |
| R15 | No localStorage, sessionStorage, IndexedDB, OPFS, Cache API, service worker, cookies or analytics; runtime only; clear on stop/destroy. | both |
| R16 | Multi-file keyboard-accessible picker always; multi-file drag/drop where supported. | both |
| R17 | Multiple independently named shares, each with own expiry, invitations, recipients, controls and source handles. | both |
| R18 | Current tested desktop Chrome/Edge/Firefox/Safari, Android Chrome, iOS Safari; feature detection; constrained save fallback. | both |
| R19 | Bounded transient queues; streaming where possible; no unbounded buffering, own error and resource limits. | both |
| R20 | EN/JA switch at all screens; number, plural and date formats localized; no reload, locale not stored. | both |
| R21 | Automatic pairing via QR high-entropy invitation; manual mode offer/answer QR only when payload fits, copy/paste always available. | conditional |

## User stories
- As a sender, choose or drop a batch, review names/total size and start a share. Code appears only after registration; copy or display QR.
- As receiver, paste or type any current-valid formatted code or scan QR; see a handshake status, authenticate, then see file list and choose destination/accept or reject.
- As sender, know a recipient has authenticated, accepted, started, progressed, finished or canceled. Display a local alias “Recipient 1”, not a claimed identity.
- Sender can pause an individual transfer, stop accepting new recipients (without interrupting existing ones), stop a share entirely, or add new share. Pause/resume only during live document lifetimes.
- Receiver can cancel a transfer, reject invite, retry transient disconnect and save verified files; never auto-open. Manual mode needs another explicit offer/answer exchange to rebuild a failed connection.
- Clicking back returns to live session overview. Home can coexist with transfers. Explicit destructive stop requires confirmation; cancel navigation does not revoke shares.
- A zero-byte file is legitimate. A share requires at least one file. Duplicate names remain individually identifiable. Zero files, directories (not supported), invalid names or oversized batches receive an actionable message.

## Scope
**v1:** multiple files, multiple active shares and recipients, drag and picker, code/QR/manual exchange, live receipts, pause/resume within tab, per-peer cancellation, streaming sink when supported, capped Blob fallback, typed failures, protocol negotiation, accessibility, bilingual UI, build/release and security audit.
**Post-v1 candidates:** offline site shell (requires explicit reconsideration of no caching), optional directory support, sender-approved join mode, optional configurable interval, durable resume only if privacy policy changes.
**Not promised:** cross-reload resume, unattended background operation on mobile, guaranteed direct connection behind all NATs, recurring code after closure, unlimited file size, malware detection, recipient identity verification independent of capability, file recall after download, secure erasure of browser memory, anonymous IP addresses.

## Initial policy and sizing (tune with evidence)
| Limit | Default |
|---|---|
| Share batch | 100 files, 20 GiB logical total if receiving streaming support |
| Individual transfer | 20 GiB streaming target; capability-limited Blob fallback |
| Active shares per tab | 4 desktop, 2 mobile |
| Active receivers per share | 3 desktop, 1 mobile; up to 8 authenticated waiting recipients per share; distinct broker pre-auth queue: at most 16 pending joins per share (2 active PAKE included); reject excess explicitly |
| Active transfer slots per tab | 4 desktop, 2 mobile (aggregate, not per share) |
| Code interval/overlap | 30s / current + 3 previous epochs |
| Negotiation deadlines | 15s PAKE; one exchange per explicit action, 3 starts/60s receiver-tab cap; 30s ICE with one bounded retry on already authenticated session |
| Retry | 3 with 1, 2, 4s jittered backoff while pages live; reconnection deadline 90s |
| Disconnect | after 10s no activity show reconnecting; after 90s terminal or explicit retry |
| Fallback in-memory receive | 64 MiB mobile, 256 MiB desktop aggregate including verified-but-unsaved Blob data; lower when measured necessary |
| Transfer details retained | until share removed or document gone; at most 32 compact live receipts per share; count all successes |
| Empty idle sharing | no arbitrary expiry while active; expire broker presence by lease and refresh only when tab running |

Use safe integer arithmetic in browser interop; reject file sizes not exactly representable. Limits are initial design budgets, not verified maximums. Make lower device policy explicit before acceptance.
