# 09 · Test, reliability and production release gates
Release decisions are evidence-based. Every item below needs recorded passes, supported browser versions, limits and reviewer. No deployment occurred in this handoff.

## Test layers
- Native unit: state reducers, checked arithmetic, code parsing including leading zeros/fullwidth digits, ideographic spaces/fullwidth hyphens; reject other Unicode digits and punctuation, monotonic fake clock, invitation rotation 29.999/30/119.999/120s, suspension for 30m, forward/backward wall-clock adjustment, nondecreasing expiry age, late ACK and absolute broker expiry, collision, missing lease, revocation, old codes current+3 only, tie/counter wrap; ETA cases and scheduler fairness.
- Property tests: no sequence/nonce reuse under randomized pause/retry/cancel/rekey; key usage byte and record ceilings with reserved transition headroom, invalid frame sizes never allocate beyond caps, offset/credit conservation, ACK monotonicity, no data before authorization, no handles after Stop, per-share isolation, accepted total checked, l10n key parity.
- Known answer and negative tests: receiver-side cap and admission-clock traces; pre-auth stable-ID absence and role/route/session-binding replay tests; PAKE chosen suite RFC/interoperability vectors, malformed points, wrong password, confirmation tamper, context identity/role mismatch, replay/reflection, HKDF/AEAD known answers, nonce reuse rejection; manual offer/answer HMAC transcript. Independent implementation interoperates before release.
- Fuzz: header and nested payload, manifest (huge/duplicate/invalid names and sizes), invite links, QR decode and images, broker control events and state transitions; CI short runs + nightly extended runs; minimize corpus and fix any panic/OOM.
- Browser integration: two tabs real RTCDataChannels, mock broker faults only in test, real local broker and no-broker manual exchange, data checksum, zero bytes, 1 byte, exact chunk boundary +/-1, multi-file, Unicode, all byte values, 1–4 simultaneous shares and 3 receivers, UI navigation/back/forward, locale switch mid-file, stop one share unaffected others. Refresh clears; no IndexedDB/localStorage/sessionStorage/OPFS/cache/service worker/cookies from app; network inspection shows no file bytes to Pages/broker.
- End-to-end manual devices: Chrome/Edge/Firefox desktop current/previous, actual macOS Safari current/previous, actual iPhone/iPad Safari (plus iOS Chrome/Firefox as WebKit tier, doc 05), Android Chrome. Playwright WebKit useful, not proof of iOS Safari compatibility. Test screen lock, app switch, phone call, low power, rotation, file picker providers (iCloud/Files/Photos), camera denial, save dialog cancel, full disk and low memory. Test keyboard and screen readers VoiceOver, NVDA, TalkBack.
- Interop pairs: Chromium ↔ Firefox, Chromium ↔ Safari desktop, iOS ↔ desktop Chromium, iOS ↔ Android, Safari ↔ Safari, IPv4/IPv6. Use cross-device network, not only local tabs. Record direction and feature tier. Measure 100 tiny/empty files on 20–250 ms RTT, including FILE_OK/finalization boundary cost, before considering batch-wide credit.

## Failure injection
| Scenario | Expected |
|---|---|
| Sender suspends before rotation | expired code invalid, fresh registered on resume, not old timer |
| Two concurrent registrations collide | one wins, retry without displaying wrong alias |
| Broker restarts mid-transfer | active direct channel unaffected, re-registration warning |
| Wrong/expired code and malicious broker | generic failure, zero manifest/data, bounded attempts |
| MITM alters SDP or candidate | AEAD reject, fail closed |
| Data frame tamper/replay/out-of-order | reject, abort partial writer, never verified |
| ACK replay/beyond sent bound | reject and close |
| Socket disconnect/ICE restart | freeze ETA, retry, fresh keys, correct offset or safe restart |
| Cancel while write pending | cancellation generation prevents late success, no leaked writer |
| Tab back and language change | runtime unchanged, no duplicate connections |
| Tab killed or refreshed | no resume; lease TTL cleanup |
| Source removed/changed mid-transfer | typed source error, other shares unaffected unless same invalid handle |
| Blob total over cap, including verified unsaved data | refuse before accept, actionable solution; release only when references and URLs are gone |
| Final receipt lost after sink close | reconcile and resend idempotent receipt; do not rewrite finalized files |
| Queue saturation | 16 pre-auth/2 active PAKE; 8 authenticated waiting; bounded wait and explicit busy |
| Concurrent release / tag | one production run; tag uploads workflow-run artifacts only and cannot publish; failed publish after web push reconciled |
| Live build-info mismatch/asset missing | post-deploy health job fails with bounded retries; reconcile; no automatic rollback |
| Malicious broker poses as sender | one PAKE per explicit gesture; tab-wide 3/60s starts; no automatic PAKE restart; no metadata before mutual binding |
| Guessed alias across epochs | no stable share ID before confirmation, route-specific IDs; broker still sees its own mapping |
| Admission clock backward/stalled | previous failure/pending debits retained; no new budget due to clock discontinuity |
| File boundary and stale ACK | per-file credit reset, prior FILE_OK verified, stale ACK cannot grant next-file credit; zero-byte file also finalized |
| Slow recipient and fast peer | DRR fair, bounded aggregate memory |
| Empty file and all files declined | zero file verified, all declined no transfer |
| Duplicate names/path traversal | sanitized deterministic name, user-confirmed destination |
| Relay/direct policy | no relay under direct-only, honest status when relay enabled |
| QR wrong origin, malformed or camera denial | refuse unsafe navigation, manual alternative |
| Race receipt after cancel | state remains terminal, no false completed count |

## Initial performance targets (not measured)
- First load assets <=1.5 MiB compressed; interaction ready <=3s on reference midrange mobile, throttled 10 Mbps/80ms RTT.
- Direct local transfer reference: >=70% of comparable raw RTCDataChannel throughput on same endpoints; benchmark 100MiB, 1GiB and streaming 10GiB/20GiB desktop where feasible; target 20MiB/s LAN modern desktop, 4MiB/s mobile, not guaranteed throughput. Measure CPU/hash/crypto overhead and native/API copies. For mobile test 20/80/150/250 ms RTT + imposed ACK delay, 1/4/8 MiB/s rate, default vs adaptive credit and 1–2 simultaneous transfers, with disk/Blob backpressure. Use window/feedback latency as an analytical ceiling; record actual throughput, peak native/JS/Wasm memory, stalls, fairness and battery/thermal behavior. Keep aggregate caps; adjust advertised target if measurements fail.
- Protocol-owned queue budget <=16MiB desktop/8MiB handheld excluding Blob sink; peak browser memory record baseline delta, bounded independent of streaming file size; no growing live objects on 20 repeat transfers. Browser memory reporting imperfect, use OS process measurements corroborated with DevTools. Native/JS/Wasm memory may retain reserved pages; track live allocations too.
- UI update <=4Hz during transfer, input responsiveness p95 <=100ms; no long tasks >50ms repeatedly (QR scanning benchmark).
- ETA: compare against actual remaining time and naive baseline; stable test median <=20%, P90 <=50% after warmup; no false ETA on stalled connection.
- Broker load: simulate 500 live shares, four aliases each, churn of 30s, 100 joins/s burst (tune cap), bounded RSS/sockets; 99% accepted registrations in 1s under normal capacity, no file endpoints. Restart cleans state and no stale records. Abuse load separate, expected refusals.
- Long soak 8h active sharing, rotation 960 epochs, repeated joins/cancel, network transitions; no alias leaks or growing callbacks. Mobile background cannot be guaranteed; verify honest degraded states.

## Security/privacy/accessibility gate
External specialist reviews concrete protocol, crypto dependency choices, derivation, parser, broker abuse and site supply chain; resolve all high/critical findings. Run dependency/SBOM/secret scans, license check, manual penetration tests. Packet capture on controlled test networks and logs confirm absence of file data/metadata at broker; inspect developer console, browser storage and provider policy. CSP script restrictions tested; verify no malicious injection in names/locale/error. Accessibility audit WCAG 2.2 AA target, text and 3:1 required nontext control-edge contrast in both themes, 320px width and 200% zoom, keyboard navigation, focus, screen reader feedback, no reliance on color, reduced motion, EN/JA native review.
## Definition of done
All applicable R01-R21 requirements traced to tests and approved profile; profile A-only items explicitly not applicable under S, not falsely marked passed; documented exceptions automatic vs strict, explicit save caps and background limits. Build reproducible enough for provenance verification, CI release successful from deployment to web to Pages, site smoke and rollback drill pass. Two real-device cross-network successful transfers in each advertised browser tier, checksums verified; no mocks in prod. Test native broker and WASM release profiles separately, including broker task failure/lease cleanup. No known critical/high security findings. Runbook, privacy/language, release notes, operator cost/ownership and issue reporting ready. Owner approves go/no-go; no “production” label until these gates.
