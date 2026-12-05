# 05 · Browser compatibility and resource strategy

Rust WASM is not a replacement for browser networking, permission prompts or the filesystem. Use feature detection and real browser testing. Browser versions change; certify versions at release, not by relying on UA strings. Target current and previous major releases where feasible.

| Capability | Chromium desktop | Firefox desktop | Safari macOS / iOS | Android Chrome |
|---|---|---|---|---|
| WASM and WebRTC data channels | expected | expected | expected | expected |
| Native file picker / File.slice | expected | expected | expected; test Photos/Files sources | expected |
| Drag/drop | yes desktop | yes desktop | desktop yes; touch optional | optional |
| showSaveFilePicker + writable | feature detect, primary path | don't assume | don't assume; Blob fallback | don't assume |
| getUserMedia rear camera | permission | permission | permission, inline video | permission |
| BarcodeDetector | optional | don't assume | don't assume | optional |
| Rust QR decoder | fallback | fallback | fallback | fallback |
| Tab suspension/OS kill | possible | possible | especially mobile | possible |
| No persistent application storage | enforced | enforced | enforced | enforced |

On iOS/iPadOS, Chrome, Firefox and Edge use WebKit (outside EU alternative-engine builds); treat them as the Safari tier and test them as such.

## Receiver sink policy
1. When user selects accept/save, synchronously initiate native picker in user gesture if supported; avoid awaits before opening picker. Choose one writable destination per accepted file, or supported directory chooser with explicit permission; allow selection sequentially before/at transfer. If user denies or picker fails, show fallback choice BEFORE sending.
2. Write incrementally through FileSystemWritableFileStream (where supported), await each write and close after hash success. Never claim OS durability until API resolves; no guarantee of physical disk flush. Seek/truncate only when supported and needed for resume. Abort on cancellation; user-manage any incomplete output.
3. Else memory sink: bounded per-tab 64 MiB handheld or 256 MiB desktop initial cap; preflight aggregate selected total and current reservations before ACCEPT. Store chunks as Blob parts / bounded JS objects rather than extending one large Wasm Vec. Browsers may page large Blobs to browser-managed temporary disk storage; this is a browser artifact (doc 03), not app persistence, and does not raise the cap. One final Blob, explicit Save button invoking object URL and download; Safari may present preview/share/save-to-Files UI. File names sanitized. Do not auto-open. Test real save from iOS; tell users verified-ready vs saved. Revoke URL after download initiation has had sufficient time, and rotate a fresh URL on a later explicit save. Retain Blob only while the receiver chooses to keep it; discard releases Blob/reservation. Sender stopping a share must not silently discard a receiver’s already verified files.
4. Above memory cap without native save: do not accept. Explain “This browser cannot safely save a file of this size without temporary storage. Use a supported desktop browser or ask for a smaller file.” Split files only as user-created separate files; avoid suggesting a risky data-loss workaround.

**Reject OPFS/IndexedDB/service-worker streaming by default:** OPFS and IndexedDB are durable origin storage, violating session-only cache. Service workers and browser download emulation introduce lifecycle/caching complexity and Safari limitations; no reliable guarantee of arbitrary-size streaming downloads across all mobile browsers under strict no storage. Revisit only with explicit policy approval, never silently enable.

Memory cap includes all reserved, in-flight, and completed-but-retained Blob downloads, including object URLs and verified files awaiting save. Reserve before ACCEPT; release only when all app references/object URLs are dropped, not on receipt or download request. Limit retained file handles/metadata as well (initial cap 100 Blob files across the tab). Browser native File references can exist without reading entire file; use slice and bounded arrays. Use optional low-memory signal and conservative device policy, not solely navigator.deviceMemory (not universal). Avoid Wasm threads/SAB due to hosting headers, portable single-thread baseline; use a Rust/WASM worker for QR image decoding or hashing only if measured necessary, with bounded transfers. No two copies of full file in Wasm. Render names using text nodes.

## Lifecycle
- Display “Keep this page open and your device awake.” Optional screen wake lock feature detect, release on pause/tab hidden/cancel; browser also releases it when hidden, so re-request on visible only while a transfer is active and the user has opted into keeping the screen awake; show status/disable control, avoid repeated retry loops and release when all active transfers stop. Denied is normal. Never request it on home.
- Mobile lock, tab switching, background throttling, OS memory pressure, network type changes: page may freeze then die. On visibilitychange/pageshow apply doc 03 dual-clock fail-closed invitation expiry and revalidate broker lease; pause ETA until progress; do not run background polling loops.
- Camera uses HTTPS, getUserMedia video only, facingMode ideal environment, playsinline video, explicit start/stop, no upload. Decode 5–10 fps at <=640px preview, cap image upload pixels before decode, cleanup MediaStream tracks and object URLs. If camera unsupported or permission denied, paste link/manual input still work.
- Test IME composition and paste, fullwidth Japanese digits, U+3000 spaces and U+FF0D hyphens (exact allowlist in doc 03), touch, screen readers, virtual keyboard resize, orientation, safe area insets. Use horizontal digit groups not separate focus boxes (single input).
- Storage pressure: catch quota/disk, abort safely, free byte reservations. If source changed, mark sender source unreadable. Don’t claim cross-reload resume. Never use localStorage as “helpful” fallback.

## Network compatibility
ICE candidate exchange may include mDNS host and server-reflexive candidates. LAN isolation, corporate firewall, CGNAT and symmetric NAT can block direct connections; no way to guarantee direct-only internet transfers. In A1 use configured STUN when approved and explicitly report direct ICE outcome. For A2, configure relay with expiring credentials, TLS/UDP/TCP choices as available, bounded bandwidth; show “Encrypted relay”, allow direct-only setting, never silently switch privacy policy. Test mobile hotspot, Wi-Fi, cellular, VPN, IPv6, mixed networks and restricted enterprise network.
