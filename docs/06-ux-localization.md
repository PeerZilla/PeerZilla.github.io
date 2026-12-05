# 06 · UX specification and localization
Working identity: PeerZilla. Calm, trustworthy, understated; generous negative space, no rainbow gradients, unnecessary dashboards, accounts or intrusive dialogs.

## Design system
| Token | Light | Dark | Use |
|---|---|---|---|
| canvas | #F4F6F3 | #111815 | application background |
| surface | #FFFFFF | #1B2621 | cards |
| primary text | #14251C | #F0F5F1 | headlines, content |
| secondary | #52645A | #AEC0B5 | subdued copy |
| border decorative | #D5DED7 | #3C5145 | nonessential dividers/card outlines |
| border control | #75877B | #829A8B | input, outlined button, drop zone and identifying edges |
| accent | #176B4A | #83D9B0 | primary action and progress |
| accent on | #FFFFFF | #10291C | primary action text |
| accent soft | #E5F2EA | #254436 | selected state |
| danger | #A82B37 | #FF9CA6 | stop/error |
| warning | #865B04 | #F2CB76 | stalled/limited |
This document is the normative design specification; preview.html is a static illustration, not runtime component code. Use WCAG contrast verification on every actual foreground/background pair, 4.5:1 body text, 3:1 large text and necessary nontext control/focus indicators against adjacent colors; decorative lines need not meet 3:1. Do not communicate only by color. Semantic icon + wording. System font stack with Japanese fallback (system-ui, -apple-system, BlinkMacSystemFont, 'Hiragino Sans', 'Yu Gothic', sans-serif); monospace tabular digits at 30–40px on roomy screens, fluid down to 18px at 320px without overflow. Page max 1000px; primary card max 680px, overview may use full page; spacing scale 4/8/12/16/24/32/48/64; 16px base, 14px secondary; 28–40px headline, no thin text. Radius 12/20px, restrained shadows; 44px touch targets, 2px visible focus. Motion <=180ms, no shimmer/motion when reduced-motion. Dark mode via system preference, manual option only if desired, no persistence.

## Screen inventory and actions
| View | Main content | Controls and outcomes |
|---|---|---|
| Home | “Files, directly.” hero; clear no-upload text; exactly two primary tiles Send / Receive | Send opens picker workflow; Receive opens code input. EN/日本語 and Help unobtrusive top utility. Live shares badge only when active. |
| Send selection | Drop zone with icon, “Drop files here”, Browse, reviewed list/total | Remove, add files, create share. Empty/limit error inline. |
| Send overview | Share cards: label, file count/total, state, current code and rotation timer, active/completed count | New share, select, Copy, QR, stop. Collapse cards as needed; mobile stacked. |
| Share detail | Prominent 12 digits with remaining seconds + expiry progress; QR button, “Up to 3 previous codes work until they expire.” (share.overlap); list of recipient cards | Copy code, show QR/link, stop accepting new people, pause/retry/cancel per peer, Stop share. Invite persists. |
| Receive entry | One numeric input with formatted grouping, no auto connect until Continue; “Scan QR” or paste link; manual exchange alternative | Connect, scan, paste, cancel. Camera permission denied text below. |
| Connecting | “Finding sender” -> “Securing connection” -> “Connecting” (route.direct/route.relay shown once known); timeout & error with explanation | Cancel, explicit Retry with valid invitation subject to 3-start/60s cap; no automatic PAKE retry. |
| Review | authenticated file names, sizes, direct/relay status, selected total; sink capability/limits | Accept + save destination (gesture), decline, choose subset. |
| Transfer | per file & batch progress, acknowledged/written bytes, speed, ETA, status; recipient alias or sender | Pause/resume, cancel, retry. Button labels indicate consequences. |
| Verified | ✓ Verified and ready / Saved (API success), file list | Save if Blob, discard, receive another, return home. Sender still live. |
| Manual connection | two clear steps exchange offer then answer, tab-specific directions | Copy, Paste, QR if fits, regenerate for next receiver. Explain limited reach. |
| Help/privacy | modes, no storage caveats, short code risk, connection limitations, source/version | Back, GitHub link, disclosure policy. |

Mobile: single column under 640px; code can fit 320px with adaptive font/space; use safe-area paddings. Keep Back visible in all subviews, not nested scrolling. For overview show an active-share count, each card has code countdown independent. QR dialog has title, expiry, actual accessible code/copy, dismiss and focus restore. QR black/white with >=4 module quiet zone, high ECC depending density; never stylize modules to break scan. Code countdown text updated each second, screen reader announces rotation once (polite), not continuously. Avoid excessive live announcements: progress at milestone or ~10s. Use native buttons/inputs, inputmode numeric, autocomplete off, no spellcheck; accept only the separator/digit allowlist in doc 03; defer validation during IME composition; do not use type=number (leading zeros). Display file types icon mapping by extension, no previews/sensitive thumbnails.

## Status / error vocabulary
Use localized typed keys, not browser raw exception text. Technical diagnostics optional, scrub IDs/content. Root toast for copy success/failure, persistent inline error for blocking failures. For simultaneous shares label “Share 1” or user-specified local label; recipient aliases local only. Confirmation required for stop with active transfers; if user navigates back no stop prompt (state stays). Closing tab may warn only where supported, no reliance.

| Key | EN | 日本語 |
|---|---|---|
| home.title | Files, directly. | ファイルを、直接。 |
| home.subtitle | Send files between devices. No account. No file upload server. | アカウント不要。ファイルをサーバーに保存せず、端末間で送信します。 |
| action.send | Send | 送信 |
| action.receive | Receive | 受信 |
| choose.drop | Drop files here | ここにファイルをドロップ |
| choose.browse | Choose files | ファイルを選択 |
| share.new | New share | 新しい共有 |
| share.live | Ready to receive connections | 接続を待機中 |
| share.code | Share code | 共有コード |
| share.refresh | New code in {seconds}s | {seconds}秒後にコードを更新 |
| share.overlap | Up to 3 previous codes work until they expire. | 直前の最大3つのコードは有効期限まで使用できます。 |
| share.keepOpen | Keep this page open and your device awake. | このページを開いたまま、端末がスリープしないようにしてください。 |
| share.copy | Copy code | コードをコピー |
| share.qr | Show QR code | QRコードを表示 |
| share.stopJoin | Stop new recipients | 新しい受信者の受付を停止 |
| share.stop | End share | 共有を終了 |
| receive.enter | Enter 12-digit code | 12桁のコードを入力 |
| receive.scan | Scan QR code | QRコードを読み取る |
| receive.continue | Continue | 続ける |
| pair.route | Finding sender… | 送信者を探しています… |
| pair.secure | Securing connection… | 接続を認証中… |
| pair.ice | Connecting… | 接続中… |
| pair.manual | Manual connection | 手動接続 |
| route.direct | Direct encrypted connection | 暗号化された直接接続 |
| route.relay | Encrypted relay | 暗号化された中継接続 |
| transfer.accept | Accept and choose save location | 受信して保存先を選択 |
| transfer.pause | Pause | 一時停止 |
| transfer.resume | Resume | 再開 |
| transfer.cancel | Cancel transfer | 転送をキャンセル |
| transfer.progress | {done} of {total} | {total}中 {done} |
| transfer.speed | {rate}/s | {rate}/秒 |
| transfer.eta | About {duration} remaining | 残り約{duration} |
| transfer.estimating | Estimating… | 計算中… |
| transfer.verify | Verifying file… | ファイルを検証中… |
| transfer.reconnect | Reconnecting… | 再接続中… |
| transfer.complete | Verified | 検証完了 |
| transfer.ready | Verified — ready to save | 検証完了 — 保存できます |
| transfer.saved | Saved | 保存しました |
| transfer.downloadRequested | Download requested | ダウンロードを要求しました |
| transfer.recipient | Recipient {number} | 受信者 {number} |
| err.code | Code expired or connection could not be verified. Ask for a new code. | コードの有効期限が切れているか、接続を認証できませんでした。送信者に新しいコードを聞いてください。 |
| err.rate | Too many attempts. Wait before trying again. | 試行回数が多すぎます。しばらく待ってからお試しください。 |
| err.direct | A direct connection could not be established. Try another network. | 直接接続できませんでした。別のネットワークでお試しください。 |
| err.camera | Camera unavailable. Enter the code instead. | カメラを使用できません。コードを入力してください。 |
| err.browserLimit | This browser cannot safely save a file this large. | このブラウザーでは、このサイズのファイルを安全に保存できません。 |
| err.source | The source file is no longer readable. Select it again. | 元のファイルを読み取れません。再度選択してください。 |
| err.integrity | Verification failed. Do not use the partial file. | 検証に失敗しました。不完全なファイルは使用しないでください。 |
| err.disk | Could not write the file. Check free space and permissions. | ファイルを書き込めません。空き容量と権限を確認してください。 |
| err.busy | The sender is busy. Try again shortly. | 送信者は現在ほかの接続に対応しています。しばらくしてからお試しください。 |
| err.unconfirmed | Delivery could not be confirmed. The recipient may already have the file. | 受信完了を確認できませんでした。受信者がすでにファイルを受け取っている可能性があります。 |
| err.broker | Pairing is unavailable. Existing transfers may continue. | ペアリングを利用できません。進行中の転送は継続できる場合があります。 |
| action.back | Back | 戻る |
| action.retry | Retry | 再試行 |
| action.save | Save file | ファイルを保存 |
| action.discard | Discard | 破棄 |
| confirm.end | End this share and cancel active transfers? | この共有を終了し、進行中の転送をキャンセルしますか？ |

Localization use Fluent-style structured keys or Rust typed message bundles with compile/test-time key parity. Intl.NumberFormat via bindings or equivalent; IEC bytes KiB/MiB/GiB displayed consistently, localized duration, no string concatenation for grammar, set html lang dynamically. Japanese translation is working copy; native speaker and accessibility review before release. No locale persistence unless owner changes R15.
