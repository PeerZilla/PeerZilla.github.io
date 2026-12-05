# Privacy statement

PeerZilla sends files directly from one browser tab to another. This statement describes what the software does. It cannot describe what your network, browser, hosting provider or a broker operator does outside the software; read their terms too.

## What PeerZilla never does

- No accounts, analytics, telemetry, ads or third-party scripts.
- No upload server: file contents and file names never pass through the website host or the broker.
- No persistence: the app does not use local storage, session storage, cookies, IndexedDB, Cache Storage or a service worker. Closing the tab ends every share and transfer. Received files stay in the tab's memory until you save or discard them, unless you chose to stream them straight to disk.

## Who can see what

| Party | Can see | Cannot see |
|---|---|---|
| Website host (GitHub Pages) | Your IP address and normal request headers when the page and its assets load | Codes, files, file names, transfers |
| Broker (automatic mode only) | Both devices' IP addresses, connection times, a random share identifier, a short routing alias, encrypted pairing and connection messages, message sizes and timing | The 8-digit secret, file names, file sizes, file contents (pairing is a PAKE; connection details are encrypted after pairing) |
| STUN server (only if configured at build time) | Your IP address when connections are set up | Everything else |
| TURN relay (only if configured at build time) | Both IP addresses and the encrypted data stream's size and timing | File contents (the data channel is end-to-end encrypted) |
| The other device | Your IP address (direct connections expose it), file list and contents you chose to send | Other recipients of the same share |
| Your network operator | That you connected to the site, broker and the other device, plus traffic volume | File contents |

The default build is **direct-only**: no STUN or TURN servers are configured, so connections succeed only where the two devices can reach each other directly (for example on the same network). The page says whether a connection is direct or relayed.

## Broker retention

The broker keeps routing state only in memory: invitations expire within 2 minutes, unauthenticated join attempts after 90 seconds, and authenticated attempts after 10 minutes. It writes nothing to disk and logs only startup and fatal errors, never payloads or addresses. Its operator must also disable access logs on any reverse proxy in front of it; [runbook.md](runbook.md) explains how. Hosting providers may keep their own network logs, which this project cannot control.

## Manual mode

Manual mode uses no broker. You copy connection text between devices yourself. That text contains IP addresses and must be treated as sensitive until it expires.

## Clipboard and camera

Copying a code or link puts it on your system clipboard, where other apps or clipboard history may keep it. The QR scanner uses the camera only while the scanner is open, and processes frames in the tab.
