# 02 · Architecture and critical decisions

## ADR-001: static origin versus rendezvous
A static web host can serve the same immutable app bytes to everyone; it cannot discover which open browser generated a code. ICE gathering needs offer/answer and candidate exchange between peers. A browser cannot listen for arbitrary public incoming TCP/UDP or open raw sockets, and STUN alone doesn't distribute an offer. DNS/GitHub issues/Gists, public DHT gateways, MQTT relays and WebSocket trackers used as mailboxes are backends; posting secrets to public GitHub is unacceptable. A QR with just a 12-digit code does not remove the communication requirement. Do not claim “100% backend-free one-step internet pairing.”

| Option | Mechanism | Cost / trade-off |
|---|---|---|
| S0 strict static | Manually exchange offer and answer (copy/paste or QR when size allows); host ICE candidates only; works where direct reachability permits | No application backend; limited networks, more steps |
| S1 static with public STUN | Same manual exchange, configurable STUN for discovery | External infrastructure, no application broker, no guaranteed direct route |
| A1 recommended | Ephemeral WSS broker + ICE/STUN, direct-only file channels | Broker must be operated somewhere, with abuse protection; no persistent file/metadata DB |
| A2 optional | A1 + authenticated TURN via relay fallback | Relay handles ciphertext in transit; not direct-only; bandwidth costs and metadata processing |

**Recommendation:** release S1 and A1 with explicit mode labels, once approved. No default third-party endpoint without operator agreement. S0 remains possible with ICE servers empty. A1 can be the default experience only if approved and provisioned; otherwise launch strict mode without promising short codes. Free static hosting does not guarantee a free operational broker or TURN service. A separate service can be maintained in same GitHub repo, but cannot run on GitHub Pages or GitHub Actions as a live endpoint.

## Logical system
```mermaid
flowchart LR
 P[GitHub Pages] --> A[Sender browser]
 P --> B[Receiver browser]
 A <-->|"WSS: route and encrypted signaling"| S[Volatile broker]
 B <-->|"WSS: route and encrypted signaling"| S
 A <-->|"DTLS + app AEAD: files/ACKs"| B
```
Optional STUN contacts each client for candidate discovery; optional TURN carries encrypted WebRTC frames only. GitHub Pages serves assets and source provenance, never receives file bytes. Browser APIs implement networking, disk picker and camera; Rust owns policy and interop.

### Trust boundaries
- Pages/CDN is a trusted code distributor; compromised build or site can exfiltrate data regardless of transport encryption.
- Broker sees IPs, presence, connection timing, routing aliases, QR routes, PAKE messages and sizes (public PAKE values, no password-equivalent); after authentication SDP/candidates are app-encrypted. No explicit filenames, file sizes, content, pairing password, QR secret or encryption keys; timing and relay traffic volumes may permit inference.
- Direct peer may learn network addresses. STUN sees address and timing. TURN sees routing and byte volume, not content. Browser/OS/provider logs cannot be universally disabled.
- Receiver is untrusted until pairing confirmation. A valid invitation is a bearer capability, not proof of personal identity. A recipient can save/share contents.
- Manual signaling: never transmit snapshots to an external service automatically. User's chosen copy/share medium may retain the connection payload. Warn accordingly.

## UI/lifetime model
Single document application with hash-based navigation; GitHub Pages nested repo paths work without server rewrites. Root AppStore persists across route components. File handles live in ShareRegistry; peer state lives in runtime connection supervisor, not in a rendered page. Browser back/forward changes View only. Sensitive fragment parsed once, replaced immediately with safe route; no code or secret in query or application-authored history/logs; the incoming fragment is briefly visible and browser/OS artifacts cannot be guaranteed absent. Browser refresh, tab crash, OS kill or navigation to other document destroys state (best effort teardown, no guarantee browser bfcache keeps it).
```mermaid
flowchart TD
 H[Home] --> S[Send overview]
 H --> R[Receive]
 S --> N[Select files]
 N --> L[Live share]
 S --> L
 R --> A[Pair and review]
 A --> T[Transfer]
 L --> T
```
Keep route IDs ephemeral and non-secret; invalid/stale ID redirects Home with explanation. Never serialize file references, secrets or state into history. Pagehide persisted=true: suspend scheduling, keep in-memory state if browser preserves document; pageshow: revalidate leases and connections; if not alive mark interrupted. Non-persisted pagehide: close peers and revoke leases best effort. Explicit Stop is reliable locally; broker TTL is final cleanup. Avoid relying on beforeunload (mobile often skips it).

## Connection sequence A1
1. Sender selects files; no reading full contents. Share actor generates random share ID and secrets. Registers aliases/QR routes with broker using authenticated socket ownership; broker allocates leases, collision check.
2. Receiver inputs code; route prefix only to broker; QR scans fragment locally and consumes secret. Broker forwards a join request to owning share socket; no existence disclosure until bounded admission.
3. Peers complete PAKE and mutual key confirmation over signaling transport with domain-separated role/context, described in security spec. Sender gates attempts; receiver starts only a single PAKE per explicit gesture, with its own tab-wide rate cap. Stable share ID is not sent to unauthenticated recipients; after mutual confirmation bind session IDs inside encrypted signaling (doc 03). Do not allocate WebRTC until the binding is confirmed.
4. Create fresh peer connection per receiver; offer/answer and ICE messages authenticated/encrypted using independently derived signaling keys, with renegotiation counter. Receiver applies exact authenticated SDP. ICE checks candidate pairs; both show direct or relay.
5. Open ordered reliable data channel; mutual connection-binding confirmation; encrypted manifest. Receiver chooses files and save sink; receiver credit controls data.
6. Start data frames; receiver verifies chunk order/authentication and writes, sends ACK, hash verifies and completes. Sender records receipt after authenticated verification ack. Share stays open until stopped.
7. Disconnect: retry with fresh PAKE/session key or authenticated in-memory resume; never reuse nonce/key pair. Preserve progress only when sink and file state reliable. Manual mode recovers the existing connection if possible; rebuilding requires explicit exchange, not automatic rendezvous.

## Broker interface (optional Rust service)
Implement Rust Tokio/Axum or equivalent using TLS termination controlled by operator. WSS origin allowlist exact approved Pages origin (origin not authorization), bounded JSON or CBOR control messages, input size 64 KiB max, per-socket and global quotas, no file content forwarding. Broker uses RAM HashMaps mapping alias -> socket-owned share lease, QR route -> same; join exchange mapping ephemeral receiver socket. Register batch atomically; keep old valid aliases during rotation; lease heartbeat every 10s, expiry 45s (renew each alias/QR route lease until its invitation expires or is revoked); revoke on closure, or TTL cleans up. Sender expiry uses the dual-clock fail-closed policy in doc 03. Broker maintains an independent, non-renewable per-invitation expiry of at most 120s from registration; presence lease renewal never extends invitation expiry. Registration and renewal are atomic with respect to alias ownership. Broker has no code secret.

Messages: HELLO(version); REGISTER(share_id, aliases with TTL and opaque epoch IDs, qr_routes); REGISTERED; RENEW; REVOKE; JOIN(alias/qr_route, random attempt_id); JOIN_PENDING; PAKE_1, PAKE_2, CONFIRM; SIGNAL(encrypted envelope including SESSION_BIND/ACK); CLOSE; bounded error types. Each message scoped to socket + share/attempt internally. Receiver-facing pre-auth messages expose only per-invitation and per-attempt IDs, not stable share IDs; other sockets may not update/revoke leases. Route rate limit (per socket, source subnet/IP policy and share; account for NAT/IPv6), no durable logs, no access logs containing payloads. Generic invalid-route vs invalid-secret UI; timing/enumeration side channels still possible. No payload storage beyond bounded current queues; drop on pressure, not disk spool. Backpressure per socket, max 16 broker-side pending pre-auth joins per share including at most 2 active PAKE exchanges; once authenticated remove from this queue. Separate sender-side queue holds at most 8 authenticated waiting recipients per share, subject to tab-wide active transfer caps; cap waiting time at 90s and release all allocations on timeout/cancel. Reject over-capacity with a localized busy response, never silently queue. Reject unknown or unsupported message kinds and terminate abusive sessions. No unlimited relay by arbitrary clients.

Four-digit routing alias yields 10,000 global simultaneous labels; with 4 live per share theoretical limit 2,500 shares, target 500 live shares per single broker namespace to cap occupancy near 20%. Reserve via broker; never publish unregistered alias; retry collisions, and if allocation fails show unavailable, retain previous still-valid code. QR route 128-bit random; can scale QR-only; short-code scalability will require a product decision (larger namespace, explicit shard selection, alternative grouping, or longer code). Do not split routing namespaces invisibly if it makes endpoints choose different shards. Broker restart drops all leases; peers already connected can continue; sender re-registers with fresh invitations and warns old codes invalidated. Broker alone cannot provide high availability without ephemeral cross-node coordination; no persistent DB under this design.

## Stop semantics
- Stop invitations: revoke all aliases and QR routes, preserve authenticated active peers; new shares can still be made. Already-authenticated-but-not-accepted sessions cancel unless explicitly shown.
- Stop share: revoke routes, cancel peers, abort incomplete writes, drop File handles, zeroize owned buffers where feasible.
- Receiver cancel: cancel own stream only, sender notices; other receivers unaffected.
- Sender keeps original file handles over successful transfers. File object may become unreadable if OS/file changes; read error -> fail affected file/share, ask reselect, not silently send different bytes.
