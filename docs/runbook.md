# Operations runbook

This covers building and publishing the static site and, if the owner approves automatic pairing, running the optional broker. Nothing here has been run against production infrastructure; the owner must provision hosting, DNS and TLS.

## 1. Build profiles

| Profile | Command | Result |
|---|---|---|
| Strict, manual-only | `scripts/build-release.sh dist` | No network endpoints in the build; CSP `connect-src 'self'` |
| Automatic pairing | `PEERZILLA_BROKER_URL=wss://broker.example/ws scripts/build-release.sh dist` | CSP allows only that broker origin |
| With STUN/TURN | add `PEERZILLA_ICE_URLS=stun:…,turn:…` | Needs an owner relay decision; never embed long-lived TURN credentials |

Always run `scripts/verify-dist.sh dist` afterwards. It checks checksums, the exact file allowlist, no symlinks, CSP and bootstrap rules, the absence of storage APIs, and (for the strict profile) the absence of network endpoints.

## 2. Publishing the site

Publishing goes through `.github/workflows/release.yml` (build, push to the `web` branch, deploy with GitHub Pages in Actions mode). Before enabling it:

1. Actions, cargo-deny (0.20.2), cargo-fuzz (0.13.2) and the fuzz nightly (nightly-2026-06-23) are already pinned. When updating a pin, use a full commit SHA with the tag in a trailing comment.
2. Protect the `deployment` and `web` branches and the `github-pages` environment. The first publish creates `web` as an empty branch if it does not exist; protect it once it appears.
3. Set Pages to "GitHub Actions" as its source.
4. For signed tags, provide `PEERZILLA_ALLOWED_SIGNERS` to `scripts/verify-tag.sh`.

After a deploy, run `scripts/smoke.sh <https-url> <source-sha> <web-sha> <expected-dist-dir>`; it checks the live `build-info.json` source SHA and every asset byte-for-byte, with bounded retries.

**Rollback:** re-run the publish workflow on the last known-good `deployment` commit. Never force-push `web`.

## 3. Running the broker (automatic mode only)

```bash
cargo build --release --locked -p peerzilla-broker
PEERZILLA_BIND=127.0.0.1:8787 \
PEERZILLA_ALLOWED_ORIGINS=https://OWNER.github.io \
PEERZILLA_ALLOW_LOCALHOST=0 \
./target/release/peerzilla-broker
```

| Variable | Default | Meaning |
|---|---|---|
| `PEERZILLA_BIND` | `127.0.0.1:8787` | Listen address; keep it on loopback behind a TLS proxy |
| `PEERZILLA_ALLOWED_ORIGINS` | empty | Comma-separated exact page origins; `*` is rejected |
| `PEERZILLA_ALLOW_LOCALHOST` | `1` | **Set to `0` in production** so localhost pages cannot use the broker |
| `PEERZILLA_MAX_LIVE_SHARES` | `500` | Capacity; past it the broker answers "busy" |

Endpoints: `GET /ws` (WebSocket) and `GET /healthz` (liveness only).

Put a TLS-terminating reverse proxy in front of it, with WebSocket upgrade enabled, **access logs disabled** for these paths, and no request-body logging. The broker has no disk state; restarting it ends in-progress pairings, but transfers that are already connected continue. Automatic reconnection after a dropped connection needs the broker to be running, and only works within 10 minutes of pairing.

## 4. Incidents

- **Vulnerability:** follow [SECURITY.md](../SECURITY.md). Disable the affected service or build, patch, publish a release and an advisory. There are no stored files to recover or leak.
- **Broker abuse or overload:** lower `PEERZILLA_MAX_LIVE_SHARES` or stop the broker. Manual mode keeps working without it.
- **Protocol incompatibility:** a version mismatch fails the handshake with the generic protocol error (the app has no dedicated "update both devices" message yet); publish the fixed build and keep the version handshake fixtures.
- **TLS or credential exposure:** rotate the certificate and any TURN credentials, then redeploy.

## 5. Routine maintenance

- `cargo deny check` weekly and before each release; review any new ignore in `deny.toml` with a written reason.
- Renew TLS before it expires.
- Re-run the fuzz targets (`fuzz/README.md`) after protocol or parser changes.
- Keep `vendor/rqrr` in sync with upstream fixes (see `vendor/rqrr/PEERZILLA-PATCH.md`).
