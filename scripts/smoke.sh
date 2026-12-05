#!/usr/bin/env bash
# Post-deploy health: the live site serves the expected build-info source SHA and
# every expected asset byte-for-byte. Bounded retries; fails on mismatch.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
URL="${1:?deployed url}"
SOURCE_SHA="${2:?source sha}"
WEB_SHA="${3:?web sha}"
EXPECTED="${4:?expected dist}"
case "$URL" in https://*) ;; http://localhost*|http://127.0.0.1*) ;; *) die "deployed URL must be https" ;; esac
[ -n "${SMOKE_ALLOWED_PREFIX:-}" ] && case "$URL" in "$SMOKE_ALLOWED_PREFIX"*) ;; *) die "URL outside allowlist" ;; esac
URL="${URL%/}/"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { curl --fail --silent --show-error --max-time 20 --retry 0 -o "$2" "$URL$1"; }
ok=0
for attempt in 1 2 3 4 5 6; do
  if fetch build-info.json "$tmp/build-info.json" && [ "$(json_field "$tmp/build-info.json" source_sha)" = "$SOURCE_SHA" ]; then
    ok=1
    break
  fi
  echo "waiting for propagation (attempt $attempt)" >&2
  sleep $((attempt * 10))
done
[ "$ok" = 1 ] || die "live build-info does not report source $SOURCE_SHA"

while read -r sum file; do
  [ "$file" = .nojekyll ] && continue
  fetch "$file" "$tmp/asset" || die "cannot fetch $file"
  [ "$(sha256 "$tmp/asset" | cut -d' ' -f1)" = "$sum" ] || die "live $file differs from verified dist"
done < "$EXPECTED/SHA256SUMS"
echo "live site matches source $SOURCE_SHA (web $WEB_SHA)"
