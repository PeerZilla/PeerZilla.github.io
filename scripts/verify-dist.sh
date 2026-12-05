#!/usr/bin/env bash
# Verifies a built dist/ tree: checksums, exact file allowlist, no symlinks,
# CSP and bootstrap rules, no storage APIs, and strict-profile endpoint absence.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
DIST="${1:?usage: verify-dist.sh <dist>}"
cd "$DIST"

[ -f index.html ] && [ -f SHA256SUMS ] && [ -f build-info.json ] || die "missing index.html, SHA256SUMS or build-info.json"
[ -z "$(find . -type l)" ] || die "symlinks are not allowed"
sha256_check SHA256SUMS || die "checksum mismatch"

# Every file must be listed, and match the allowlist.
listed=$(awk '{print $2}' SHA256SUMS | LC_ALL=C sort)
present=$(find . -type f ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort)
[ "$listed" = "$present" ] || die "SHA256SUMS does not list exactly the files present"
while read -r f; do
  case "$f" in
    index.html|build-info.json|.nojekyll) ;;
    peerzilla-[0-9a-f]*.wasm|peerzilla-[0-9a-f]*.js|boot-[0-9a-f]*.js|app-[0-9a-f]*.css|icon-[0-9a-f]*.svg) ;;
    *) die "unexpected file in dist: $f" ;;
  esac
done <<< "$present"

csp=$(sed -n 's/.*http-equiv="Content-Security-Policy" content="\([^"]*\)".*/\1/p' index.html)
[ -n "$csp" ] || die "CSP meta missing"
for bad in "'unsafe-inline'" "'unsafe-eval'" "*" "http:" "data:"; do
  case "$csp" in *"$bad"*) die "CSP contains $bad" ;; esac
done
case "$csp" in *"script-src 'self' 'wasm-unsafe-eval'"*) ;; *) die "CSP script-src is not self + wasm-unsafe-eval" ;; esac
[ "$(grep -c '<script' index.html)" = 1 ] || die "exactly one script tag expected"
grep -q '<script type="module" src="\./boot-[0-9a-f]*\.js"></script>' index.html || die "bootstrap must be an external module"
for ref in $(grep -o '\./[a-z]*-[0-9a-f]*\.[a-z]*' index.html boot-*.js | cut -d: -f2 | sort -u); do
  [ -f "$ref" ] || die "referenced asset missing: $ref"
done

for pat in localStorage sessionStorage indexedDB serviceWorker document.cookie innerHTML eval\( "new Function"; do
  ! grep -q "$pat" ./*.js || die "forbidden API in shipped JS: $pat"
done
! ls ./*.map >/dev/null 2>&1 || die "source maps must not ship"

profile=$(json_field build-info.json profile)
if [ "$profile" = manual-only ]; then
  ! grep -aq 'wss\?://' ./*.wasm ./*.js || die "strict manual-only build contains a ws/wss endpoint"
  case "$csp" in *"connect-src 'self';"*) ;; *) die "strict build must only connect to self" ;; esac
fi
echo "dist verified: $DIST ($profile)"
