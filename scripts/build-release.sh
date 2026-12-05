#!/usr/bin/env bash
# Builds dist/ from the locked workspace: wasm-release profile, matching
# wasm-bindgen glue, content-hashed assets, CSP meta, build-info.json, SHA256SUMS.
#
# Deployment profile (compile time):
#   PEERZILLA_BROKER_URL  wss://… broker endpoint; unset = strict manual-only build
#   PEERZILLA_ICE_URLS    comma-separated stun:/turn: URLs; unset = host candidates only
#   SOURCE_SHA            source commit recorded in build-info (default: git HEAD)
#   SKIP_CHECKS=1         skip fmt/clippy/tests (local iteration only; never in CI)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/dist}"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

if [ -n "${PEERZILLA_BROKER_URL:-}" ]; then
  case "$PEERZILLA_BROKER_URL" in
    wss://*) ;;
    ws://localhost[:/]*|ws://127.0.0.1[:/]*) echo "note: local development broker $PEERZILLA_BROKER_URL" >&2 ;;
    *) die "PEERZILLA_BROKER_URL must be wss:// (ws:// only for localhost)" ;;
  esac
fi

wb_lock=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)
wb_cli=$(wasm-bindgen --version | awk '{print $2}')
[ -n "$wb_lock" ] && [ "$wb_lock" = "$wb_cli" ] || die "wasm-bindgen CLI $wb_cli does not match locked crate $wb_lock"

if [ "${SKIP_CHECKS:-0}" != 1 ]; then
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo clippy -p peerzilla-app -p peerzilla-browser --target wasm32-unknown-unknown --locked -- -D warnings
  cargo test --workspace --locked
fi

lock_before=$(sha256 Cargo.lock | cut -d' ' -f1)
cargo build --locked --target wasm32-unknown-unknown -p peerzilla-app --profile wasm-release
[ "$(sha256 Cargo.lock | cut -d' ' -f1)" = "$lock_before" ] || die "Cargo.lock changed during build"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
wasm-bindgen --target web --no-typescript --out-dir "$tmp" --out-name peerzilla \
  target/wasm32-unknown-unknown/wasm-release/peerzilla_app.wasm

rm -rf "$OUT"
mkdir -p "$OUT"
hashed() { # src prefix ext -> copies to OUT with a content hash, prints the name
  local name
  name="$2-$(sha256 "$1" | cut -c1-16).$3"
  cp "$1" "$OUT/$name"
  echo "$name"
}
wasm=$(hashed "$tmp/peerzilla_bg.wasm" peerzilla wasm)
glue=$(hashed "$tmp/peerzilla.js" peerzilla js)
css=$(hashed crates/app/styles/app.css app css)
icon=$(hashed crates/app/assets/icon.svg icon svg)
printf 'import init from "./%s";\ninit({ module_or_path: new URL("./%s", import.meta.url) });\n' "$glue" "$wasm" > "$tmp/boot.js"
boot=$(hashed "$tmp/boot.js" boot js)

connect="'self'"
if [ -n "${PEERZILLA_BROKER_URL:-}" ]; then
  connect="$connect $(printf '%s' "$PEERZILLA_BROKER_URL" | sed -E 's#^(wss?://[^/]+).*#\1#')"
fi
csp="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src $connect; base-uri 'none'; form-action 'none'; object-src 'none'; worker-src 'none'; manifest-src 'none'"
sed -e "s|__CSP__|$csp|" -e "s|__CSS__|./$css|" -e "s|__ICON__|./$icon|" -e "s|__BOOT__|./$boot|" \
  crates/app/index.html > "$OUT/index.html"
grep -q '__[A-Z]*__' "$OUT/index.html" && die "unreplaced placeholder in index.html"
touch "$OUT/.nojekyll"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
source_sha="${SOURCE_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
profile=manual-only
[ -n "${PEERZILLA_BROKER_URL:-}" ] && profile=broker
ice_count=0
[ -n "${PEERZILLA_ICE_URLS:-}" ] && ice_count=$(printf '%s' "$PEERZILLA_ICE_URLS" | tr ',' '\n' | grep -c .)
cat > "$OUT/build-info.json" <<JSON
{
  "name": "peerzilla",
  "version": "$version",
  "source_sha": "$source_sha",
  "profile": "$profile",
  "broker": "${PEERZILLA_BROKER_URL:-}",
  "ice_servers": "$ice_count",
  "rustc": "$(rustc -V)",
  "wasm_bindgen": "$wb_cli",
  "cargo_lock_sha256": "$lock_before"
}
JSON

(cd "$OUT" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | while read -r f; do sha256 "$f"; done > SHA256SUMS)
echo "dist ready: $OUT ($profile)"
