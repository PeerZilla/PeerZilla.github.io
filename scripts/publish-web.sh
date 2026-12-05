#!/usr/bin/env bash
# Commits an exact, verified dist into a pre-initialized `web` checkout without
# force-push, and writes sha=<web commit> to $GITHUB_OUTPUT.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
DIST="$(cd "${1:?dist}" && pwd)"
WEB="$(cd "${2:?web checkout}" && pwd)"
SOURCE_SHA="${3:?source sha}"
[[ "$SOURCE_SHA" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || die "source sha must be a full commit id"
"$ROOT/scripts/verify-dist.sh" "$DIST"
[ "$(json_field "$DIST/build-info.json" source_sha)" = "$SOURCE_SHA" ] || die "dist was not built from $SOURCE_SHA"
[ -d "$WEB/.git" ] || [ -f "$WEB/.git" ] || die "$WEB is not a git checkout"
case "$WEB" in "$DIST"*|"$ROOT") die "unsafe web checkout path" ;; esac
[ "$(git -C "$WEB" rev-parse --abbrev-ref HEAD)" = web ] || die "web checkout is not on branch web"

git -C "$WEB" ls-files -z | (cd "$WEB" && xargs -0 rm -f --)
(cd "$DIST" && find . -type f | while read -r f; do mkdir -p "$WEB/$(dirname "$f")"; cp "$f" "$WEB/$f"; done)
git -C "$WEB" add -A
if git -C "$WEB" diff --cached --quiet; then
  echo "dist identical to current web commit; reusing it"
else
  git -C "$WEB" -c user.name="peerzilla-release" -c user.email="release@invalid" \
    commit -q -m "Publish $SOURCE_SHA" -m "Source: $SOURCE_SHA"
  git -C "$WEB" push origin HEAD:web
fi
(cd "$WEB" && sha256_check SHA256SUMS) || die "web tree does not match dist checksums"
sha=$(git -C "$WEB" rev-parse HEAD)
[ -n "${GITHUB_OUTPUT:-}" ] || die "GITHUB_OUTPUT unset"
echo "sha=$sha" >> "$GITHUB_OUTPUT"
echo "published web commit $sha"
