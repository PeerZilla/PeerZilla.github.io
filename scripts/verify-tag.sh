#!/usr/bin/env bash
# Verifies a release tag: SSH/GPG signature against reviewed trust roots, semver
# name matching the workspace version, and ancestry on the protected branch.
#   PEERZILLA_ALLOWED_SIGNERS  path to a reviewed ssh allowed_signers file (required)
#   DEPLOY_BRANCH              protected branch (default: deployment)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"
tag="${1:-${GITHUB_REF_NAME:-}}"
[ -n "$tag" ] || die "no tag given"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "tag $tag is not vMAJOR.MINOR.PATCH"
[ -n "${PEERZILLA_ALLOWED_SIGNERS:-}" ] && [ -f "$PEERZILLA_ALLOWED_SIGNERS" ] || die "PEERZILLA_ALLOWED_SIGNERS trust root missing (fail closed)"
[ "$(git cat-file -t "$tag")" = tag ] || die "$tag is not an annotated tag"
git -c gpg.ssh.allowedSignersFile="$PEERZILLA_ALLOWED_SIGNERS" verify-tag "$tag" || die "tag signature not trusted"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[ "v$version" = "$tag" ] || die "workspace version $version does not match $tag"
branch="${DEPLOY_BRANCH:-deployment}"
git merge-base --is-ancestor "$tag^{commit}" "origin/$branch" || die "$tag is not on origin/$branch"
echo "tag verified: $tag"
