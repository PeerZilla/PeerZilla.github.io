#!/usr/bin/env bash
# Creates the generated-output `web` branch on origin as a single empty orphan
# commit if it does not exist yet; does nothing if it does. Runs inside a
# checkout whose credentials may push (the publish-web job's source checkout).
# Never force-pushes: if another run creates the branch first, the push is
# rejected and the existing branch is used.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"
REPO="${1:-.}"
BRANCH="${WEB_BRANCH:-web}"

# 0 = exists, 1 = missing; any other ls-remote failure (auth, network) is fatal.
exists() {
  local rc=0
  git -C "$REPO" ls-remote --exit-code --heads origin "refs/heads/$BRANCH" >/dev/null || rc=$?
  case "$rc" in
    0) return 0 ;;
    2) return 1 ;; # --exit-code: no matching ref
    *) die "cannot query origin for branch $BRANCH (git ls-remote exit $rc)" ;;
  esac
}

if exists; then
  echo "branch $BRANCH already exists on origin"
  exit 0
fi

empty_tree=$(git -C "$REPO" hash-object -w -t tree --stdin </dev/null)
commit=$(git -C "$REPO" -c user.name="peerzilla-release" -c user.email="release@invalid" \
  commit-tree "$empty_tree" -m "Initialize $BRANCH branch for generated releases")
if git -C "$REPO" push origin "$commit:refs/heads/$BRANCH"; then
  echo "created branch $BRANCH on origin at $commit"
else
  exists || die "could not create branch $BRANCH on origin"
  echo "branch $BRANCH was created concurrently; using it"
fi
