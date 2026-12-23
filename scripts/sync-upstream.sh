#!/usr/bin/env bash
# Copyright 2026 Tiath — DBX Team Edition
# SPDX-License-Identifier: Apache-2.0
#
# History-free 3-way Vendor-Drop upstream synchronization script.
#
# Why this exists:
#   `Tiath/dbx-team` uses a clean Vendor-Drop baseline on `main` so `main` only
#   contains commits packaged/authored by DBX Team Edition maintainers. Running
#   a plain `git merge upstream-main` would attach upstream's 11,000+ historical
#   parent commits back onto `main`.
#
#   Instead, this script:
#   1. Fetches `upstream/main` and fast-forwards the standalone `upstream-main`
#      tracking branch.
#   2. Reads the previous synced upstream SHA from `.upstream-baseline`.
#   3. Synthesizes an ephemeral single-parent tree delta (`BASE_SHA -> TARGET_SHA`)
#      and applies Git's native `merge-ort` 3-way merge (`git cherry-pick -n`)
#      into your working tree WITHOUT setting `MERGE_HEAD` or importing upstream
#      commit history.
#   4. Updates `.upstream-baseline` so your resulting `git commit` is a clean
#      single-parent commit on `main` (or your sync worktree branch).
#
# Usage:
#   ./scripts/sync-upstream.sh --check                 # Non-destructive conflict & commit preview
#   ./scripts/sync-upstream.sh                         # Fetch upstream & apply 3-way vendor sync
#   ./scripts/sync-upstream.sh --push-upstream-branch  # Also push updated `upstream-main` to `origin`

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

BASELINE_FILE="$REPO_ROOT/.upstream-baseline"
if [[ ! -f "$BASELINE_FILE" ]]; then
  echo "Error: missing $BASELINE_FILE" >&2
  exit 1
fi

# shellcheck disable=SC1090
source "$BASELINE_FILE"

CHECK_ONLY="false"
DO_FETCH="true"
PUSH_UPSTREAM_BRANCH="false"
OVERRIDE_BASE=""
TARGET_REF=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      CHECK_ONLY="true"
      shift
      ;;
    --no-fetch)
      DO_FETCH="false"
      shift
      ;;
    --push-upstream-branch)
      PUSH_UPSTREAM_BRANCH="true"
      shift
      ;;
    --base)
      OVERRIDE_BASE="${2:?--base requires a commit SHA}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      TARGET_REF="$1"
      shift
      ;;
  esac
done

BASE_SHA="${OVERRIDE_BASE:-$UPSTREAM_COMMIT}"

if ! git remote get-url upstream >/dev/null 2>&1; then
  git remote add upstream "$UPSTREAM_REPO"
  git remote set-url --push upstream DISABLED
fi

if [[ "$DO_FETCH" == "true" ]]; then
  echo "==> Fetching upstream ($UPSTREAM_REPO $UPSTREAM_BRANCH)..."
  git fetch --no-tags upstream "$UPSTREAM_BRANCH"
  CURRENT_BRANCH="$(git symbolic-ref --short -q HEAD || true)"
  if [[ "$CURRENT_BRANCH" != "upstream-main" ]]; then
    git branch -f upstream-main "upstream/$UPSTREAM_BRANCH" >/dev/null 2>&1 || true
  fi
  if [[ "$PUSH_UPSTREAM_BRANCH" == "true" ]] && git remote get-url origin >/dev/null 2>&1; then
    echo "==> Syncing standalone branch origin/upstream-main..."
    git push origin "upstream/$UPSTREAM_BRANCH:refs/heads/upstream-main"
  fi
fi

if [[ -z "$TARGET_REF" ]]; then
  if git show-ref --verify --quiet "refs/remotes/upstream/$UPSTREAM_BRANCH"; then
    TARGET_REF="upstream/$UPSTREAM_BRANCH"
  elif git show-ref --verify --quiet "refs/heads/upstream-main"; then
    TARGET_REF="upstream-main"
  else
    echo "Error: neither upstream/$UPSTREAM_BRANCH nor upstream-main exists locally." >&2
    exit 1
  fi
fi

if ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then
  echo "==> Fetching missing baseline commit $BASE_SHA from upstream..."
  git fetch --no-tags upstream "$BASE_SHA"
fi

TARGET_SHA="$(git rev-parse "${TARGET_REF}^{commit}")"

if [[ "$BASE_SHA" == "$TARGET_SHA" ]]; then
  echo "==> Already up to date with upstream ($BASE_SHA)."
  exit 0
fi

COMMIT_COUNT="$(git rev-list --count "${BASE_SHA}..${TARGET_SHA}" 2>/dev/null || echo "?")"
echo "==> Upstream delta: ${BASE_SHA:0:9}..${TARGET_SHA:0:9} (${COMMIT_COUNT} new commits)"
git log --oneline -n 15 "${BASE_SHA}..${TARGET_SHA}" || true
if [[ "$COMMIT_COUNT" != "?" && "$COMMIT_COUNT" -gt 15 ]]; then
  echo "    ... ($((COMMIT_COUNT - 15)) earlier commits omitted)"
fi

if [[ "$CHECK_ONLY" == "true" ]]; then
  echo "==> Running in-memory 3-way conflict check against HEAD..."
  SYNTH_BASE="$(git commit-tree "${BASE_SHA}^{tree}" -m "ephemeral merge-base ${BASE_SHA:0:9}")"
  SYNTH_OURS="$(git commit-tree "HEAD^{tree}" -p "$SYNTH_BASE" -m "ephemeral ours")"
  SYNTH_THEIRS="$(git commit-tree "${TARGET_SHA}^{tree}" -p "$SYNTH_BASE" -m "ephemeral theirs")"
  set +e
  MERGE_OUT="$(git merge-tree --write-tree --messages "$SYNTH_OURS" "$SYNTH_THEIRS" 2>&1)"
  MERGE_RC=$?
  set -e
  if [[ $MERGE_RC -eq 0 ]]; then
    echo "==> Clean 3-way merge! Zero conflicts detected."
  else
    echo "==> Conflicts detected (working tree untouched):"
    echo "$MERGE_OUT" | grep -E "^(CONFLICT|Auto-merging)" || echo "$MERGE_OUT"
    exit 1
  fi
  exit 0
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: working tree has uncommitted changes. Commit or stash them first." >&2
  exit 1
fi

SYNTH_COMMIT="$(git commit-tree "${TARGET_SHA}^{tree}" -p "${BASE_SHA}" -m "upstream vendor delta ${BASE_SHA:0:9}..${TARGET_SHA:0:9}")"

write_updated_baseline() {
  cat > "$BASELINE_FILE" <<EOF
# Copyright 2026 Tiath — DBX Team Edition (Apache-2.0)
# Tracks the exact upstream t8y2/dbx commit last synchronized into this branch
# so \`./scripts/sync-upstream.sh\` performs history-free 3-way merges without
# linking upstream's historical commit graph into \`main\`.
UPSTREAM_REPO=${UPSTREAM_REPO}
UPSTREAM_BRANCH=${UPSTREAM_BRANCH}
UPSTREAM_COMMIT=${TARGET_SHA}
EOF
  git add "$BASELINE_FILE"
}

echo "==> Applying history-free 3-way vendor merge into working tree..."
set +e
git cherry-pick --no-commit "$SYNTH_COMMIT"
PICK_RC=$?
set -e

# Ensure CHERRY_PICK_HEAD is cleared if git left one on conflict so `git commit` stays 100% clean
rm -f "$(git rev-parse --git-path CHERRY_PICK_HEAD)" "$(git rev-parse --git-path MERGE_MSG)" 2>/dev/null || true

write_updated_baseline

SUGGESTED_MSG="chore(sync): sync upstream t8y2/dbx ${BASE_SHA:0:9}..${TARGET_SHA:0:9} (${COMMIT_COUNT} commits)"

if [[ $PICK_RC -eq 0 ]]; then
  echo "==> Clean 3-way sync applied and staged (.upstream-baseline updated to ${TARGET_SHA:0:9})."
  echo "    Review changes and commit with:"
  echo "    git commit -m \"$SUGGESTED_MSG\""
else
  echo "==> 3-way sync applied with conflicts in:"
  git diff --name-only --diff-filter=U | sed 's/^/      - /'
  echo ""
  echo "    Resolve the conflicted files (note: keep Team README.md / README.zh-CN.md via:"
  echo "      git checkout --ours README.md README.zh-CN.md && git add README.md README.zh-CN.md),"
  echo "    stage resolved files with 'git add', then commit a single-parent sync commit:"
  echo "      git commit -m \"$SUGGESTED_MSG\""
  exit 1
fi
