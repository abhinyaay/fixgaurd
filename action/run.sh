#!/usr/bin/env bash
# FixGuard GitHub Action: scan, write the job summary, comment on the pull
# request, and record the exit code for the final step. Always exits 0 itself
# so the SARIF upload step can still run.
set -uo pipefail

CLI="${FIXGUARD_CLI:-$GITHUB_ACTION_PATH/dist/cli/cli.js}"
TARGET="${INPUT_PATH:-.}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
CHANGED="${INPUT_CHANGED:-auto}"
SARIF="${INPUT_SARIF_FILE:-fixguard.sarif}"
OUT="${GITHUB_OUTPUT:-/dev/null}"
WORK="${RUNNER_TEMP:-$(mktemp -d)}"
SUMMARY_FILE="$WORK/fixguard-summary.md"
JSON_FILE="$WORK/fixguard-run.json"

fg() { node "$CLI" "$@"; }

is_pr=false
case "${GITHUB_EVENT_NAME:-}" in pull_request|pull_request_target) is_pr=true ;; esac

# Which files to report
ref=""
case "$CHANGED" in
  auto|true)
    if $is_pr && [ -n "${GITHUB_BASE_REF:-}" ]; then ref="origin/$GITHUB_BASE_REF"; fi ;;
  false|none|"") ;;
  *) ref="$CHANGED" ;;
esac

if [ -n "$ref" ] && [ "${ref#origin/}" != "$ref" ]; then
  branch="${ref#origin/}"
  # --changed compares with the merge-base, which needs the history
  if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = "true" ]; then
    git fetch --quiet --no-tags --unshallow origin || true
  fi
  git fetch --quiet --no-tags origin "+refs/heads/$branch:refs/remotes/origin/$branch" || true
fi

args=(scan "$TARGET" --ci --fail-on "$FAIL_ON" --format sarif --output "$SARIF")
[ -n "$ref" ] && args+=(--changed "$ref")

echo "::group::fixguard ${args[*]}"
fg "${args[@]}"
code=$?
echo "::endgroup::"

findings=0
if [ "$code" -ne 2 ] && fg report "$TARGET" --format summary --output "$SUMMARY_FILE" >/dev/null 2>&1; then
  fg report "$TARGET" --format json --output "$JSON_FILE" >/dev/null 2>&1 \
    && findings=$(node -p "require(process.argv[1]).findings.length" "$JSON_FILE" 2>/dev/null || echo 0)
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$SUMMARY_FILE" >> "$GITHUB_STEP_SUMMARY"
else
  printf '<!-- fixguard-summary -->\n### ⚠️ FixGuard could not complete the scan\n\nSee the job log for details.\n' > "$SUMMARY_FILE"
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$SUMMARY_FILE" >> "$GITHUB_STEP_SUMMARY"
fi

# Pull request comment: update ours if it exists; only create one when there is something to say
if [ "${INPUT_COMMENT:-true}" = "true" ] && $is_pr && [ -n "${GH_TOKEN:-}" ]; then
  pr=$(node -p "(require(process.argv[1]).pull_request || {}).number || ''" "${GITHUB_EVENT_PATH:-/dev/null}" 2>/dev/null || true)
  if [ -n "$pr" ]; then
    existing=$(gh api "repos/$GITHUB_REPOSITORY/issues/$pr/comments" --paginate \
      --jq '.[] | select(.body | contains("<!-- fixguard-summary -->")) | .id' 2>/dev/null | head -n 1)
    if [ -n "$existing" ]; then
      gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$existing" -F "body=@$SUMMARY_FILE" >/dev/null \
        || echo "::warning::FixGuard could not update its pull request comment (needs pull-requests: write)"
    elif [ "$findings" -gt 0 ] || [ "$code" -eq 2 ]; then
      gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$pr/comments" -F "body=@$SUMMARY_FILE" >/dev/null \
        || echo "::warning::FixGuard could not comment on the pull request (needs pull-requests: write)"
    fi
  fi
fi

{
  echo "exit-code=$code"
  echo "findings=$findings"
  [ -f "$SARIF" ] && echo "sarif-file=$SARIF"
} >> "$OUT"

if [ "$code" -eq 1 ]; then
  echo "::error::FixGuard: findings at or above \"$FAIL_ON\" (or a failed fix verification) - see the job summary"
elif [ "$code" -eq 2 ]; then
  echo "::error::FixGuard could not complete the scan - see the log above"
fi
exit 0
