#!/usr/bin/env bash
# (Re)create the two demo branches from the current main and open their pull requests.
#   demo/vulnerable-pr  SQL injection + fake hardcoded key  -> pipeline RED
#   demo/fix-pr         both changes reverted               -> pipeline GREEN
# Usage: scripts/demo_reset.sh [vulnerable|fix|all]   (default: all)
# These branches must never be merged.
set -euo pipefail
cd "$(dirname "$0")/.."
what=${1:-all}
git fetch -q origin main
work=$(mktemp -d)
trap 'git worktree remove --force "$work" 2>/dev/null || true' EXIT

open_pr() { # open_pr BRANCH TITLE BODY
    if [ -z "$(gh pr list --head "$1" --state open --json number --jq '.[0].number')" ]; then
        gh pr create --base main --head "$1" --title "$2" --body "$3"
    fi
}

git worktree add -q --detach "$work" origin/main
git -C "$work" checkout -q -B demo/vulnerable-pr
python3 scripts/demo_patch.py "$work"
git -C "$work" commit -qam "feat: faster search"
leak_commit=$(git -C "$work" rev-parse HEAD)
leak_line=$(grep -n 'SEARCH_API_KEY' "$work/app/config.py" | cut -d: -f1)

if [ "$what" != fix ]; then
    git -C "$work" push -qf origin demo/vulnerable-pr
    open_pr demo/vulnerable-pr "feat: faster search" \
        "Demo: deliberately vulnerable code. The security gate must block it. Do not merge."
fi

if [ "$what" != vulnerable ]; then
    # The fix is built ON TOP of the vulnerable commit, as a developer would do
    [ "$what" = fix ] && git fetch -q origin demo/vulnerable-pr &&
        { git -C "$work" reset -q --hard origin/demo/vulnerable-pr
          leak_commit=$(git -C "$work" rev-parse HEAD); }
    git -C "$work" checkout -q -B demo/fix-pr
    git -C "$work" revert -n "$leak_commit"
    git -C "$work" commit -qm "fix: restore parameterized search and remove the hardcoded key"
    # The key is gone from the code but stays in the history: record why that is acceptable
    sed -i '/^allowlist: \[\]$/d' "$work/security-policy.yml"
    cat >> "$work/security-policy.yml" <<YAML
allowlist:
  - tool: gitleaks
    id: "$leak_commit:app/config.py:generic-api-key:$leak_line"
    reason: "Fake demo key, removed from the code and revoked; it only remains in the git history"
    expires: $(date -d '+30 days' +%F)
YAML
    git -C "$work" commit -qam "chore: document the revoked key left in the history"
    git -C "$work" push -qf origin demo/fix-pr
    open_pr demo/fix-pr "fix: secure search" \
        "Demo: reverts the vulnerable change. The security gate must pass. Do not merge."
fi
