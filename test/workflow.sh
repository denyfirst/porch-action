#!/usr/bin/env bash
#
# Reads this repository's workflows and fails where one of them would stop
# checking what it says it checks:
#
#   - a pull request's commits are held to the keys main lists, read from
#     main. Until 2026-12-22 the pull request's own copy was read, so one that
#     added a key to the list and signed with it passed;
#   - every job names its machine by version. GitHub moves the name "latest"
#     without a commit here;
#   - a workflow starts with no permission, and each job asks for its own;
#   - nothing here uses an action somebody else wrote, or could fail quietly.
#
# Run: bash test/workflow.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
failures=0
bad() { failures=$((failures + 1)); echo "FAIL: $1"; }

shopt -s nullglob
workflows=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
(( ${#workflows[@]} )) || { echo "FAIL: there are no workflows"; exit 1; }

for file in "${workflows[@]}"; do
    name=${file##*/}
    # What runs: the lines that are not comments.
    code=$(grep -v '^ *#' "$file")
    jobs=$(awk '/^jobs:$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:$/ { n++ } END { print n + 0 }' "$file")
    machines=$(grep -cE '^    runs-on: [a-z]+-[0-9]+(\.[0-9]+)?$' <<< "$code" || true)
    asked=$(grep -cE '^    permissions:' <<< "$code" || true)
    (( jobs > 0 )) || bad "$name has no jobs this test can read"
    [[ $jobs == "$machines" ]] || bad "$name has $jobs jobs and names $machines machines by version"
    [[ $jobs == "$asked" ]] || bad "$name has $jobs jobs, and $asked say what they may do"
    grep -qxF 'permissions: {}' <<< "$code" || bad "$name does not start with no permission"
    ! grep -qE '^ *(- )?uses:' <<< "$code" || bad "$name uses an action"
    ! grep -qE '^ *(- )?continue-on-error:' <<< "$code" || bad "$name may fail without failing"
done

# The job that checks signatures: from its name to the end of the file, where
# it stands last.
signed=$(awk '/^  commit-signatures:$/ { on = 1 } on' "$root/.github/workflows/ci.yml" | grep -v '^ *#')
[[ -n $signed ]] || bad "ci.yml has no job commit-signatures"
[[ $(grep -cE '^  [A-Za-z0-9_-]+:$' <<< "$signed") == 1 ]] || bad "commit-signatures is no longer the last job, so this read more than it"
# shellcheck disable=SC2016 # the lines are matched as written, unexpanded
for part in \
    'git update-ref refs/base "${parents[1]}"' \
    'git show refs/base:.github/commit-signers > "${signers}"' \
    'git config gpg.ssh.allowedSignersFile "${signers}"' \
    'git rev-list refs/base..refs/head' \
    'if [ "${checked}" -eq 0 ]; then'; do
    grep -qF -- "$part" <<< "$signed" || bad "the job that checks signatures no longer has: $part"
done
! grep -qF 'git checkout' <<< "$signed" || bad "the job that checks signatures checks the pull request out, and could read its list"

if (( failures )); then
    echo "workflows: $failures problem(s)"
    exit 1
fi
echo "The workflows check what they say they check."
