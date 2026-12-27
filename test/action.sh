#!/usr/bin/env bash
#
# Reads action.yml and fails where an input could become part of a command.
#
# A composite action's inputs are expressions, ${{ inputs.x }}, and GitHub
# writes their values into whatever text the expression sits in before
# anything runs. In a run: block that text is a script, so a domain holding a
# quote or a $( would be code. Here every input is handed to the step as an
# environment variable and porch.sh reads it from there and checks it. This
# holds action.yml to that:
#
#   - every ${{ }} in the file is an input in the step's env, or one of the
#     two outputs, and nothing else;
#   - every input is passed, exactly once;
#   - the step runs porch.sh, from this action's own directory, and nothing
#     else.
#
# Run: bash test/action.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
action=$root/action.yml
failures=0
bad() { failures=$((failures + 1)); echo "FAIL: $1"; }

[[ -f $action ]] || { echo "FAIL: there is no action.yml"; exit 1; }

# The lines an expression may stand on, whole.
env_line='^        PORCH_[A-Z_]+: \$\{\{ inputs\.[a-z-]+ \}\}$'
output_line='^    value: \$\{\{ steps\.porch\.outputs\.(verdict|sarif) \}\}$'
# shellcheck disable=SC2016 # ${{ is GitHub's, found as written
while IFS= read -r line; do
    [[ $line =~ $env_line || $line =~ $output_line ]] ||
        bad "an expression outside the step's environment: $line"
done < <(grep -F '${{' "$action")

# Every input, by its name under inputs:, passed once.
inputs=$(awk '/^inputs:/ { in_inputs = 1; next }
    /^[^ #]/ { in_inputs = 0 }
    in_inputs && /^  [a-z][a-z-]*:$/ { sub(/^  /, ""); sub(/:$/, ""); print }' "$action")
[[ -n $inputs ]] || bad "action.yml declares no inputs"
for input in $inputs; do
    n=$(grep -cF "\${{ inputs.$input }}" "$action" || true)
    [[ $n == 1 ]] || bad "the input $input is passed $n times, not once"
done

# One step, and what it runs.
[[ $(grep -c '^    - ' "$action") == 1 ]] || bad "action.yml has more than one step"
# shellcheck disable=SC2016 # the line is matched as written, unexpanded
grep -qxF '      run: bash "$GITHUB_ACTION_PATH/porch.sh"' "$action" ||
    bad "the step does not run porch.sh from the action's own directory, alone"
grep -qxF '  using: composite' "$action" || bad "the action is not a composite action"
if grep -qE '^\s*-?\s*uses:' "$action"; then
    bad "the action uses another action"
fi

if (( failures )); then
    echo "action.yml: $failures problem(s)"
    exit 1
fi
echo "action.yml: every input reaches porch.sh through the environment, once"
