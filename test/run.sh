#!/usr/bin/env bash
#
# Runs porch.sh against a release made here and signed with a key made here,
# with a stand-in for porch-scan that exits as each case asks. Nothing is
# downloaded and nothing is scanned.
#
# The action is copied and only its trust is replaced: config.sh points at a
# directory instead of GitHub, and allowed_signers holds the test key. The
# script itself runs unchanged, which is what the tests are about.
#
# Run: bash test/run.sh

# ok and bad always succeed, so "A && ok || bad" never runs bad after ok.
# shellcheck disable=SC2015
set -uo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

passed=0
failures=0
ok() { passed=$((passed + 1)); }
bad() { failures=$((failures + 1)); echo "FAIL: $1"; }

# ── A release and a key of our own ───────────────────────────────────────

ssh-keygen -q -t ed25519 -N '' -C test -f "$t/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "$t/other"

mkdir -p "$t/action" "$t/releases/v9.9.9"
cp "$root/porch.sh" "$root/action.yml" "$t/action/"
cat > "$t/action/config.sh" <<EOF
readonly PORCH_RELEASES=file://$t/releases
readonly PORCH_SIGNER=test@example.invalid
readonly PORCH_PROTO='=file'
readonly PORCH_ASK_AGAIN_AFTER=0
EOF
# The namespace rule is the action's own, not the test's.
grep -E '^readonly PORCH_(NAMESPACE|FIRST_NAMESPACED)=' "$root/config.sh" >> "$t/action/config.sh"
ns=porch-release@denyfirst.dev
echo "test@example.invalid $(cut -d' ' -f1,2 "$t/key.pub")" > "$t/action/allowed_signers"

bin=porch-scan_v9.9.9_linux_amd64
cat > "$t/releases/v9.9.9/$bin" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == -version ]]; then echo "porch-scan ${FAKE_SAYS:-v9.9.9}"; exit 0; fi
touch "$RAN_MARK"
stat -c %a "$4" > "$RAN_MARK.mode"
check=$2
n=$(( $(cat "$RAN_MARK.$check.n" 2> /dev/null || echo 0) + 1 ))
echo "$n" > "$RAN_MARK.$check.n"
echo "DETAIL-LINE for $check"
echo "::warning::from the scanned server"
echo "ERR-LINE for $check" >&2
if [[ ${5:-} == -sarif ]]; then
    echo "$6" > "$RAN_MARK.$check.sarif"
    # As porch-scan does: no file for a check that graded nothing.
    code_now=FAKE_$check
    (( n > 1 )) && [[ -n $(eval "echo \${FAKE_${check}_AGAIN:-}") ]] && code_now=FAKE_${check}_AGAIN
    (( ${!code_now:-0} < 3 )) && echo "{\"check\":\"$check\"}" > "$6"
fi
echo "$*" > "$RAN_MARK.$check.args"
code_var=FAKE_$check
again_var=FAKE_${check}_AGAIN
if (( n > 1 )) && [[ -n ${!again_var:-} ]]; then exit "${!again_var}"; fi
exit "${!code_var:-0}"
EOF
sign() { # dir key
    (cd "$1" && sha256sum "$bin" > SHA256SUMS && rm -f SHA256SUMS.sig &&
        ssh-keygen -q -Y sign -f "$2" -n "$ns" SHA256SUMS && true)
}
sign "$t/releases/v9.9.9" "$t/key"

secret=$(head -c 32 /dev/urandom | base64)

# run [VAR=value ...]: runs the action with defaults, then the overrides.
run() {
    rm -f "$t/ran" "$t"/ran.* "$t/summary" "$t/output" "$t/log"
    env -i PATH="$PATH" HOME="$HOME" \
        GITHUB_ACTION_PATH="$t/action" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$t" \
        GITHUB_STEP_SUMMARY="$t/summary" GITHUB_OUTPUT="$t/output" RAN_MARK="$t/ran" \
        PORCH_DOMAIN=example.com PORCH_SECRET="$secret" PORCH_CHECKS=tls,web,mail,dns \
        PORCH_FAIL_ON=insecure PORCH_VERSION=v9.9.9 PORCH_DETAILS=false PORCH_SARIF=false \
        "$@" bash "$t/action/porch.sh" > "$t/log" 2>&1
}
code_is() { [[ $1 == "$2" ]] && ok || bad "$3: exit $1, want $2"; }
has() { grep -qF -- "$2" "$1" && ok || bad "$3: $1 lacks \"$2\""; }
lacks() { grep -qF -- "$2" "$1" && bad "$3: $1 holds \"$2\"" || ok; }

# ── Verdicts and the threshold ───────────────────────────────────────────

run; code_is $? 0 "all strong"
has "$t/output" "verdict=strong" "all strong"
has "$t/summary" "| tls | strong |" "all strong"

run FAKE_web=1; code_is $? 0 "weak under fail-on insecure"
has "$t/output" "verdict=weak" "weak"

run FAKE_web=1 PORCH_FAIL_ON=weak; code_is $? 1 "weak under fail-on weak"
has "$t/summary" "| web | weak ✗ |" "weak under fail-on weak"

run FAKE_mail=2; code_is $? 1 "insecure"
has "$t/output" "verdict=insecure" "insecure"
has "$t/log" "::error title=Porch::mail is insecure for example.com" "insecure"

run FAKE_dns=3; code_is $? 1 "a check not completed fails under fail-on insecure"
has "$t/output" "verdict=unmeasured" "not completed"

run FAKE_tls=4; code_is $? 1 "a check that graded nothing fails"
has "$t/output" "verdict=ungraded" "graded nothing"

run FAKE_tls=1 FAKE_web=4 FAKE_mail=2; code_is $? 1 "the worst of several"
has "$t/output" "verdict=insecure" "the worst of several"

# ── A second answer, for a check that could not give a first ────────────

asked() { [[ $(cat "$t/ran.$1.n" 2> /dev/null) == "$2" ]] && ok || bad "$3: $1 asked $(cat "$t/ran.$1.n" 2> /dev/null) times, want $2"; }

run FAKE_dns=4 FAKE_dns_AGAIN=0; code_is $? 0 "ungraded, then strong"
asked dns 2 "ungraded, then strong"
has "$t/output" "verdict=strong" "ungraded, then strong"
has "$t/summary" "| dns | strong, asked twice |" "the summary says it was asked twice"
has "$t/log" "── dns: ungraded, asked once more" "the log says why it was asked again"

run FAKE_tls=3 FAKE_tls_AGAIN=0; code_is $? 0 "not completed, then strong"
asked tls 2 "not completed, then strong"

run FAKE_web=139 FAKE_web_AGAIN=0; code_is $? 0 "a crash, then strong"
asked web 2 "a crash, then strong"

run FAKE_dns=4; code_is $? 1 "ungraded twice fails"
asked dns 2 "ungraded twice"
has "$t/summary" "| dns | ungraded, asked twice ✗ |" "ungraded twice"

run FAKE_mail=3 FAKE_mail_AGAIN=2; code_is $? 1 "not completed, then insecure"
has "$t/output" "verdict=insecure" "the second answer stands"

run FAKE_web=1 FAKE_web_AGAIN=0 PORCH_FAIL_ON=weak; code_is $? 1 "weak is never asked again"
asked web 1 "weak"
run FAKE_mail=2 FAKE_mail_AGAIN=0; code_is $? 1 "insecure is never asked again"
asked mail 1 "insecure"
run; asked tls 1 "strong is asked once"

run PORCH_CHECKS=" dns , tls,dns"; code_is $? 0 "spaces and repeats in checks"
[[ $(grep -c '^| ' "$t/summary") == 3 ]] && ok || bad "a repeated check ran twice"

# ── What the log and the summary hold ────────────────────────────────────

run; lacks "$t/log" "DETAIL-LINE" "details off keeps the reports out of the log"
lacks "$t/summary" "DETAIL-LINE" "details off keeps the reports out of the summary"
has "$t/log" "ERR-LINE for tls" "standard error is shown"

run PORCH_DETAILS=true; has "$t/log" "DETAIL-LINE for web" "details on prints the reports"
has "$t/log" "::stop-commands::" "printed reports are fenced from workflow commands"
[[ $(grep -c '^::warning::from the scanned server' "$t/log") == 4 ]] && ok ||
    bad "the scanned server's line is not inside a fence"

run
for f in "$t/log" "$t/summary" "$t/output"; do
    grep -qF -- "$secret" "$f" && bad "the secret is in $f" || ok
done
[[ -z $(find "$t" -maxdepth 1 -name 'porch.*' -print -quit) ]] && ok ||
    bad "the working directory, with the secret in it, was left behind"

# ── The findings as files ────────────────────────────────────────────────

run; has "$t/output" "sarif=" "no files unless they are asked for"
[[ $(grep '^sarif=' "$t/output") == "sarif=" ]] && ok || bad "an output names files nobody asked for"
grep -q -- '-sarif' "$t/ran.tls.args" && bad "porch-scan was asked for a file nobody asked for" || ok
[[ -z $(find "$t" -maxdepth 1 -name 'porch-sarif.*' -print -quit) ]] && ok || bad "a directory was made for no files"

run PORCH_SARIF=true FAKE_web=2 FAKE_mail=1; code_is $? 1 "findings written, and the job still fails"
dir=$(sed -n 's/^sarif=//p' "$t/output")
[[ -d $dir && $dir == "$t"/porch-sarif.* ]] && ok || bad "the output names no directory under the job's own: [$dir]"
[[ $(cd "$dir" 2> /dev/null && echo *) == "dns.sarif mail.sarif tls.sarif web.sarif" ]] && ok || bad "the files are $(ls "$dir")"
[[ $(stat -c %a "$dir") == 700 && $(stat -c %a "$dir/web.sarif") == 600 ]] && ok || bad "the findings are readable by others"
[[ $(cat "$t/ran.web.args") == "-check web -verification-secret-file "*"/secret -sarif $dir/web.sarif example.com" ]] && ok ||
    bad "porch-scan was run as $(cat "$t/ran.web.args")"
[[ -z $(find "$t" -maxdepth 1 -name 'porch.*' -print -quit) ]] && ok || bad "the directory with the secret was left behind"
rm -rf "$t"/porch-sarif.*

# GitHub closes what a new list leaves out, so a check that graded nothing
# leaves none, and the others are still there.
run PORCH_SARIF=true FAKE_dns=4 FAKE_mail=3; code_is $? 1 "two checks that graded nothing"
dir=$(sed -n 's/^sarif=//p' "$t/output")
[[ $(cd "$dir" 2> /dev/null && echo *) == "tls.sarif web.sarif" ]] && ok || bad "the files are $(ls "$dir")"
rm -rf "$t"/porch-sarif.*

run PORCH_SARIF=true FAKE_dns=4 FAKE_dns_AGAIN=1; code_is $? 0 "graded the second time it was asked"
[[ -s $(sed -n 's/^sarif=//p' "$t/output")/dns.sarif ]] && ok || bad "the second answer's findings are not there"
rm -rf "$t"/porch-sarif.*

run PORCH_SARIF=true PORCH_CHECKS=dns FAKE_dns=4; code_is $? 1 "nothing graded at all"
[[ $(grep '^sarif=' "$t/output") == "sarif=" ]] && ok || bad "the output names a directory with nothing in it"
[[ -z $(find "$t" -maxdepth 1 -name 'porch-sarif.*' -print -quit) ]] && ok || bad "an empty directory was left behind"

# ── Nothing runs that was not verified ───────────────────────────────────

cp "$t/releases/v9.9.9/SHA256SUMS.sig" "$t/good.sig"

(cd "$t/releases/v9.9.9" && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f "$t/other" -n "$ns" SHA256SUMS)
run; code_is $? 1 "a signature by another key"
[[ ! -e $t/ran ]] && ok || bad "a release signed by another key was run"
has "$t/log" "not signed by test@example.invalid" "another key"
cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

(cd "$t/releases/v9.9.9" && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f "$t/key" -n git SHA256SUMS)
run; code_is $? 1 "a signature for another namespace"
[[ ! -e $t/ran ]] && ok || bad "a signature for another namespace was accepted"
cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

# Each release verifies only in the namespace its version is signed in:
# "file" before v0.46.0, Porch's own from it on. A list signed in "file",
# which every denyfirst product used, cannot pass for v0.46.0 or later.
(cd "$t/releases/v9.9.9" && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f "$t/key" -n file SHA256SUMS)
run; code_is $? 1 "a later release signed in file"
[[ ! -e $t/ran ]] && ok || bad "a later release signed in file was run"
has "$t/log" "in porch-release@denyfirst.dev; nothing was run" "a later release signed in file"
cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

release() { # version namespace
    local v=$1 n=porch-scan_$1_linux_amd64
    rm -rf "${t:?}/releases/$v" && mkdir -p "$t/releases/$v"
    cp "$t/releases/v9.9.9/$bin" "$t/releases/$v/$n"
    (cd "$t/releases/$v" && sha256sum "$n" > SHA256SUMS && ssh-keygen -q -Y sign -f "$t/key" -n "$2" SHA256SUMS)
}
for c in "v0.45.0 file 0" "v0.45.12 file 0" "v0.44.1 file 0" "v0.46.0 $ns 0" "v0.46.1 $ns 0" "v1.0.0 $ns 0" \
    "v0.45.0 $ns 1" "v0.45.12 $ns 1" "v0.46.0 file 1" "v0.47.0 file 1" "v1.0.0 file 1"; do
    read -r v n want <<< "$c"
    release "$v" "$n"
    run PORCH_VERSION="$v" FAKE_SAYS="$v"; code_is $? "$want" "$v signed in $n"
    if [[ $want == 0 ]]; then
        [[ -e $t/ran ]] && ok || bad "$v signed in $n did not run"
    else
        [[ ! -e $t/ran ]] && ok || bad "$v signed in $n was run"
    fi
done

cp "$t/releases/v9.9.9/$bin" "$t/bin.orig"
echo "# changed" >> "$t/releases/v9.9.9/$bin"
run; code_is $? 1 "a binary changed after signing"
[[ ! -e $t/ran ]] && ok || bad "a changed binary was run"
cp "$t/bin.orig" "$t/releases/v9.9.9/$bin"

cp "$t/releases/v9.9.9/SHA256SUMS" "$t/sums.orig"
(cd "$t/releases/v9.9.9" && echo "0000  other-file" > SHA256SUMS && rm SHA256SUMS.sig &&
    ssh-keygen -q -Y sign -f "$t/key" -n "$ns" SHA256SUMS)
run; code_is $? 1 "a list that does not name the binary"
[[ ! -e $t/ran ]] && ok || bad "a binary the signed list does not name was run"
cp "$t/sums.orig" "$t/releases/v9.9.9/SHA256SUMS"; cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

(cd "$t/releases/v9.9.9" && sha256sum "$bin" "$bin" > SHA256SUMS && rm SHA256SUMS.sig &&
    ssh-keygen -q -Y sign -f "$t/key" -n "$ns" SHA256SUMS)
run; code_is $? 1 "a list that names the binary twice"
cp "$t/sums.orig" "$t/releases/v9.9.9/SHA256SUMS"; cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

rm "$t/releases/v9.9.9/SHA256SUMS.sig"
run; code_is $? 1 "no signature"
[[ ! -e $t/ran ]] && ok || bad "an unsigned release was run"
cp "$t/good.sig" "$t/releases/v9.9.9/SHA256SUMS.sig"

run; code_is $? 0 "the release restored"
[[ $(cat "$t/ran.mode") == 600 ]] && ok || bad "the secret file is not readable by its owner alone"

run FAKE_SAYS=v1.0.0; code_is $? 1 "a verified file that says it is another version"
[[ ! -e $t/ran ]] && ok || bad "a file that said it was another version was run"

# ── Inputs refused, without being repeated ───────────────────────────────

for d in "example.com; touch /tmp/x" "https://example.com" "example.com:443" "example" \
    "-flag.com" "exa mple.com" $'example.com\n::warning::x' ""; do
    run PORCH_DOMAIN="$d"; code_is $? 1 "domain [$d]"
    [[ ! -e $t/ran ]] && ok || bad "domain [$d] reached the scan"
done
run PORCH_DOMAIN="Example.COM"; code_is $? 0 "a domain in capitals is lowered"

# shellcheck disable=SC2016 # a literal $(id) is the input under test
for c in "tls,names" "" "," "tls;dns" '$(id)'; do
    run PORCH_CHECKS="$c"; code_is $? 1 "checks [$c]"
done
run PORCH_FAIL_ON=none; code_is $? 1 "fail-on none"
run PORCH_FAIL_ON=strong; code_is $? 1 "fail-on strong"
for v in latest "v1.2" "v1.2.3-rc1" "../v1.2.3" ""; do
    run PORCH_VERSION="$v"; code_is $? 1 "version [$v]"
done

# A version outside the shape is refused even where a release of that name
# exists and is signed: only vX.Y.Z is a release, and the shape is also what
# keeps a version from being a path.
mkdir -p "$t/releases/v9.9.9-rc1"
cp "$t/releases/v9.9.9/$bin" "$t/releases/v9.9.9-rc1/porch-scan_v9.9.9-rc1_linux_amd64"
(cd "$t/releases/v9.9.9-rc1" && sha256sum porch-scan_v9.9.9-rc1_linux_amd64 > SHA256SUMS &&
    ssh-keygen -q -Y sign -f "$t/key" -n "$ns" SHA256SUMS)
run PORCH_VERSION=v9.9.9-rc1 FAKE_SAYS=v9.9.9-rc1; code_is $? 1 "a signed release outside the version shape"
[[ ! -e $t/ran ]] && ok || bad "a release outside the version shape was run"
run PORCH_DETAILS=yes; code_is $? 1 "details yes"
for v in yes "" TRUE; do
    run PORCH_SARIF="$v"; code_is $? 1 "sarif [$v]"
    [[ ! -e $t/ran ]] && ok || bad "sarif [$v] reached the scan"
done
# A release that cannot write them is refused before it is downloaded.
for v in v0.50.1 v0.9.0; do
    release "$v" "$ns"
    run PORCH_VERSION="$v" PORCH_SARIF=true FAKE_SAYS="$v"; code_is $? 1 "sarif from $v"
    has "$t/log" "sarif needs Porch v0.51.0 or later" "sarif from $v"
    [[ ! -e $t/ran ]] && ok || bad "$v was run for files it cannot write"
done
release v0.51.0 "$ns"
run PORCH_VERSION=v0.51.0 PORCH_SARIF=true FAKE_SAYS=v0.51.0; code_is $? 0 "sarif from v0.51.0"
rm -rf "$t"/porch-sarif.*
for s in "" "short" "not base64 at all, but long enough to pass a length test" $'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n::warning::x'; do
    run PORCH_SECRET="$s"; code_is $? 1 "secret [${s:0:12}]"
    lacks "$t/log" "::warning::x" "a refused secret wrote a command"
done
run RUNNER_OS=Windows; code_is $? 1 "a Windows runner"
run RUNNER_ARCH=ARM; code_is $? 1 "a 32-bit runner"
run PORCH_DOMAIN=$'x.com\n::warning::injected'; lacks "$t/log" "::warning::injected" "a refused domain is not repeated"

echo "passed $passed, failed $failures"
(( failures == 0 ))
