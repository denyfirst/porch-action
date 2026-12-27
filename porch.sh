#!/usr/bin/env bash
#
# Checks a domain with Porch from a signed release, and fails the job when a
# check comes back at or below the verdict the workflow allows.
#
# What it trusts is in this directory, never in the workflow: the key that
# signs Porch's releases (allowed_signers) and where releases come from
# (config.sh). A workflow chooses the domain, the checks, the threshold and
# the release, and each of those is read as data, checked against a fixed
# shape, and refused otherwise without being repeated in the log.
#
# What it reaches: GitHub, for the release, and what Porch's own checks
# reach, which is the domain's servers and the DNS above it. Nothing goes to
# denyfirst.
#
# What it prints: a verdict per check. Porch's full report only with
# details: true, because a public repository's logs are public and a report
# names what is weak before anybody has fixed it.

set -euo pipefail

here=${GITHUB_ACTION_PATH:?this runs as a GitHub Action}
# shellcheck source=config.sh
. "$here/config.sh"

stop() {
    printf '::error title=Porch::%s\n' "$1"
    exit 1
}

# before A B: whether release A comes before release B. Both have the shape
# checked above, so each part is a number.
before() {
    local -a a b
    IFS=. read -r -a a <<< "${1#v}"
    IFS=. read -r -a b <<< "${2#v}"
    local i
    for i in 0 1 2; do
        if (( 10#${a[i]} != 10#${b[i]} )); then
            (( 10#${a[i]} < 10#${b[i]} ))
            return
        fi
    done
    return 1
}

# ── Inputs ───────────────────────────────────────────────────────────────
#
# None is echoed when it is refused: a value that carried "::" or a line
# break could otherwise write a workflow command into the log.

domain=$(printf '%s' "${PORCH_DOMAIN:-}" | tr '[:upper:]' '[:lower:]')
if (( ${#domain} > 253 )) ||
    [[ ! $domain =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    stop "domain has to be a name such as example.com, with no scheme, port or path"
fi

checks=()
IFS=',' read -r -a asked <<< "${PORCH_CHECKS:-}"
for c in "${asked[@]}"; do
    c=${c//[[:space:]]/}
    case $c in
        tls | web | mail | dns) ;;
        *) stop "checks are tls, web, mail and dns, separated by commas" ;;
    esac
    [[ " ${checks[*]} " == *" $c "* ]] || checks+=("$c")
done
(( ${#checks[@]} )) || stop "name at least one check"

fail_on=${PORCH_FAIL_ON:-}
case $fail_on in
    weak | insecure) ;;
    *) stop "fail-on is weak or insecure" ;;
esac

version=${PORCH_VERSION:-}
[[ $version =~ ^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || stop "porch-version is a release such as v0.51.0"

details=${PORCH_DETAILS:-}
case $details in
    true | false) ;;
    *) stop "details is true or false" ;;
esac

# The findings as files, for GitHub's Security tab. A release from before
# porch-scan could write them is refused here, where the workflow's author
# reads why, and not after a download by a flag the release does not know.
sarif=${PORCH_SARIF:-}
case $sarif in
    true)
        if before "$version" v0.51.0; then
            stop "sarif needs Porch v0.51.0 or later"
        fi
        ;;
    false) ;;
    *) stop "sarif is true or false" ;;
esac

secret=${PORCH_SECRET:-}
[[ $secret =~ ^[A-Za-z0-9+/=]{32,}$ ]] ||
    stop "secret is the verification secret from a repository secret: base64, at least 32 characters (README, Setting up)"
# Not masked here: a value from secrets is masked by the runner already, and
# ::add-mask:: would print it once more, into the raw log, to say so. The
# secret is written to one file under the job's own temporary directory and
# nowhere else.

[[ ${RUNNER_OS:-} == Linux ]] || stop "this action runs on Linux runners"
case ${RUNNER_ARCH:-} in
    X64) arch=amd64 ;;
    ARM64) arch=arm64 ;;
    *) stop "this action runs on x64 and arm64 runners" ;;
esac

# ── The release, checked before anything in it runs ─────────────────────

umask 077
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/porch.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

# Apart from the directory above, which goes when this step ends: the step
# that uploads the findings comes after it. Readable by the job's user alone,
# and gone with the job's temporary directory.
findings=""
[[ $sarif == false ]] || findings=$(mktemp -d "${RUNNER_TEMP:-/tmp}/porch-sarif.XXXXXXXX")

name=porch-scan_${version}_linux_${arch}
fetch() {
    curl --fail --silent --show-error --location --tlsv1.2 \
        --proto "$PORCH_PROTO" --proto-redir "$PORCH_PROTO" \
        --retry 3 --max-time 120 \
        --output "$work/$1" "$PORCH_RELEASES/$version/$1" ||
        stop "$1 of porch $version could not be downloaded; nothing was run"
}
fetch "$name"
fetch SHA256SUMS
fetch SHA256SUMS.sig

# The namespace this version is signed in, by its version alone: a release
# from PORCH_FIRST_NAMESPACED on verifies only in Porch's own namespace, so a
# list signed in "file", which every denyfirst product used, cannot pass for
# one. An earlier release verifies only in "file", as it was signed.
namespace=$PORCH_NAMESPACE
if before "$version" "$PORCH_FIRST_NAMESPACED"; then
    namespace="file"
fi

# The key is this action's, not the release's: a key shipped beside the
# files it vouches for establishes nothing.
ssh-keygen -Y verify -f "$here/allowed_signers" -I "$PORCH_SIGNER" -n "$namespace" \
    -s "$work/SHA256SUMS.sig" < "$work/SHA256SUMS" > /dev/null 2>&1 ||
    stop "the checksums of porch $version are not signed by $PORCH_SIGNER in $namespace; nothing was run"

# Exactly once: sha256sum --check --ignore-missing passes a file the list
# does not name at all, so the line is found and compared here instead.
want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; n++ } END { exit (n == 1 ? 0 : 1) }' \
    "$work/SHA256SUMS") ||
    stop "the signed checksums do not name $name exactly once; nothing was run"
got=$(sha256sum "$work/$name" | cut -d' ' -f1)
[[ $want == "$got" ]] || stop "$name is not the file the signed checksums name; nothing was run"

bin=$work/$name
chmod 0700 "$bin"
said=$("$bin" -version 2> /dev/null | head -n 1) || true
[[ $said == "porch-scan $version" ]] || stop "the verified file does not say it is porch-scan $version; nothing was checked"

printf '%s\n' "$secret" > "$work/secret"

# ── The checks ───────────────────────────────────────────────────────────
#
# Porch's exit status is the worst verdict it found: 0 strong, 1 weak,
# 2 insecure, 3 when the check could not be completed, 4 when it finished
# and graded nothing. 3 and 4 fail when they are the second answer too: a
# server that stops answering must not be able to turn the gate off by doing
# so.

# What Porch printed is the scanned servers' words as much as Porch's, so the
# log does not read workflow commands from it.
show() {
    local token
    token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    printf '::stop-commands::%s\n' "$token"
    cat "$1"
    printf '::%s::\n' "$token"
}

rank() {
    case $1 in
        strong) echo 0 ;; weak) echo 1 ;; ungraded) echo 2 ;; unmeasured) echo 3 ;; *) echo 4 ;;
    esac
}

verdict_for() {
    case $1 in
        0) echo strong ;; 1) echo weak ;; 2) echo insecure ;; 4) echo ungraded ;; *) echo unmeasured ;;
    esac
}

scan() {
    local -a also=()
    [[ -z $findings ]] || also=(-sarif "$findings/$1.sarif")
    set +e
    "$bin" -check "$1" -verification-secret-file "$work/secret" "${also[@]}" "$domain" \
        > "$work/$1.out" 2> "$work/$1.err"
    code=$?
    set -e
}

worst=strong
failed=0
rows=()
for c in "${checks[@]}"; do
    scan "$c"

    # A check that could not be completed, or finished without grading
    # anything, is asked once more after a pause, and the second answer
    # stands. Networks drop an answer now and then, a registry that is slow
    # or a name server that does not reply in time, and an alarm that rings
    # for that is one people learn to ignore. Weak and insecure are never
    # asked again: a finding is an answer, and asking until it goes away
    # would be shopping for a better one.
    again=""
    if (( code > 2 )); then
        echo "── $c: $(verdict_for "$code"), asked once more in ${PORCH_ASK_AGAIN_AFTER}s"
        sleep "$PORCH_ASK_AGAIN_AFTER"
        scan "$c"
        again=", asked twice"
    fi
    verdict=$(verdict_for "$code")

    if (( code >= 2 )) || { (( code == 1 )) && [[ $fail_on == weak ]]; }; then
        failed=1
        printf '::error title=Porch::%s is %s for %s\n' "$c" "$verdict" "$domain"
        mark=" ✗"
    else
        mark=""
    fi
    rows+=("| $c | $verdict$again$mark |")
    (( $(rank "$verdict") > $(rank "$worst") )) && worst=$verdict

    echo "── $c: $verdict"
    [[ $details == true ]] && show "$work/$c.out"
    # What went to standard error is why a check could not run, such as the
    # record a domain has to publish. It names nothing that was graded.
    [[ -s $work/$c.err ]] && show "$work/$c.err"
done

# One file for each check that was graded. Porch writes none for a check that
# did not finish or graded nothing, since GitHub closes every alert a new list
# leaves out, and a server that stopped answering would have closed its own.
if [[ -n $findings ]] && ! compgen -G "$findings/*.sarif" > /dev/null; then
    rmdir "$findings"
    findings=""
fi

{
    echo "### Porch: $domain"
    echo
    echo "| Check | Verdict |"
    echo "|---|---|"
    printf '%s\n' "${rows[@]}"
    echo
    echo "porch-scan $version, its checksums signed by $PORCH_SIGNER and checked before it ran. Nothing was sent to denyfirst."
    [[ $details == true ]] || echo "The reports are not in this log (details: false). Run the same check with porch-scan to read them."
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
{
    echo "verdict=$worst"
    echo "sarif=$findings"
} >> "${GITHUB_OUTPUT:-/dev/null}"

exit "$failed"
