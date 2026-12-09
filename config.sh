# What this action trusts, kept beside it rather than in a workflow.
#
# A workflow can choose the domain, the checks, the threshold and the release.
# It cannot choose where releases come from or whose signature they need:
# those are here, with the key in allowed_signers, and change only by a signed
# change to this repository.

# shellcheck disable=SC2034 # read by porch.sh, which sources this file
readonly PORCH_RELEASES=https://github.com/denyfirst/porch/releases/download
# shellcheck disable=SC2034
readonly PORCH_SIGNER=releases@denyfirst.dev
# shellcheck disable=SC2034
readonly PORCH_PROTO='=https'
