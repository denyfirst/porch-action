# shellcheck shell=bash
#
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
# The namespace Porch signs a release in: "file" before PORCH_FIRST_NAMESPACED,
# Porch's own from it on, the rule Porch's own update check keeps
# (internal/updates.Namespace). Chosen by the version, never by the release.
# shellcheck disable=SC2034
readonly PORCH_NAMESPACE=porch-release@denyfirst.dev
# shellcheck disable=SC2034
readonly PORCH_FIRST_NAMESPACED=v0.46.0
# How long a check that could not be completed, or graded nothing, waits
# before it is asked the second time. Not a matter of trust, but fixed here
# with the rest rather than left to a workflow.
# shellcheck disable=SC2034
readonly PORCH_ASK_AGAIN_AFTER=30
