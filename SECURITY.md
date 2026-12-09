# Security policy

## Supported versions

Only the latest commit on `main` is supported. A fix ships as a new commit;
move your pin to it.

## Reporting a vulnerability

Please do not open a public issue for security problems.

**Preferred:** GitHub's private vulnerability reporting: the *Security* tab
of this repository, then *Report a vulnerability*.

**Alternative:** the contact in
[`https://denyfirst.dev/.well-known/security.txt`](https://denyfirst.dev/.well-known/security.txt).
Reports may be encrypted with the key it names. Compare the fingerprint there
with the one in [Porch's security policy](https://github.com/denyfirst/porch/blob/main/SECURITY.md)
before encrypting anything: they are published in two places on purpose.

Most useful here: a way to make the action run a file that is not the signed
release, to make it read a workflow command from a scanned server, to get
the secret into the log, the summary or the output, or to make a check that
should fail pass. Please include the workflow and the inputs that do it.

Problems in Porch itself go to [Porch's security policy](https://github.com/denyfirst/porch/blob/main/SECURITY.md).

## What to expect

| Stage | Target |
|---|---|
| Acknowledgement | 72 hours |
| Initial assessment | 7 days |
| Fix or mitigation plan | 30 days for high and critical |

denyfirst is a small independent team. If a deadline slips you will hear why
rather than hearing nothing.
